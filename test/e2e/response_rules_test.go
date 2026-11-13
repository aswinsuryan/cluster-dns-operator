//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"os/exec"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	operatorv1 "github.com/openshift/api/operator/v1"
	operatorcontroller "github.com/openshift/cluster-dns-operator/pkg/operator/controller"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestResponseRulesAdmissionAndReconcile(t *testing.T) {
	cl, err := getClient()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	crd := &apiextensionsv1.CustomResourceDefinition{}
	if err := cl.Get(ctx, types.NamespacedName{Name: "dnses.operator.openshift.io"}, crd); err != nil {
		if apierrors.IsNotFound(err) {
			t.Skip("DNS CRD is unavailable")
		}
		t.Fatal(err)
	}
	if !responseRulesAvailableInSchema(crd) {
		t.Skip("DNSTemplatePlugin responseRules schema is not enabled")
	}

	dns := &operatorv1.DNS{}
	if err := cl.Get(ctx, dnsName, dns); err != nil {
		t.Fatal(err)
	}
	originalRules := append([]operatorv1.DNSResponseRule(nil), dns.Spec.ResponseRules...)
	defer func() {
		if err := updateResponseRules(ctx, cl, originalRules); err != nil {
			t.Errorf("restore DNS response rules: %v", err)
		}
	}()

	query := fmt.Sprintf("rule-%d.invalid", time.Now().UnixNano())
	valid := operatorv1.DNSResponseRule{
		Name: "response-rules-e2e", Query: operatorv1.DNSResponseQuery{Name: query},
		Action: operatorv1.DNSResponseAction{Type: operatorv1.DNSResponseActionTypeA,
			A: operatorv1.DNSResponseActionA{Addresses: []operatorv1.IPv4Address{"203.0.113.10"}}},
	}
	configured := append(append([]operatorv1.DNSResponseRule(nil), originalRules...), valid)
	if err := updateResponseRules(ctx, cl, configured); err != nil {
		t.Fatalf("admit valid response rule: %v", err)
	}
	if err := wait.PollImmediate(2*time.Second, 2*time.Minute, func() (bool, error) {
		cm := &corev1.ConfigMap{}
		if err := cl.Get(ctx, types.NamespacedName{Name: operatorcontroller.DNSConfigMapName(dns).Name, Namespace: operatorcontroller.DNSConfigMapName(dns).Namespace}, cm); err != nil {
			return false, nil
		}
		return strings.Contains(cm.Data["Corefile"], regexp.QuoteMeta(query)) && strings.Contains(cm.Data["Corefile"], "203.0.113.10"), nil
	}); err != nil {
		t.Fatalf("valid rule did not reach the Corefile: %v", err)
	}

	invalid := operatorv1.DNSResponseRule{
		Name: "response-rules-cycle", Query: operatorv1.DNSResponseQuery{Name: "*.response-rules-e2e.invalid"},
		Action: operatorv1.DNSResponseAction{Type: operatorv1.DNSResponseActionTypeCNAME,
			CNAME: operatorv1.DNSResponseActionCNAME{Target: "sink.response-rules-e2e.invalid"}},
	}
	if err := updateResponseRules(ctx, cl, append(configured, invalid)); err == nil {
		t.Fatal("cyclic wildcard CNAME was admitted")
	} else if !apierrors.IsInvalid(err) || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected a cycle-specific admission rejection, got %v", err)
	}
	stored := &operatorv1.DNS{}
	if err := cl.Get(ctx, dnsName, stored); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stored.Spec.ResponseRules, configured) {
		t.Fatalf("rejected rule changed persisted DNS spec: %+v", stored.Spec.ResponseRules)
	}
}

func responseRulesAvailableInSchema(crd *apiextensionsv1.CustomResourceDefinition) bool {
	for _, version := range crd.Spec.Versions {
		if version.Name != "v1" || !version.Served || version.Schema == nil || version.Schema.OpenAPIV3Schema == nil {
			continue
		}
		spec, found := version.Schema.OpenAPIV3Schema.Properties["spec"]
		if !found {
			continue
		}
		if _, found := spec.Properties["responseRules"]; found {
			return true
		}
	}
	return false
}

func updateResponseRules(ctx context.Context, cl client.Client, rules []operatorv1.DNSResponseRule) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		dns := &operatorv1.DNS{}
		if err := cl.Get(ctx, dnsName, dns); err != nil {
			return err
		}
		dns.Spec.ResponseRules = rules
		return cl.Update(ctx, dns)
	})
}

// execInPod runs command in the given pod's container using "oc exec" and
// returns its stdout.
func execInPod(namespace, pod, container string, command []string) (string, error) {
	cmdPath, err := exec.LookPath("oc")
	if err != nil {
		return "", err
	}
	args := []string{"exec", pod, "-c", container, fmt.Sprintf("--namespace=%v", namespace), "--"}
	args = append(args, command...)
	return runCmd(cmdPath, args)
}

// oneRunningCoreDNSPod returns a running pod from the default DNS
// daemonset.
func oneRunningCoreDNSPod(ctx context.Context, cl client.Client, dns *operatorv1.DNS) (*corev1.Pod, error) {
	daemonset := &appsv1.DaemonSet{}
	if err := cl.Get(ctx, operatorcontroller.DNSDaemonSetName(dns), daemonset); err != nil {
		return nil, err
	}
	selector, err := metav1.LabelSelectorAsSelector(daemonset.Spec.Selector)
	if err != nil {
		return nil, err
	}
	pods := &corev1.PodList{}
	if err := cl.List(ctx, pods, client.MatchingLabelsSelector{Selector: selector}, client.InNamespace(daemonset.Namespace)); err != nil {
		return nil, err
	}
	for i := range pods.Items {
		if pods.Items[i].DeletionTimestamp == nil {
			return &pods.Items[i], nil
		}
	}
	return nil, fmt.Errorf("found no running pod for dns daemonset %s/%s", daemonset.Namespace, daemonset.Name)
}

// countAddresses reports how many of addresses appear as whole fields (not
// substrings) in output, so it works equally against "dig +short" output
// and a fuller dig answer section.
func countAddresses(output string, addresses []operatorv1.IPv4Address) int {
	present := make(map[string]bool, len(addresses))
	for _, field := range strings.Fields(output) {
		present[strings.TrimSuffix(field, ".")] = true
	}
	count := 0
	for _, addr := range addresses {
		if present[string(addr)] {
			count++
		}
	}
	return count
}

// responseRulesPrereqOrSkip fetches the client and DNS/default, skipping
// the test if the responseRules schema is not available on this cluster.
// It returns the client, the current DNS object, and a restore func the
// caller should defer.
func responseRulesPrereqOrSkip(t *testing.T) (client.Client, *operatorv1.DNS, func()) {
	t.Helper()
	cl, err := getClient()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	crd := &apiextensionsv1.CustomResourceDefinition{}
	if err := cl.Get(ctx, types.NamespacedName{Name: "dnses.operator.openshift.io"}, crd); err != nil {
		if apierrors.IsNotFound(err) {
			t.Skip("DNS CRD is unavailable")
		}
		t.Fatal(err)
	}
	if !responseRulesAvailableInSchema(crd) {
		t.Skip("DNSTemplatePlugin responseRules schema is not enabled")
	}
	dns := &operatorv1.DNS{}
	if err := cl.Get(ctx, dnsName, dns); err != nil {
		t.Fatal(err)
	}
	originalRules := append([]operatorv1.DNSResponseRule(nil), dns.Spec.ResponseRules...)
	restore := func() {
		if err := updateResponseRules(context.Background(), cl, originalRules); err != nil {
			t.Errorf("restore DNS response rules: %v", err)
		}
	}
	return cl, dns, restore
}

// TestResponseRulesLiveAnswers configures a wildcard A rule, a wildcard
// CNAME rule, and an exact NXDOMAIN rule, then queries a running CoreDNS
// pod directly to verify the actual DNS answers it returns. The existing
// admission/reconcile test only checks the rendered Corefile and the API
// server's admission decision, not what CoreDNS actually replies.
func TestResponseRulesLiveAnswers(t *testing.T) {
	cl, dns, restore := responseRulesPrereqOrSkip(t)
	defer restore()
	ctx := context.Background()
	originalRules := append([]operatorv1.DNSResponseRule(nil), dns.Spec.ResponseRules...)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	aSuffix := fmt.Sprintf("live-a-%s.invalid", suffix)
	cnameSuffix := fmt.Sprintf("live-cname-%s.invalid", suffix)
	nxdomainName := fmt.Sprintf("live-nxdomain-%s.invalid", suffix)
	address := "203.0.113.50"
	target := fmt.Sprintf("sink-%s.invalid", suffix)

	configured := append(append([]operatorv1.DNSResponseRule(nil), originalRules...),
		operatorv1.DNSResponseRule{
			Name:  "e2e-live-a",
			Query: operatorv1.DNSResponseQuery{Name: "*." + aSuffix},
			Action: operatorv1.DNSResponseAction{Type: operatorv1.DNSResponseActionTypeA,
				A: operatorv1.DNSResponseActionA{Addresses: []operatorv1.IPv4Address{operatorv1.IPv4Address(address)}}},
		},
		operatorv1.DNSResponseRule{
			Name:  "e2e-live-cname",
			Query: operatorv1.DNSResponseQuery{Name: "*." + cnameSuffix},
			Action: operatorv1.DNSResponseAction{Type: operatorv1.DNSResponseActionTypeCNAME,
				CNAME: operatorv1.DNSResponseActionCNAME{Target: target}},
		},
		operatorv1.DNSResponseRule{
			Name:  "e2e-live-nxdomain",
			Query: operatorv1.DNSResponseQuery{Name: nxdomainName},
			Action: operatorv1.DNSResponseAction{Type: operatorv1.DNSResponseActionTypeNXDOMAIN,
				NXDOMAIN: &operatorv1.DNSResponseActionNXDOMAIN{}},
		},
	)
	if err := updateResponseRules(ctx, cl, configured); err != nil {
		t.Fatalf("admit response rules: %v", err)
	}

	pod, err := oneRunningCoreDNSPod(ctx, cl, dns)
	if err != nil {
		t.Fatal(err)
	}

	aHost := "answer." + aSuffix
	if err := wait.PollImmediate(5*time.Second, 5*time.Minute, func() (bool, error) {
		out, err := execInPod(pod.Namespace, pod.Name, "dns", []string{"dig", "@127.0.0.1", "-p", "5353", "+short", aHost, "A"})
		if err != nil {
			return false, nil
		}
		return strings.TrimSpace(out) == address, nil
	}); err != nil {
		t.Errorf("wildcard A rule did not resolve %s to %s: %v", aHost, address, err)
	}

	cnameHost := "answer." + cnameSuffix
	if err := wait.PollImmediate(5*time.Second, 2*time.Minute, func() (bool, error) {
		out, err := execInPod(pod.Namespace, pod.Name, "dns", []string{"dig", "@127.0.0.1", "-p", "5353", "+short", cnameHost, "CNAME"})
		if err != nil {
			return false, nil
		}
		return strings.TrimSpace(out) == target+".", nil
	}); err != nil {
		t.Errorf("wildcard CNAME rule did not resolve %s to %s: %v", cnameHost, target, err)
	}

	if err := wait.PollImmediate(5*time.Second, 2*time.Minute, func() (bool, error) {
		out, err := execInPod(pod.Namespace, pod.Name, "dns", []string{"dig", "@127.0.0.1", "-p", "5353", nxdomainName})
		if err != nil {
			return false, nil
		}
		return strings.Contains(out, "status: NXDOMAIN"), nil
	}); err != nil {
		t.Errorf("exact NXDOMAIN rule did not answer NXDOMAIN for %s: %v", nxdomainName, err)
	}
}

// TestResponseRulesUDPTCPFallback configures an A rule with the maximum
// 8 addresses behind a long wildcard name and verifies that a UDP query
// too small to hold every address gets truncated, and that retrying over
// TCP (dig's default behavior for a truncated response) returns every
// address.
//
// The owner name CoreDNS's template plugin renders is always the
// lowercased canonical query name (see request.Request.Name()), so
// querying in a different case prevents the answer records from
// compressing against the question and pushes the response above the
// classic 512-byte UDP limit even though the records still compress
// against each other.
func TestResponseRulesUDPTCPFallback(t *testing.T) {
	cl, dns, restore := responseRulesPrereqOrSkip(t)
	defer restore()
	ctx := context.Background()
	originalRules := append([]operatorv1.DNSResponseRule(nil), dns.Spec.ResponseRules...)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	longLabel := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60)
	ruleSuffix := fmt.Sprintf("%s.trunc-%s.invalid", longLabel, suffix)
	addresses := make([]operatorv1.IPv4Address, 8)
	for i := range addresses {
		addresses[i] = operatorv1.IPv4Address(fmt.Sprintf("203.0.113.%d", i+1))
	}
	configured := append(append([]operatorv1.DNSResponseRule(nil), originalRules...),
		operatorv1.DNSResponseRule{
			Name:  "e2e-truncation",
			Query: operatorv1.DNSResponseQuery{Name: "*." + ruleSuffix},
			Action: operatorv1.DNSResponseAction{Type: operatorv1.DNSResponseActionTypeA,
				A: operatorv1.DNSResponseActionA{Addresses: addresses}},
		},
	)
	if err := updateResponseRules(ctx, cl, configured); err != nil {
		t.Fatalf("admit response rule: %v", err)
	}

	pod, err := oneRunningCoreDNSPod(ctx, cl, dns)
	if err != nil {
		t.Fatal(err)
	}

	// Uppercasing the query keeps the answer's owner name (always
	// lowercase) from compressing against the question.
	host := strings.ToUpper("query." + ruleSuffix)

	if err := wait.PollImmediate(5*time.Second, 5*time.Minute, func() (bool, error) {
		out, err := execInPod(pod.Namespace, pod.Name, "dns",
			[]string{"dig", "@127.0.0.1", "-p", "5353", "+notcp", "+bufsize=512", "+noall", "+answer", "+comments", host, "A"})
		if err != nil {
			return false, nil
		}
		return strings.Contains(out, "tc") && countAddresses(out, addresses) < len(addresses), nil
	}); err != nil {
		t.Fatalf("UDP response for %s was not truncated: %v", host, err)
	}

	if err := wait.PollImmediate(5*time.Second, 2*time.Minute, func() (bool, error) {
		out, err := execInPod(pod.Namespace, pod.Name, "dns",
			[]string{"dig", "@127.0.0.1", "-p", "5353", "+bufsize=512", "+short", host, "A"})
		if err != nil {
			return false, nil
		}
		return countAddresses(out, addresses) == len(addresses), nil
	}); err != nil {
		t.Fatalf("TCP retry for %s did not return every address: %v", host, err)
	}
}

// TestResponseRulesWebhookSurvivesPodRestart verifies that DNS/default
// writes carrying response rules are rejected fail-closed while the
// response-rules webhook's single pod is unavailable - the same window a
// pod restart during an operator upgrade creates - and that writes
// succeed again once a replacement pod is ready.
//
// This does not flip the DNSTemplatePlugin feature gate or the cluster's
// control plane topology, so it does not cover the webhook's first
// enablement or its removal on an unsupported topology; exercising those
// needs a dedicated cluster/install configuration this suite does not
// control.
func TestResponseRulesWebhookSurvivesPodRestart(t *testing.T) {
	cl, _, restore := responseRulesPrereqOrSkip(t)
	defer restore()
	ctx := context.Background()

	dns := &operatorv1.DNS{}
	if err := cl.Get(ctx, dnsName, dns); err != nil {
		t.Fatal(err)
	}
	originalRules := append([]operatorv1.DNSResponseRule(nil), dns.Spec.ResponseRules...)

	const webhookAppLabel = "dns-response-rules-webhook"
	webhookNamespace := operatorcontroller.DefaultOperatorNamespace
	webhookPods := &corev1.PodList{}
	if err := cl.List(ctx, webhookPods, client.MatchingLabels{"app": webhookAppLabel}, client.InNamespace(webhookNamespace)); err != nil {
		t.Fatal(err)
	}
	if len(webhookPods.Items) == 0 {
		t.Skip("response-rules webhook is not deployed on this cluster")
	}

	trial := func(label string) error {
		query := fmt.Sprintf("restart-%s-%d.invalid", label, time.Now().UnixNano())
		rule := operatorv1.DNSResponseRule{
			Name: "response-rules-e2e-restart", Query: operatorv1.DNSResponseQuery{Name: query},
			Action: operatorv1.DNSResponseAction{Type: operatorv1.DNSResponseActionTypeA,
				A: operatorv1.DNSResponseActionA{Addresses: []operatorv1.IPv4Address{"203.0.113.60"}}},
		}
		return updateResponseRules(ctx, cl, append(append([]operatorv1.DNSResponseRule(nil), originalRules...), rule))
	}

	// Delete the webhook's single pod to open an unavailability window
	// like the one a rolling pod restart (e.g. an operator upgrade)
	// creates. The ValidatingWebhookConfiguration itself is left alone,
	// so failurePolicy: Fail is what should reject writes below.
	for i := range webhookPods.Items {
		if err := cl.Delete(ctx, &webhookPods.Items[i]); err != nil && !apierrors.IsNotFound(err) {
			t.Fatalf("delete webhook pod %s: %v", webhookPods.Items[i].Name, err)
		}
	}

	if err := wait.PollImmediate(1*time.Second, 30*time.Second, func() (bool, error) {
		return trial("down") != nil, nil
	}); err != nil {
		t.Errorf("a write was not rejected while the response-rules webhook was unavailable: %v", err)
	}

	if err := wait.PollImmediate(5*time.Second, 5*time.Minute, func() (bool, error) {
		return trial("up") == nil, nil
	}); err != nil {
		t.Fatalf("writes did not resume once the response-rules webhook pod was ready again: %v", err)
	}
}
