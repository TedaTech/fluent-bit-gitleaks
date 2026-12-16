package main

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"testing"
	"time"
)

type taggedRecord struct {
	tag    string
	record []byte
}

type kubePod struct {
	namespace, name, container, image, ip, host string
}

type recordStream struct {
	weight int
	next   func(r *rand.Rand, at time.Time) taggedRecord
}

func randomHex(r *rand.Rand, n int) string {
	const digits = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = digits[r.IntN(len(digits))]
	}
	return string(b)
}

func randomUUID(r *rand.Rand) string {
	return randomHex(r, 8) + "-" + randomHex(r, 4) + "-" + randomHex(r, 4) + "-" + randomHex(r, 4) + "-" + randomHex(r, 12)
}

func stableHex(seed string, n int) string {
	h := fnv.New64a()
	h.Write([]byte(seed))
	return randomHex(rand.New(rand.NewPCG(h.Sum64(), 0)), n)
}

func podIP(r *rand.Rand) string {
	return fmt.Sprintf("10.0.%d.%d", r.IntN(16), 2+r.IntN(250))
}

func kubeRecord(at time.Time, p kubePod, log string, merged map[string]any) taggedRecord {
	body := map[string]any{
		"time":                       at.Format(time.RFC3339Nano),
		"stream":                     "stdout",
		"log":                        log,
		"kubernetes_pod_name":        p.name,
		"kubernetes_namespace_name":  p.namespace,
		"kubernetes_pod_id":          stableHex(p.name, 32),
		"kubernetes_pod_ip":          p.ip,
		"kubernetes_host":            p.host,
		"kubernetes_container_name":  p.container,
		"kubernetes_docker_id":       stableHex(p.name+p.container, 64),
		"kubernetes_container_hash":  p.image + "@sha256:" + stableHex(p.image, 64),
		"kubernetes_container_image": p.image,
		"kubernetes_labels":          map[string]any{"app.kubernetes.io/name": p.container, "pod-template-hash": "5f9b88b569"},
		"log_source":                 "container_log",
		"cluster":                    "cozystack",
	}
	for k, v := range merged {
		body[k] = v
	}
	out, _ := json.Marshal(body)
	return taggedRecord{"kube.var.log.containers." + p.name + "_" + p.namespace + "_" + p.container + ".log", out}
}

func envoyAccessRecord(r *rand.Rand, at time.Time) taggedRecord {
	paths := []string{
		"/api/actions/runner.v1.RunnerService/UpdateLog",
		"/api/actions/runner.v1.RunnerService/FetchTask",
		"/tenant-tdtech/platformop/pulls/" + fmt.Sprint(r.IntN(1000)),
		"/api/v1/repos/tenant-tdtech/platformop/commits/" + randomHex(r, 40) + "/status",
		"/assets/css/index.css?v=17.0.3",
	}
	path := paths[r.IntN(len(paths))]
	access := map[string]any{
		":authority":                "git.platform-v1.tedatech.app",
		"bytes_received":            r.IntN(9000),
		"bytes_sent":                r.IntN(90000),
		"connection_termination":    "-",
		"downstream_local_address":  "10.0.9.116:10443",
		"downstream_remote_address": podIP(r) + fmt.Sprintf(":%d", 30000+r.IntN(30000)),
		"duration":                  r.IntN(400),
		"method":                    []string{"GET", "POST"}[r.IntN(2)],
		"protocol":                  "HTTP/2",
		"requested_server_name":     "git.platform-v1.tedatech.app",
		"response_code":             []int{200, 200, 200, 304, 404}[r.IntN(5)],
		"response_code_details":     "via_upstream",
		"response_flags":            "-",
		"route_name":                "httproute/build-forgejo/forgejo-tls/rule/2/match/0/git_platform-v1_tedatech_app",
		"start_time":                at.Format("2006-01-02T15:04:05.000Z"),
		"upstream_cluster":          "httproute/build-forgejo/forgejo-tls/rule/2",
		"upstream_host":             "10.0.8.244:3000",
		"upstream_local_address":    podIP(r) + fmt.Sprintf(":%d", 30000+r.IntN(30000)),
		"user-agent":                []string{"forgejo-runner/v13.3.0", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36", "git/2.47.1"}[r.IntN(3)],
		"x-envoy-origin-path":       path,
		"x-forwarded-for":           podIP(r),
		"x-request-id":              randomUUID(r),
	}
	line, _ := json.Marshal(access)
	pod := kubePod{"envoy-gateway-system", "envoy-envoy-platform-ingress-3978d8e6-q557l", "envoy", "docker.io/envoyproxy/envoy:distroless-v1.36.2", "10.0.9.116", "talos-chg-i8a"}
	return kubeRecord(at, pod, string(line), access)
}

func auditRecord(r *rand.Rand, at time.Time) taggedRecord {
	actors := []struct{ user, namespace, resource, verb, group string }{
		{"system:serviceaccount:system-crossplane:rbac-manager", "system-crossplane", "leases", "update", "coordination.k8s.io"},
		{"system:serviceaccount:cozy-fluxcd:kustomize-controller", "tenant-tdtech", "kustomizations", "patch", "kustomize.toolkit.fluxcd.io"},
		{"system:serviceaccount:system-platform-operators:platform-operators-teda", "tenant-tdconnect", "tedaapps", "get", "platform.teda.tech"},
		{"system:node:talos-chg-i8a", "kube-node-lease", "leases", "update", "coordination.k8s.io"},
		{"system:serviceaccount:security-kyverno:kyverno-admission-controller", "tenant-edunorm", "secrets", "watch", ""},
	}
	a := actors[r.IntN(len(actors))]
	name := fmt.Sprintf("%s-%s", a.resource, randomHex(r, 5))
	body := map[string]any{
		"kind":          "Event",
		"apiVersion":    "audit.k8s.io/v1",
		"level":         "Metadata",
		"auditID":       randomUUID(r),
		"stage":         "ResponseComplete",
		"requestURI":    fmt.Sprintf("/apis/%s/v1/namespaces/%s/%s/%s?timeout=5s", a.group, a.namespace, a.resource, name),
		"verb":          a.verb,
		"user_username": a.user,
		"user_uid":      randomUUID(r),
		"user_groups":   []any{"system:serviceaccounts", "system:serviceaccounts:" + a.namespace, "system:authenticated"},
		"user_extra": map[string]any{
			"authentication.kubernetes.io/credential-id": []any{"JTI=" + randomUUID(r)},
			"authentication.kubernetes.io/node-name":     []any{"talos-qw2-192"},
			"authentication.kubernetes.io/pod-name":      []any{"crossplane-rbac-manager-d98d66c7f-vfztc"},
		},
		"sourceIPs": []any{podIP(r)},
		"userAgent": "crossplane/v0.0.0 (linux/amd64) kubernetes/$Format/leader-election",
		"objectRef": map[string]any{
			"resource": a.resource, "namespace": a.namespace, "name": name, "uid": randomUUID(r),
			"apiGroup": a.group, "apiVersion": "v1", "resourceVersion": fmt.Sprint(738000000 + r.IntN(999999)),
		},
		"responseStatus":           map[string]any{"metadata": map[string]any{}, "code": 200},
		"requestReceivedTimestamp": at.Format(time.RFC3339Nano),
		"stageTimestamp":           at.Add(3 * time.Millisecond).Format(time.RFC3339Nano),
		"annotations": map[string]any{
			"authorization.k8s.io/decision": "allow",
			"authorization.k8s.io/reason":   fmt.Sprintf("RBAC: allowed by ClusterRoleBinding %q of ClusterRole %q to ServiceAccount %q", a.namespace, a.namespace, a.user),
		},
		"log_source": "audit_log",
		"cluster":    "cozystack",
	}
	out, _ := json.Marshal(body)
	return taggedRecord{"audit.var.log.audit.kube.kube-apiserver.log", out}
}

func klogRecord(pod kubePod, format string) func(r *rand.Rand, at time.Time) taggedRecord {
	return func(r *rand.Rand, at time.Time) taggedRecord {
		line := fmt.Sprintf("I%s       1 "+format, at.Format("0102 15:04:05.000000"), "tenant-"+[]string{"tdtech", "edunorm", "tdconnect"}[r.IntN(3)], "app-"+randomHex(r, 6))
		return kubeRecord(at, pod, line, nil)
	}
}

func forgejoRouterRecord(r *rand.Rand, at time.Time) taggedRecord {
	line := fmt.Sprintf("%s ...eb/routing/logger.go:109:func1() [I] router: completed POST /api/actions/runner.v1.RunnerService/UpdateTask for %s:%d, 200 OK in %.1fms @ <autogenerated>:1(http.Handler.ServeHTTP-fm)",
		at.Format("2006/01/02 15:04:05"), podIP(r), 30000+r.IntN(30000), 50+r.Float64()*150)
	pod := kubePod{"build-forgejo", "forgejo-7684fdc85f-wxc7s", "forgejo", "code.forgejo.org/forgejo/forgejo:17.0.3-rootless", "10.0.8.244", "talos-rfz-uer"}
	return kubeRecord(at, pod, line, nil)
}

func shipwrightWebhookRecord(r *rand.Rand, at time.Time) taggedRecord {
	merged := map[string]any{
		"level":  "info",
		"ts":     at.Format(time.RFC3339),
		"logger": "shp-build-webhook",
		"msg":    []string{"conversion response", "converting BuildStrategy from beta to alpha", "converting custom resource"}[r.IntN(3)],
		"status": "Success",
		"uid":    randomUUID(r),
	}
	line, _ := json.Marshal(merged)
	pod := kubePod{"build-shipwright", "shipwright-build-webhook-6d9c8b7f4-2xkqz", "shipwright-build-webhook", "ghcr.io/shipwright-io/build/shipwright-build-webhook:v0.17.0", "10.0.9.31", "talos-chg-i8a"}
	return kubeRecord(at, pod, string(line), merged)
}

func nodeKernelRecord(r *rand.Rand, at time.Time) taggedRecord {
	body := map[string]any{
		"facility":   "kern",
		"severity":   "info",
		"msg":        fmt.Sprintf("lxc%s: Caught tx_queue_len zero misconfig", randomHex(r, 12)),
		"unit":       "kernel",
		"node":       "talos-khf-kza",
		"log_source": "node_log",
		"cluster":    "cozystack",
	}
	out, _ := json.Marshal(body)
	return taggedRecord{"node.kernel", out}
}

func leakingRecord(r *rand.Rand, at time.Time) taggedRecord {
	pod := kubePod{"tenant-tdtech", "worker-6b7c9d-x2v4p", "worker", "git.platform-v1.tedatech.app/tenant-tdtech/worker:main", "10.0.3.17", "talos-qw2-192"}
	leaks := []string{
		"connecting with api_key=" + apiSecret,
		"using credentials " + awsKey,
		`remote s3 secrets:{key:"secret-key" value:"` + s3Secret + `"}`,
	}
	return kubeRecord(at, pod, leaks[r.IntN(len(leaks))], nil)
}

func realisticRecordMix(n int) []taggedRecord {
	streams := []recordStream{
		{112, envoyAccessRecord},
		{87, auditRecord},
		{53, klogRecord(kubePod{"cozy-goldilocks", "goldilocks-controller-7d8f9c6b5-k2m4n", "goldilocks", "us-docker.pkg.dev/fairwinds-ops/oss/goldilocks:v4.14.1", "10.0.9.88", "talos-chg-i8a"}, `controller.go:183] "Reconciling" namespace=%q deployment=%q`)},
		{51, forgejoRouterRecord},
		{24, shipwrightWebhookRecord},
		{22, klogRecord(kubePod{"vertical-pod-autoscaler", "vertical-pod-autoscaler-admission-controller-5f9b88b569-469rt", "admission-controller", "registry.k8s.io/autoscaling/vpa-admission-controller:1.8.1", "10.0.9.152", "talos-chg-i8a"}, `handler.go:81] "Admitting pod" pod="%s/%s-%%"`)},
		{20, nodeKernelRecord},
		{3, leakingRecord},
	}
	total := 0
	for _, s := range streams {
		total += s.weight
	}
	r := rand.New(rand.NewPCG(1, 2))
	at := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	mix := make([]taggedRecord, 0, n)
	for len(mix) < n {
		at = at.Add(time.Duration(r.IntN(4000)) * time.Microsecond)
		pick := r.IntN(total)
		for _, s := range streams {
			if pick < s.weight {
				mix = append(mix, s.next(r, at))
				break
			}
			pick -= s.weight
		}
	}
	return mix
}

func unoptimizedScrubber(t testing.TB) *Scrubber {
	s, err := NewScrubber()
	if err != nil {
		t.Fatal(err)
	}
	s.secretKeywords = nil
	s.secretFree = newKnownCleanTexts(0)
	s.piiFree = newKnownCleanTexts(0)
	return s
}

func TestScrubRealisticMixMatchesUnoptimizedScrubber(t *testing.T) {
	optimized, err := NewScrubber()
	if err != nil {
		t.Fatal(err)
	}
	if optimized.secretKeywords == nil {
		t.Fatal("keyword gate disabled for the shipped rules")
	}
	reference := unoptimizedScrubber(t)
	redacted := 0
	for i, rec := range realisticRecordMix(4000) {
		want := string(reference.Scrub(rec.tag, rec.record))
		if got := string(optimized.Scrub(rec.tag, rec.record)); got != want {
			t.Fatalf("record %d (%s) differs:\n got %s\nwant %s", i, rec.tag, got, want)
		}
		if want != string(rec.record) {
			redacted++
		}
	}
	if redacted == 0 {
		t.Fatal("mix exercised no redaction")
	}
}

func BenchmarkScrubRealisticMix(b *testing.B) {
	mix := realisticRecordMix(20000)
	for _, variant := range []struct {
		name     string
		scrubber func(testing.TB) *Scrubber
	}{
		{"unoptimized", unoptimizedScrubber},
		{"shipped", func(t testing.TB) *Scrubber {
			s, err := NewScrubber()
			if err != nil {
				t.Fatal(err)
			}
			return s
		}},
	} {
		b.Run(variant.name, func(b *testing.B) {
			s := variant.scrubber(b)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if i > 0 && i%len(mix) == 0 {
					b.StopTimer()
					s = variant.scrubber(b)
					b.StartTimer()
				}
				rec := mix[i%len(mix)]
				s.Scrub(rec.tag, rec.record)
			}
		})
	}
}
