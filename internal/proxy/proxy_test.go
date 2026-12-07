package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"k8s.io/client-go/rest"

	"github.com/marcoths/chaperone/internal/audit"
)

type upstream struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.requests = append(u.requests, r)
	u.bodies = append(u.bodies, string(body))
	u.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"kind":"Status","status":"Success"}`))
}

type fixture struct {
	t        *testing.T
	upstream *upstream
	proxy    *httptest.Server
	auditBuf *bytes.Buffer
}

func newFixture(t *testing.T, allowExec bool) *fixture {
	t.Helper()
	up := &upstream{}
	upSrv := httptest.NewServer(up)
	t.Cleanup(upSrv.Close)

	buf := &bytes.Buffer{}
	h, err := NewHandler(Options{
		Upstream: &rest.Config{
			Host:        upSrv.URL,
			BearerToken: "proxy-secret",
			Impersonate: rest.ImpersonationConfig{UserName: "chaperone-agent", Groups: []string{"agents"}},
		},
		Agent:     "test-agent",
		AllowExec: allowExec,
		Audit:     audit.NewLogger(buf),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &fixture{t: t, upstream: up, proxy: srv, auditBuf: buf}
}

func (f *fixture) do(method, path, body string, headers map[string]string) *http.Response {
	f.t.Helper()
	req, err := http.NewRequest(method, f.proxy.URL+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

func (f *fixture) lastEvent() audit.Event {
	f.t.Helper()
	lines := strings.Split(strings.TrimSpace(f.auditBuf.String()), "\n")
	var ev audit.Event
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &ev); err != nil {
		f.t.Fatalf("decoding audit event %q: %v", lines[len(lines)-1], err)
	}
	return ev
}

func TestReadIsForwardedUnderImpersonatedIdentity(t *testing.T) {
	f := newFixture(t, false)
	resp := f.do("GET", "/api/v1/namespaces/demo/pods", "", map[string]string{
		"Authorization": "Bearer agent-supplied",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	if len(f.upstream.requests) != 1 {
		t.Fatalf("upstream saw %d requests, want 1", len(f.upstream.requests))
	}
	if p := f.upstream.requests[0].URL.Path; p != "/api/v1/namespaces/demo/pods" {
		t.Errorf("upstream path = %q, want it unchanged", p)
	}
	got := f.upstream.requests[0].Header
	if v := got.Get("Impersonate-User"); v != "chaperone-agent" {
		t.Errorf("Impersonate-User = %q, want chaperone-agent", v)
	}
	if v := got.Get("Impersonate-Group"); v != "agents" {
		t.Errorf("Impersonate-Group = %q, want agents", v)
	}
	if v := got.Get("Authorization"); v != "Bearer proxy-secret" {
		t.Errorf("Authorization = %q, want the proxy's own credentials", v)
	}

	ev := f.lastEvent()
	if ev.Verb != "list" || ev.Resource != "pods" || ev.Namespace != "demo" {
		t.Errorf("event attributes = %s %s in %s, want list pods in demo", ev.Verb, ev.Resource, ev.Namespace)
	}
	if ev.Decision != audit.DecisionAllow || ev.Status != 200 || ev.Mutating {
		t.Errorf("event = %+v, want allowed non-mutating 200", ev)
	}
	if ev.Agent != "test-agent" || ev.User != "chaperone-agent" {
		t.Errorf("event identity = %s/%s", ev.Agent, ev.User)
	}
	if id := resp.Header.Get(RequestIDHeader); id == "" || id != ev.ID {
		t.Errorf("response request id %q does not match audit id %q", id, ev.ID)
	}
}

func TestImpersonationHeadersAreRejected(t *testing.T) {
	for _, header := range []string{"Impersonate-User", "Impersonate-Group", "Impersonate-Extra-Scopes", "Impersonate-Uid"} {
		t.Run(header, func(t *testing.T) {
			f := newFixture(t, false)
			resp := f.do("GET", "/api/v1/namespaces", "", map[string]string{header: "system:masters"})
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", resp.StatusCode)
			}
			if n := len(f.upstream.requests); n != 0 {
				t.Fatalf("upstream saw %d requests, want 0", n)
			}
			if ev := f.lastEvent(); ev.Decision != audit.DecisionDeny || ev.Status != 403 {
				t.Errorf("event = %+v, want denied 403", ev)
			}
		})
	}
}

func TestStreamingSubresources(t *testing.T) {
	paths := []string{
		"/api/v1/namespaces/demo/pods/web/exec?command=sh",
		"/api/v1/namespaces/demo/pods/web/attach",
		"/api/v1/namespaces/demo/pods/web/portforward",
		"/api/v1/namespaces/demo/services/web/proxy/admin",
		"/api/v1/nodes/node-1/proxy/pods",
	}
	for _, path := range paths {
		t.Run("denied"+path, func(t *testing.T) {
			f := newFixture(t, false)
			if resp := f.do("POST", path, "", nil); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", resp.StatusCode)
			}
			if n := len(f.upstream.requests); n != 0 {
				t.Fatalf("upstream saw %d requests, want 0", n)
			}
		})
	}

	t.Run("allowed with AllowExec", func(t *testing.T) {
		f := newFixture(t, true)
		if resp := f.do("GET", paths[4], "", nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	})

	t.Run("logs are not streaming", func(t *testing.T) {
		f := newFixture(t, false)
		if resp := f.do("GET", "/api/v1/namespaces/demo/pods/web/log", "", nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	})
}

func TestMutationIsHashedAndClassified(t *testing.T) {
	f := newFixture(t, false)
	body := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"}}`
	resp := f.do("POST", "/api/v1/namespaces/demo/configmaps?dryRun=All", body, map[string]string{
		"Content-Type": "application/json",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := f.upstream.bodies[0]; got != body {
		t.Errorf("upstream body = %q, want it unchanged", got)
	}

	sum := sha256.Sum256([]byte(body))
	ev := f.lastEvent()
	if ev.Verb != "create" || !ev.Mutating || !ev.DryRun {
		t.Errorf("event = %+v, want mutating dry-run create", ev)
	}
	if ev.BodyBytes != int64(len(body)) || ev.BodySHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("body recorded as %d bytes %s", ev.BodyBytes, ev.BodySHA256)
	}
}

func TestNonResourcePathsAreNotRedirected(t *testing.T) {
	f := newFixture(t, false)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	for _, path := range []string{"/version", "/openapi/v3", "/apis"} {
		resp, err := client.Get(f.proxy.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, resp.StatusCode)
		}
	}
}

func TestDeleteIsMutating(t *testing.T) {
	f := newFixture(t, false)
	f.do("DELETE", "/apis/apps/v1/namespaces/demo/deployments/web", "", nil)
	ev := f.lastEvent()
	if ev.Verb != "delete" || ev.APIGroup != "apps" || ev.Resource != "deployments" || ev.Name != "web" || !ev.Mutating {
		t.Errorf("event = %+v, want mutating delete of apps/deployments web", ev)
	}
}
