package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/rest"

	"github.com/marcoths/chaperone/internal/audit"
	"github.com/marcoths/chaperone/internal/plan"
)

const deployPath = "/apis/apps/v1/namespaces/demo/deployments/web"

// fakeAPI is a one-deployment API server that honours dryRun.
type fakeAPI struct {
	mu         sync.Mutex
	exists     bool
	generation int
	replicas   int
	// real records requests that would have changed state.
	real []recorded
}

type recorded struct {
	method, path, body string
}

func (a *fakeAPI) object(replicas int) string {
	return fmt.Sprintf(`{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"name":"web","namespace":"demo","uid":"uid-1","resourceVersion":"%d","generation":%d},"spec":{"replicas":%d}}`,
		100+a.generation, a.generation, replicas)
}

func (a *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	dry := r.URL.Query().Get("dryRun") == "All"
	if r.Method == http.MethodDelete && len(body) > 0 {
		// Like the real API server: delete options in the body win and
		// the query is ignored.
		var opts struct{ DryRun []string }
		_ = json.Unmarshal(body, &opts)
		dry = len(opts.DryRun) == 1 && opts.DryRun[0] == "All"
	}
	w.Header().Set("Content-Type", "application/json")

	if r.Method != http.MethodGet && !dry {
		a.real = append(a.real, recorded{r.Method, r.URL.Path, string(body)})
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/eviction"), strings.Contains(r.URL.Path, "accessreviews"):
		fmt.Fprint(w, `{"kind":"Status","status":"Success"}`)
	case r.URL.Path != deployPath:
		fmt.Fprint(w, `{"kind":"Pod","metadata":{"name":"p","uid":"uid-p","resourceVersion":"7"}}`)
	case !a.exists:
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"kind":"Status","status":"Failure","reason":"NotFound","code":404}`)
	case r.Method == http.MethodPatch:
		var patch struct {
			Spec struct{ Replicas int } `json:"spec"`
		}
		_ = json.Unmarshal(body, &patch)
		fmt.Fprint(w, a.object(patch.Spec.Replicas))
		if !dry {
			a.replicas = patch.Spec.Replicas
			a.generation++
		}
	case r.Method == http.MethodDelete:
		fmt.Fprint(w, a.object(a.replicas))
		if !dry {
			a.exists = false
		}
	default:
		fmt.Fprint(w, a.object(a.replicas))
	}
}

func (a *fakeAPI) realRequests() []recorded {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]recorded(nil), a.real...)
}

type holdFixture struct {
	t     *testing.T
	api   *fakeAPI
	plans *plan.Store
	url   string
	audit *bytes.Buffer
}

func newHoldFixture(t *testing.T, mode HoldMode) *holdFixture {
	t.Helper()
	api := &fakeAPI{exists: true, generation: 1, replicas: 2}
	apiSrv := httptest.NewServer(api)
	t.Cleanup(apiSrv.Close)

	plans := plan.NewStore(time.Minute)
	buf := &bytes.Buffer{}
	h, err := NewHandler(Options{
		Upstream: &rest.Config{Host: apiSrv.URL, Impersonate: rest.ImpersonationConfig{UserName: "chaperone-agent"}},
		Agent:    "test-agent",
		Hold:     mode,
		Plans:    plans,
		Audit:    audit.NewLogger(buf),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &holdFixture{t: t, api: api, plans: plans, url: srv.URL, audit: buf}
}

// do returns the status and the Status message (or raw body).
func (f *holdFixture) do(method, path, body string) (int, string) {
	f.t.Helper()
	req, _ := http.NewRequest(method, f.url+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var st struct{ Message string }
	if json.Unmarshal(raw, &st) == nil && st.Message != "" {
		return resp.StatusCode, st.Message
	}
	return resp.StatusCode, string(raw)
}

func (f *holdFixture) onlyPlan(state plan.State) plan.Plan {
	f.t.Helper()
	var match []plan.Plan
	for _, p := range f.plans.List() {
		if p.State == state {
			match = append(match, p)
		}
	}
	if len(match) != 1 {
		f.t.Fatalf("want exactly one %s plan, have %d (all: %+v)", state, len(match), f.plans.List())
	}
	return match[0]
}

func TestDeleteIsHeldUntilApprovedThenAppliedOnce(t *testing.T) {
	f := newHoldFixture(t, HoldDeletes)
	const opts = `{"propagationPolicy":"Background"}`

	status, msg := f.do("DELETE", deployPath, opts)
	if status != http.StatusForbidden || !strings.Contains(msg, "held for approval") {
		t.Fatalf("first delete = %d %q, want a 403 hold", status, msg)
	}
	p := f.onlyPlan(plan.Pending)
	if !strings.Contains(msg, p.ID) {
		t.Errorf("hold message %q does not name plan %s", msg, p.ID)
	}
	if p.Summary != "delete deployments.apps demo/web" {
		t.Errorf("summary = %q", p.Summary)
	}
	if n := len(f.api.realRequests()); n != 0 {
		t.Fatalf("upstream saw %d real mutations before approval", n)
	}

	// Retrying while pending reuses the plan.
	if status, msg = f.do("DELETE", deployPath, opts); status != http.StatusForbidden || !strings.Contains(msg, "still awaiting approval as plan "+p.ID) {
		t.Fatalf("retry while pending = %d %q", status, msg)
	}
	if n := len(f.plans.List()); n != 1 {
		t.Fatalf("retry created a second plan (%d total)", n)
	}

	if _, err := f.plans.Approve(p.ID, "marco"); err != nil {
		t.Fatal(err)
	}
	if status, msg = f.do("DELETE", deployPath, opts); status != http.StatusOK {
		t.Fatalf("approved delete = %d %q, want 200", status, msg)
	}
	real := f.api.realRequests()
	if len(real) != 1 || real[0].method != "DELETE" {
		t.Fatalf("upstream real requests = %+v, want one DELETE", real)
	}
	var sent struct {
		PropagationPolicy string
		Preconditions     struct{ UID, ResourceVersion string }
	}
	if err := json.Unmarshal([]byte(real[0].body), &sent); err != nil {
		t.Fatal(err)
	}
	if sent.PropagationPolicy != "Background" || sent.Preconditions.UID != "uid-1" {
		t.Errorf("forwarded delete options = %s, want original options plus a UID precondition", real[0].body)
	}
	if got, _ := f.plans.Get(p.ID); got.State != plan.Applied || got.AppliedStatus != 200 {
		t.Errorf("plan after apply = %s/%d, want applied/200", got.State, got.AppliedStatus)
	}

	// The approval is spent: the same request needs a new plan. The object
	// is gone, so the dry run's 404 is passed straight through.
	if status, _ = f.do("DELETE", deployPath, opts); status != http.StatusNotFound {
		t.Fatalf("delete after apply = %d, want the upstream 404", status)
	}
	if n := len(f.api.realRequests()); n != 1 {
		t.Fatalf("spent approval forwarded again (%d real requests)", n)
	}
}

func TestApprovalCoversOnlyTheExactRequest(t *testing.T) {
	f := newHoldFixture(t, HoldDeletes)
	f.do("DELETE", deployPath, `{"propagationPolicy":"Background"}`)
	p := f.onlyPlan(plan.Pending)
	if _, err := f.plans.Approve(p.ID, "marco"); err != nil {
		t.Fatal(err)
	}

	status, msg := f.do("DELETE", deployPath, `{"propagationPolicy":"Orphan"}`)
	if status != http.StatusForbidden || !strings.Contains(msg, "held for approval") {
		t.Fatalf("different delete = %d %q, want its own hold", status, msg)
	}
	if n := len(f.api.realRequests()); n != 0 {
		t.Fatalf("a different request used the approval (%d real requests)", n)
	}
}

func TestApprovalIsVoidWhenTargetChanges(t *testing.T) {
	f := newHoldFixture(t, HoldDeletes)
	f.do("DELETE", deployPath, "")
	p := f.onlyPlan(plan.Pending)
	if _, err := f.plans.Approve(p.ID, "marco"); err != nil {
		t.Fatal(err)
	}

	f.api.mu.Lock()
	f.api.generation++ // someone edits the spec after approval
	f.api.mu.Unlock()

	status, msg := f.do("DELETE", deployPath, "")
	if status != http.StatusForbidden || !strings.Contains(msg, "target changed after plan "+p.ID) {
		t.Fatalf("delete after change = %d %q, want a fresh hold", status, msg)
	}
	if got, _ := f.plans.Get(p.ID); got.State != plan.Stale {
		t.Errorf("old plan state = %s, want stale", got.State)
	}
	f.onlyPlan(plan.Pending)
	if n := len(f.api.realRequests()); n != 0 {
		t.Fatalf("stale approval was forwarded (%d real requests)", n)
	}
}

func TestDeleteDryRunCannotBeFakedInTheQuery(t *testing.T) {
	f := newHoldFixture(t, HoldDeletes)

	// The query claims a dry run but the body, which is what the server
	// obeys, does not: this is a real delete and must be held.
	status, msg := f.do("DELETE", deployPath+"?dryRun=All", `{"propagationPolicy":"Background"}`)
	if status != http.StatusForbidden || !strings.Contains(msg, "held for approval") {
		t.Fatalf("delete with query-only dryRun = %d %q, want a hold", status, msg)
	}
	if n := len(f.api.realRequests()); n != 0 {
		t.Fatalf("upstream saw %d real mutations", n)
	}

	// Genuine dry runs pass straight through and change nothing.
	for _, tc := range []struct{ path, body string }{
		{deployPath + "?dryRun=All", ""},
		{deployPath, `{"dryRun":["All"]}`},
	} {
		if status, msg := f.do("DELETE", tc.path, tc.body); status != http.StatusOK {
			t.Errorf("dry-run delete %s %s = %d %q, want 200", tc.path, tc.body, status, msg)
		}
	}
	if n := len(f.api.realRequests()); n != 0 {
		t.Fatalf("upstream saw %d real mutations after dry runs", n)
	}
	if n := len(f.plans.List()); n != 1 {
		t.Fatalf("%d plans, want only the held one", n)
	}
}

func TestDeniedPlanRefusesRetriesWithReason(t *testing.T) {
	f := newHoldFixture(t, HoldDeletes)
	f.do("DELETE", deployPath, "")
	p := f.onlyPlan(plan.Pending)
	if _, err := f.plans.Deny(p.ID, "marco", "web is serving traffic"); err != nil {
		t.Fatal(err)
	}
	status, msg := f.do("DELETE", deployPath, "")
	if status != http.StatusForbidden || !strings.Contains(msg, "was denied: web is serving traffic") {
		t.Fatalf("retry after denial = %d %q", status, msg)
	}
	if n := len(f.api.realRequests()); n != 0 {
		t.Fatalf("denied request was forwarded")
	}
}

func TestHoldModes(t *testing.T) {
	const patch = `{"spec":{"replicas":0}}`
	const eviction = "/api/v1/namespaces/demo/pods/p/eviction"
	const review = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"

	t.Run("deletes mode lets other mutations through", func(t *testing.T) {
		f := newHoldFixture(t, HoldDeletes)
		if status, msg := f.do("PATCH", deployPath, patch); status != http.StatusOK {
			t.Fatalf("patch = %d %q, want 200", status, msg)
		}
		if status, _ := f.do("POST", eviction, `{}`); status != http.StatusForbidden {
			t.Fatalf("eviction = %d, want held", status)
		}
		if p := f.onlyPlan(plan.Pending); p.Summary != "evict pods demo/p" {
			t.Errorf("eviction summary = %q", p.Summary)
		}
	})

	t.Run("mutations mode holds a patch and shows its diff", func(t *testing.T) {
		f := newHoldFixture(t, HoldMutations)
		if status, _ := f.do("PATCH", deployPath, patch); status != http.StatusForbidden {
			t.Fatalf("patch = %d, want held", status)
		}
		p := f.onlyPlan(plan.Pending)
		if !strings.Contains(p.Diff, "-  replicas: 2") || !strings.Contains(p.Diff, "+  replicas: 0") {
			t.Errorf("plan diff does not show the change:\n%s", p.Diff)
		}
		if status, msg := f.do("POST", review, `{}`); status != http.StatusOK {
			t.Errorf("access review = %d %q, want it not held", status, msg)
		}
		if status, msg := f.do("PATCH", deployPath+"?dryRun=All", patch); status != http.StatusOK {
			t.Errorf("agent's own dry run = %d %q, want it not held", status, msg)
		}
		if n := len(f.api.realRequests()); n != 1 { // the review only
			t.Errorf("upstream saw %d real requests, want 1", n)
		}
	})

	t.Run("none holds nothing", func(t *testing.T) {
		f := newHoldFixture(t, HoldNone)
		if status, _ := f.do("DELETE", deployPath, ""); status != http.StatusOK {
			t.Fatalf("delete = %d, want 200", status)
		}
	})
}

func TestHoldIsAudited(t *testing.T) {
	f := newHoldFixture(t, HoldDeletes)
	f.do("DELETE", deployPath, "")
	p := f.onlyPlan(plan.Pending)

	var ev audit.Event
	lines := strings.Split(strings.TrimSpace(f.audit.String()), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Decision != audit.DecisionHold || ev.PlanID != p.ID || ev.Status != http.StatusForbidden {
		t.Errorf("audit event = %+v, want a hold linked to plan %s", ev, p.ID)
	}
}
