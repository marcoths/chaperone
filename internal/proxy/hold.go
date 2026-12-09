package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/marcoths/chaperone/internal/audit"
	"github.com/marcoths/chaperone/internal/plan"
)

// HoldMode selects which mutations wait for a human.
type HoldMode string

const (
	// HoldDeletes holds deletes, collection deletes and evictions.
	HoldDeletes HoldMode = "deletes"
	// HoldMutations holds every change to a stored object.
	HoldMutations HoldMode = "mutations"
	HoldNone      HoldMode = "none"
)

func ParseHoldMode(s string) (HoldMode, error) {
	switch m := HoldMode(s); m {
	case HoldDeletes, HoldMutations, HoldNone:
		return m, nil
	}
	return "", fmt.Errorf("unknown hold mode %q: want deletes, mutations or none", s)
}

// maxHeldBody matches the API server's own request size limit.
const maxHeldBody = 3 << 20

// reviewResources are POSTed but store nothing: they answer a question
// about identity or access.
var reviewResources = sets.New(
	"selfsubjectreviews", "selfsubjectaccessreviews", "selfsubjectrulesreviews",
	"subjectaccessreviews", "localsubjectaccessreviews", "tokenreviews",
)

// holds reports whether a request must be approved before it is forwarded.
func (h *Handler) holds(r *http.Request, info *request.RequestInfo, dryRun bool) bool {
	if !info.IsResourceRequest || !isMutating(r.Method) || dryRun {
		return false
	}
	if h.opts.Hold == HoldNone || h.opts.Hold == "" {
		return false
	}
	// Streaming subresources are governed by AllowExec and cannot be
	// planned.
	if streamingSubresources.Has(info.Subresource) || reviewResources.Has(info.Resource) {
		return false
	}
	switch h.opts.Hold {
	case HoldMutations:
		return true
	case HoldDeletes:
		return removes(info)
	}
	return false
}

// removes reports whether the request takes objects away. An eviction is a
// create on a subresource, but its effect is a delete.
func removes(info *request.RequestInfo) bool {
	return info.Verb == "delete" || info.Verb == "deletecollection" || info.Subresource == "eviction"
}

// serveHeld answers a request that needs approval: it forwards it if an
// approval for exactly this request is waiting and still valid, and
// otherwise parks it as a plan. It returns the response status.
func (h *Handler) serveHeld(w http.ResponseWriter, r *http.Request, info *request.RequestInfo, ev *audit.Event) int {
	gr := schema.GroupResource{Group: info.APIGroup, Resource: info.Resource}
	refuse := func(format string, args ...any) int {
		msg := fmt.Sprintf(format, args...)
		ev.Reason = msg
		writeStatus(w, apierrors.NewForbidden(gr, info.Name, errors.New("chaperone: "+msg)))
		return http.StatusForbidden
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxHeldBody+1))
	if err != nil {
		ev.Decision, ev.Reason = audit.DecisionDeny, "reading request body: "+err.Error()
		writeStatus(w, apierrors.NewBadRequest(ev.Reason))
		return http.StatusBadRequest
	}
	if len(body) > maxHeldBody {
		ev.Decision, ev.Reason = audit.DecisionDeny, "request body too large to plan"
		writeStatus(w, apierrors.NewRequestEntityTooLargeError(ev.Reason))
		return http.StatusRequestEntityTooLarge
	}
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		ev.BodyBytes, ev.BodySHA256 = int64(len(body)), hex.EncodeToString(sum[:])
	}
	if r.Method == http.MethodDelete && deleteIsDryRun(r, body) {
		// Only now, with the body read, is it certain nothing will change.
		ev.DryRun, ev.Decision = true, audit.DecisionAllow
		setBody(r, body)
		return h.forward(w, r)
	}
	hash := requestHash(r, body)

	var superseded string
	if prev, ok := h.opts.Plans.Live(hash); ok {
		ev.PlanID = prev.ID
		switch prev.State {
		case plan.Pending:
			ev.Decision = audit.DecisionHold
			return refuse("still awaiting approval as plan %s: %s", prev.ID, prev.Summary)
		case plan.Denied:
			ev.Decision = audit.DecisionDeny
			if prev.Reason != "" {
				return refuse("plan %s was denied: %s", prev.ID, prev.Reason)
			}
			return refuse("plan %s was denied", prev.ID)
		case plan.Approved:
			now, err := h.inspect(r.Context(), r, info)
			if err == nil && now.fingerprint == prev.Fingerprint && h.opts.Plans.Spend(prev.ID) {
				ev.Decision = audit.DecisionAllow
				setBody(r, bindDelete(r, info, body, prev.Target))
				status := h.forward(w, r)
				h.opts.Plans.RecordOutcome(prev.ID, status)
				slog.Info("plan applied", "plan", prev.ID, "status", status)
				return status
			}
			// The approval described a target that has since changed.
			h.opts.Plans.MarkStale(prev.ID)
			superseded = prev.ID
		}
	}

	p, passthrough, err := h.makePlan(r, info, body, hash)
	if err != nil {
		ev.Decision, ev.Reason = audit.DecisionDeny, "could not plan request: "+err.Error()
		writeStatus(w, apierrors.NewServiceUnavailable("chaperone: "+ev.Reason))
		return http.StatusServiceUnavailable
	}
	if passthrough != nil {
		// The dry run was rejected, so the real request would be too.
		// Nothing to approve: hand the agent the server's own answer.
		ev.Decision, ev.Reason = audit.DecisionAllow, "rejected by dry run; not held"
		if passthrough.contentType != "" {
			w.Header().Set("Content-Type", passthrough.contentType)
		}
		w.WriteHeader(passthrough.status)
		_, _ = w.Write(passthrough.body)
		return passthrough.status
	}

	p.Agent, p.User = ev.Agent, ev.User
	p = h.opts.Plans.Add(p)
	ev.Decision, ev.PlanID = audit.DecisionHold, p.ID
	slog.Info("plan held", "plan", p.ID, "summary", p.Summary, "approve", "chaperone approve "+p.ID)

	if superseded != "" {
		return refuse("the target changed after plan %s was approved; held again as plan %s: %s. Retry this exact request once it is approved", superseded, p.ID, p.Summary)
	}
	return refuse("held for approval as plan %s: %s. Retry this exact request once it is approved", p.ID, p.Summary)
}

// makePlan inspects the target and dry-runs the request. If the dry run is
// rejected it returns that response instead of a plan.
func (h *Handler) makePlan(r *http.Request, info *request.RequestInfo, body []byte, hash string) (plan.Plan, *upstreamResponse, error) {
	cur, err := h.inspect(r.Context(), r, info)
	if err != nil {
		return plan.Plan{}, nil, err
	}

	q := r.URL.Query()
	q.Set("dryRun", "All")
	header := http.Header{}
	dryBody := body
	if r.Method == http.MethodDelete {
		// The query alone would be ignored if the delete carries options.
		dryBody = dryRunDeleteOptions(r, body)
		header.Set("Content-Type", "application/json")
	} else if ct := r.Header.Get("Content-Type"); ct != "" {
		header.Set("Content-Type", ct)
	}
	dry, err := h.call(r.Context(), r.Method, r.URL.Path, q.Encode(), header, dryBody)
	if err != nil {
		return plan.Plan{}, nil, fmt.Errorf("dry run: %w", err)
	}
	if dry.status >= 400 {
		return plan.Plan{}, dry, nil
	}

	p := plan.Plan{
		Verb:        info.Verb,
		APIGroup:    info.APIGroup,
		APIVersion:  info.APIVersion,
		Resource:    info.Resource,
		Subresource: info.Subresource,
		Namespace:   info.Namespace,
		Name:        info.Name,
		Method:      r.Method,
		Path:        r.URL.Path,
		Query:       r.URL.RawQuery,
		RequestHash: hash,
		Fingerprint: cur.fingerprint,
		Target:      cur.target,
		Summary:     summarize(info, cur),
	}
	if !removes(info) {
		// A removal has no "after"; anything else shows what would change.
		if p.Diff, err = plan.Diff(cur.object, dry.body); err != nil {
			slog.Warn("could not diff plan", "err", err)
		}
	}
	return p, nil, nil
}

// current is what a request's target looks like right now.
type current struct {
	// fingerprint changes when the target changes in a way that would
	// invalidate an approval. Empty when there is no existing target.
	fingerprint string
	target      *plan.ObjectRef
	object      []byte
	// names lists the members of a collection target.
	names []string
}

type objectMeta struct {
	Metadata struct {
		Name            string `json:"name"`
		UID             string `json:"uid"`
		ResourceVersion string `json:"resourceVersion"`
		Generation      int64  `json:"generation"`
	} `json:"metadata"`
}

// inspect reads the request's target as the agent identity.
func (h *Handler) inspect(ctx context.Context, r *http.Request, info *request.RequestInfo) (current, error) {
	accept := http.Header{"Accept": []string{"application/json"}}

	if info.Verb == "deletecollection" {
		// The same selectors the delete would use pick the same objects.
		q := url.Values{}
		for _, k := range []string{"labelSelector", "fieldSelector"} {
			if v := r.URL.Query().Get(k); v != "" {
				q.Set(k, v)
			}
		}
		resp, err := h.call(ctx, http.MethodGet, r.URL.Path, q.Encode(), accept, nil)
		if err != nil {
			return current{}, fmt.Errorf("listing targets: %w", err)
		}
		if resp.status != http.StatusOK {
			return current{}, nil
		}
		var list struct {
			Items []objectMeta `json:"items"`
		}
		if err := json.Unmarshal(resp.body, &list); err != nil {
			return current{}, fmt.Errorf("decoding target list: %w", err)
		}
		var cur current
		uids := make([]string, 0, len(list.Items))
		for _, it := range list.Items {
			uids = append(uids, it.Metadata.UID)
			cur.names = append(cur.names, it.Metadata.Name)
		}
		sort.Strings(uids)
		sort.Strings(cur.names)
		// The approval covers this set of objects, whatever their status.
		sum := sha256.Sum256([]byte(strings.Join(uids, ",")))
		cur.fingerprint = "set:" + hex.EncodeToString(sum[:8])
		return cur, nil
	}

	if info.Name == "" {
		return current{}, nil // a create: no existing target
	}
	// A subresource (scale, status, eviction) is a view of its parent. The
	// parent is what the approval binds to: it carries the generation, and
	// some subresources cannot be read at all.
	path := r.URL.Path
	if info.Subresource != "" {
		path = strings.TrimSuffix(path, "/"+info.Subresource)
	}
	resp, err := h.call(ctx, http.MethodGet, path, "", accept, nil)
	if err != nil {
		return current{}, fmt.Errorf("reading target: %w", err)
	}
	if resp.status != http.StatusOK {
		// Missing or unreadable. The dry run decides what happens next;
		// without a readable target there is nothing to bind to.
		return current{}, nil
	}
	var obj objectMeta
	if err := json.Unmarshal(resp.body, &obj); err != nil {
		return current{}, fmt.Errorf("decoding target: %w", err)
	}
	cur := current{object: resp.body, target: &plan.ObjectRef{UID: obj.Metadata.UID}}
	if info.Subresource != "" && !removes(info) {
		// Diff like against like: the dry run answers with the subresource.
		cur.object = nil
		if view, err := h.call(ctx, http.MethodGet, r.URL.Path, "", accept, nil); err == nil && view.status == http.StatusOK {
			cur.object = view.body
		}
	}
	if obj.Metadata.Generation > 0 {
		// Generation moves only when the spec does, so status churn from
		// controllers does not invalidate an approval.
		cur.fingerprint = fmt.Sprintf("%s/gen:%d", obj.Metadata.UID, obj.Metadata.Generation)
	} else {
		cur.fingerprint = fmt.Sprintf("%s/rv:%s", obj.Metadata.UID, obj.Metadata.ResourceVersion)
		cur.target.ResourceVersion = obj.Metadata.ResourceVersion
	}
	return cur, nil
}

func summarize(info *request.RequestInfo, cur current) string {
	what := info.Resource
	if info.APIGroup != "" {
		what += "." + info.APIGroup
	}
	if info.Subresource != "" {
		what += "/" + info.Subresource
	}
	verb := info.Verb
	if info.Subresource == "eviction" {
		verb, what = "evict", info.Resource
	}

	if info.Verb == "deletecollection" {
		scope := "in all namespaces"
		if info.Namespace != "" {
			scope = "in " + info.Namespace
		}
		names := cur.names
		more := ""
		if len(names) > 5 {
			more = fmt.Sprintf(", and %d more", len(names)-5)
			names = names[:5]
		}
		return fmt.Sprintf("delete %d %s %s (%s%s)", len(cur.names), what, scope, strings.Join(names, ", "), more)
	}

	target := info.Name
	if info.Namespace != "" && info.Resource != "namespaces" {
		if target == "" {
			target = "in " + info.Namespace
		} else {
			target = info.Namespace + "/" + target
		}
	}
	return strings.TrimSpace(fmt.Sprintf("%s %s %s", verb, what, target))
}

// queryDryRun reports whether the query asks for a dry run. The API server
// rejects any value other than All, so anything else is not treated as dry.
func queryDryRun(q url.Values) bool {
	values := q["dryRun"]
	if len(values) == 0 {
		return false
	}
	for _, v := range values {
		if v != "All" {
			return false
		}
	}
	return true
}

// deleteIsDryRun reports whether a DELETE is certain to change nothing.
// The API server reads delete options from the body when there is one and
// ignores the query entirely, so "?dryRun=All" with a body that does not
// repeat it is a real delete.
func deleteIsDryRun(r *http.Request, body []byte) bool {
	if len(body) == 0 {
		return queryDryRun(r.URL.Query())
	}
	var opts struct {
		DryRun []string `json:"dryRun"`
	}
	// A body that is not JSON (protobuf) cannot be checked: assume real.
	if err := json.Unmarshal(body, &opts); err != nil {
		return false
	}
	return len(opts.DryRun) == 1 && opts.DryRun[0] == "All"
}

// dryRunDeleteOptions returns delete options that are a dry run whatever
// the agent sent: its own options with dryRun forced on, or minimal ones if
// its body cannot be rewritten.
func dryRunDeleteOptions(r *http.Request, body []byte) []byte {
	opts := map[string]any{}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &opts); err != nil {
			opts = map[string]any{}
		}
	}
	if len(opts) == 0 {
		opts = map[string]any{"kind": "DeleteOptions", "apiVersion": "v1"}
	}
	opts["dryRun"] = []string{"All"}
	out, _ := json.Marshal(opts)
	return out
}

// requestHash identifies a request by everything that decides its effect.
func requestHash(r *http.Request, body []byte) string {
	hsh := sha256.New()
	// Encode sorts query keys, so parameter order does not matter.
	fmt.Fprintf(hsh, "%s\n%s\n%s\n%s\n", r.Method, r.URL.Path, r.URL.Query().Encode(), r.Header.Get("Content-Type"))
	hsh.Write(body)
	return hex.EncodeToString(hsh.Sum(nil))
}

// bindDelete makes an approved delete conditional on the object it was
// approved for, so the API server itself refuses if the object was
// replaced (or, where no generation exists, modified) in the meantime.
// Bodies it cannot rewrite are returned unchanged; the fingerprint check
// before forwarding still applies to those.
func bindDelete(r *http.Request, info *request.RequestInfo, body []byte, target *plan.ObjectRef) []byte {
	if info.Verb != "delete" || info.Subresource != "" || target == nil {
		return body
	}
	opts := map[string]any{"kind": "DeleteOptions", "apiVersion": "v1"}
	if len(body) > 0 {
		if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
			return body
		}
		if err := json.Unmarshal(body, &opts); err != nil {
			return body
		}
	}
	pre := map[string]any{"uid": target.UID}
	if target.ResourceVersion != "" {
		pre["resourceVersion"] = target.ResourceVersion
	}
	opts["preconditions"] = pre
	out, err := json.Marshal(opts)
	if err != nil {
		return body
	}
	r.Header.Set("Content-Type", "application/json")
	return out
}

func setBody(r *http.Request, body []byte) {
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
}

type upstreamResponse struct {
	status      int
	contentType string
	body        []byte
}

// call makes one of chaperone's own requests upstream, as the agent
// identity.
func (h *Handler) call(ctx context.Context, method, path, rawQuery string, header http.Header, body []byte) (*upstreamResponse, error) {
	u := *h.target
	u.Path = strings.TrimSuffix(h.target.Path, "/") + path
	u.RawQuery = rawQuery
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &upstreamResponse{status: resp.StatusCode, contentType: resp.Header.Get("Content-Type"), body: out}, nil
}
