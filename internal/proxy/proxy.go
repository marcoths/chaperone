// Package proxy implements the chaperone API-server proxy: every request is
// classified, checked, forwarded under an impersonated identity and audited.
package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilnet "k8s.io/apimachinery/pkg/util/net"
	k8sproxy "k8s.io/apimachinery/pkg/util/proxy"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/transport"

	"github.com/marcoths/chaperone/internal/audit"
	"github.com/marcoths/chaperone/internal/plan"
)

// RequestIDHeader is set on every response so callers can find the matching
// audit event.
const RequestIDHeader = "X-Chaperone-Request-Id"

// streamingSubresources open a channel into a workload or node rather than
// acting on an API object, so nothing about them can be planned or diffed.
var streamingSubresources = sets.New("exec", "attach", "portforward", "proxy")

type Options struct {
	// Upstream is the real cluster connection. Its Impersonate field must be
	// set: that identity is what the agent acts as.
	Upstream *rest.Config
	// Agent is a label for the caller, recorded in the audit log.
	Agent string
	// AllowExec permits exec, attach, port-forward and proxy subresources.
	AllowExec bool
	// Hold selects which mutations wait for approval; Plans stores them.
	Hold  HoldMode
	Plans *plan.Store
	Audit *audit.Logger
}

type Handler struct {
	opts     Options
	upstream http.Handler
	resolver *request.RequestInfoFactory
	// target and client are for chaperone's own upstream calls (reading
	// the current object, dry runs); they carry the same identity.
	target *url.URL
	client *http.Client
}

func NewHandler(opts Options) (*Handler, error) {
	if opts.Upstream.Impersonate.UserName == "" {
		return nil, fmt.Errorf("upstream config has no impersonated user")
	}
	// The upgrade-aware handler answers GETs with a redirect when the target
	// path is empty, so the target always carries at least "/".
	host := opts.Upstream.Host
	if !strings.HasSuffix(host, "/") {
		host += "/"
	}
	target, err := url.Parse(host)
	if err != nil {
		return nil, fmt.Errorf("parsing upstream host: %w", err)
	}
	rt, err := rest.TransportFor(opts.Upstream)
	if err != nil {
		return nil, fmt.Errorf("building upstream transport: %w", err)
	}
	upgradeRT, err := upgradeTransport(opts.Upstream)
	if err != nil {
		return nil, fmt.Errorf("building upgrade transport: %w", err)
	}

	up := k8sproxy.NewUpgradeAwareHandler(target, rt, false, false, errorResponder{})
	up.UpgradeTransport = upgradeRT
	up.UseRequestLocation = true
	up.UseLocationHost = true
	up.AppendLocationPath = strings.Trim(target.Path, "/") != ""

	if opts.Plans == nil {
		opts.Plans = plan.NewStore(15 * time.Minute)
	}
	return &Handler{
		opts:     opts,
		upstream: up,
		target:   target,
		client:   &http.Client{Transport: rt, Timeout: 30 * time.Second},
		resolver: &request.RequestInfoFactory{
			APIPrefixes:          sets.NewString("api", "apis"),
			GrouplessAPIPrefixes: sets.NewString("api"),
		},
	}, nil
}

// upgradeTransport builds the HTTP/1.1 transport used for connection
// upgrades (exec, port-forward), carrying the same credentials and
// impersonation as the normal transport.
func upgradeTransport(cfg *rest.Config) (k8sproxy.UpgradeRequestRoundTripper, error) {
	tc, err := cfg.TransportConfig()
	if err != nil {
		return nil, err
	}
	tlsConfig, err := transport.TLSConfigFor(tc)
	if err != nil {
		return nil, err
	}
	rt := utilnet.SetOldTransportDefaults(&http.Transport{
		TLSClientConfig: tlsConfig,
		DialContext:     (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	})
	wrap, err := transport.HTTPWrappersForConfig(tc, k8sproxy.MirrorRequest)
	if err != nil {
		return nil, err
	}
	return k8sproxy.NewUpgradeRequestRoundTripper(rt, wrap), nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ev := audit.Event{
		Time:   start.UTC(),
		ID:     audit.NewID(),
		Agent:  h.opts.Agent,
		User:   h.opts.Upstream.Impersonate.UserName,
		Groups: h.opts.Upstream.Impersonate.Groups,
		Method: r.Method,
		Path:   r.URL.Path,
		Query:  r.URL.RawQuery,
	}
	w.Header().Set(RequestIDHeader, ev.ID)

	finish := func(status int) {
		ev.Status = status
		ev.DurationMS = time.Since(start).Milliseconds()
		if err := h.opts.Audit.Log(ev); err != nil {
			slog.Error("writing audit event", "err", err, "id", ev.ID)
		}
	}

	info, err := h.resolver.NewRequestInfo(r)
	if err != nil {
		ev.Decision, ev.Reason = audit.DecisionDeny, "unparseable request: "+err.Error()
		writeStatus(w, apierrors.NewBadRequest(ev.Reason))
		finish(http.StatusBadRequest)
		return
	}
	ev.Verb = info.Verb
	ev.Mutating = isMutating(r.Method)
	// A DELETE with a body takes its options from the body, so the query
	// says nothing there; serveHeld looks inside when it matters.
	ev.DryRun = queryDryRun(r.URL.Query()) && !(r.Method == http.MethodDelete && r.ContentLength != 0)
	if info.IsResourceRequest {
		ev.APIGroup, ev.APIVersion = info.APIGroup, info.APIVersion
		ev.Resource, ev.Subresource = info.Resource, info.Subresource
		ev.Namespace, ev.Name = info.Namespace, info.Name
	}

	if reason := h.denyReason(r, info); reason != "" {
		ev.Decision, ev.Reason = audit.DecisionDeny, reason
		gr := schema.GroupResource{Group: info.APIGroup, Resource: info.Resource}
		writeStatus(w, apierrors.NewForbidden(gr, info.Name, fmt.Errorf("chaperone: %s (request %s)", reason, ev.ID)))
		finish(http.StatusForbidden)
		return
	}
	ev.Decision = audit.DecisionAllow

	// The proxy's own credentials are the only ones that go upstream.
	r.Header.Del("Authorization")

	if h.holds(r, info, ev.DryRun) {
		finish(h.serveHeld(w, r, info, &ev))
		return
	}

	var body *hashingBody
	if ev.Mutating && r.Body != nil && r.Body != http.NoBody {
		body = &hashingBody{ReadCloser: r.Body, hash: sha256.New()}
		r.Body = body
	}

	status := h.forward(w, r)

	if body != nil && body.n > 0 {
		ev.BodyBytes = body.n
		ev.BodySHA256 = hex.EncodeToString(body.hash.Sum(nil))
	}
	finish(status)
}

// forward sends the request upstream and returns the response status.
func (h *Handler) forward(w http.ResponseWriter, r *http.Request) int {
	sw := &statusWriter{ResponseWriter: w}
	h.upstream.ServeHTTP(sw, r)
	return sw.code()
}

// denyReason returns why chaperone itself refuses a request, or "" to
// forward it. Upstream RBAC and admission still apply to forwarded requests.
func (h *Handler) denyReason(r *http.Request, info *request.RequestInfo) string {
	for name := range r.Header {
		if strings.HasPrefix(strings.ToLower(name), "impersonate-") {
			// client-go leaves an existing Impersonate-User header alone, so
			// forwarding it would let the agent pick its own identity.
			return "impersonation headers are not allowed through the proxy"
		}
	}
	if info.IsResourceRequest && streamingSubresources.Has(info.Subresource) && !h.opts.AllowExec {
		return fmt.Sprintf("%s/%s is disabled; start chaperone with --allow-exec to permit it", info.Resource, info.Subresource)
	}
	return ""
}

func isMutating(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

func writeStatus(w http.ResponseWriter, err *apierrors.StatusError) {
	st := err.Status()
	st.TypeMeta = metav1.TypeMeta{Kind: "Status", APIVersion: "v1"}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(int(st.Code))
	_ = json.NewEncoder(w).Encode(st)
}

// errorResponder reports failures to reach the upstream API server.
type errorResponder struct{}

func (errorResponder) Error(w http.ResponseWriter, _ *http.Request, err error) {
	slog.Error("upstream request failed", "err", err)
	writeStatus(w, apierrors.NewServiceUnavailable("chaperone: upstream API server unreachable: "+err.Error()))
}

// hashingBody hashes a request body as it streams upstream, so nothing is
// buffered.
type hashingBody struct {
	io.ReadCloser
	hash hash.Hash
	n    int64
}

func (b *hashingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.hash.Write(p[:n])
	b.n += int64(n)
	return n, err
}
