// Package audit writes one JSON line per request that passes through chaperone.
package audit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"sync"
	"time"
)

const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"
	// DecisionHold means the request was parked as a plan awaiting approval.
	DecisionHold = "hold"
)

// Event is a single audited request. Fields mirror the Kubernetes request
// attributes so events can be filtered the same way RBAC rules are written.
type Event struct {
	Time time.Time `json:"time"`
	ID   string    `json:"id"`

	// Agent is the label of the caller; User and Groups are the identity
	// chaperone impersonates upstream on its behalf.
	Agent  string   `json:"agent"`
	User   string   `json:"user"`
	Groups []string `json:"groups,omitempty"`

	Method string `json:"method"`
	Path   string `json:"path"`
	Query  string `json:"query,omitempty"`

	Verb        string `json:"verb"`
	APIGroup    string `json:"apiGroup,omitempty"`
	APIVersion  string `json:"apiVersion,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Subresource string `json:"subresource,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name,omitempty"`

	Mutating bool `json:"mutating"`
	DryRun   bool `json:"dryRun,omitempty"`

	// Decision is chaperone's own verdict. An allowed request can still be
	// rejected upstream (RBAC, admission); that shows up in Status.
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
	// PlanID links a held request, and the retry that later spends its
	// approval, to the plan.
	PlanID string `json:"planId,omitempty"`

	Status     int   `json:"status"`
	DurationMS int64 `json:"durationMs"`

	// Request bodies are hashed, not stored: they can contain Secrets.
	BodyBytes  int64  `json:"bodyBytes,omitempty"`
	BodySHA256 string `json:"bodySha256,omitempty"`
}

// Logger serialises events to a writer as JSON lines.
type Logger struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func NewLogger(w io.Writer) *Logger {
	return &Logger{enc: json.NewEncoder(w)}
}

func (l *Logger) Log(e Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.enc.Encode(e)
}

// NewID returns a short random identifier for correlating an audit event
// with the X-Chaperone-Request-Id response header.
func NewID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
