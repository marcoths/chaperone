// Package plan holds mutations that are waiting for a human decision.
//
// A plan describes exactly one request. Approval is bound to that request
// (by hash) and to the state of its target when the plan was made (by
// fingerprint), and it can be used once.
package plan

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

type State string

const (
	Pending  State = "pending"
	Approved State = "approved"
	Denied   State = "denied"
	// Applied means the approval was spent: the request was forwarded.
	Applied State = "applied"
	// Stale means the target changed after the plan was made, so the
	// approval no longer describes what would happen.
	Stale   State = "stale"
	Expired State = "expired"
)

var (
	ErrNotFound   = errors.New("plan not found")
	ErrNotPending = errors.New("plan is not pending")
)

// Plan is the unit a human approves and, later, that analyzers and policy
// evaluate.
type Plan struct {
	ID        string    `json:"id"`
	State     State     `json:"state"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`

	Agent string `json:"agent"`
	User  string `json:"user"`

	Verb        string `json:"verb"`
	APIGroup    string `json:"apiGroup,omitempty"`
	APIVersion  string `json:"apiVersion,omitempty"`
	Resource    string `json:"resource"`
	Subresource string `json:"subresource,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name,omitempty"`

	Method string `json:"method"`
	Path   string `json:"path"`
	Query  string `json:"query,omitempty"`

	// RequestHash identifies the exact request this plan covers.
	RequestHash string `json:"requestHash"`
	// Fingerprint identifies the target's state when the plan was made;
	// empty when there is no existing target (a create).
	Fingerprint string `json:"fingerprint,omitempty"`
	// Target is the single object's identity, used to make deletes
	// conditional on it being unchanged.
	Target *ObjectRef `json:"target,omitempty"`

	// Summary is one line describing the effect; Diff is the change a
	// server-side dry run reported, as a unified diff of YAML.
	Summary string `json:"summary"`
	Diff    string `json:"diff,omitempty"`

	// Decision is the human verdict (approved or denied). It stays put
	// while State moves on to applied, stale or expired.
	Decision  State      `json:"decision,omitempty"`
	DecidedAt *time.Time `json:"decidedAt,omitempty"`
	DecidedBy string     `json:"decidedBy,omitempty"`
	Reason    string     `json:"reason,omitempty"`

	AppliedAt     *time.Time `json:"appliedAt,omitempty"`
	AppliedStatus int        `json:"appliedStatus,omitempty"`
}

type ObjectRef struct {
	UID             string `json:"uid"`
	ResourceVersion string `json:"resourceVersion"`
}

// Store keeps plans in memory. Plans do not survive a restart, which fails
// safe: a lost approval means the request is held again.
type Store struct {
	mu    sync.Mutex
	ttl   time.Duration
	now   func() time.Time
	plans map[string]*Plan
}

func NewStore(ttl time.Duration) *Store {
	return &Store{ttl: ttl, now: time.Now, plans: map[string]*Plan{}}
}

// Add registers a new pending plan, assigning its ID and expiry.
func (s *Store) Add(p Plan) Plan {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	p.ID = hex.EncodeToString(b)
	p.State = Pending
	p.CreatedAt = s.now().UTC()
	p.ExpiresAt = p.CreatedAt.Add(s.ttl)
	s.plans[p.ID] = &p
	return p
}

func (s *Store) Get(id string) (Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.plans[id]
	if !ok {
		return Plan{}, ErrNotFound
	}
	s.expire(p)
	return *p, nil
}

// List returns all plans, newest first.
func (s *Store) List() []Plan {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Plan, 0, len(s.plans))
	for _, p := range s.plans {
		s.expire(p)
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Live returns the plan a retry of the same request should be answered
// with: the most recent pending, approved or denied plan for that hash.
func (s *Store) Live(requestHash string) (Plan, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *Plan
	for _, p := range s.plans {
		s.expire(p)
		if p.RequestHash != requestHash {
			continue
		}
		if p.State != Pending && p.State != Approved && p.State != Denied {
			continue
		}
		if best == nil || p.CreatedAt.After(best.CreatedAt) {
			best = p
		}
	}
	if best == nil {
		return Plan{}, false
	}
	return *best, true
}

// Approve marks a pending plan approved and restarts its expiry, so the
// agent has a full window to retry.
func (s *Store) Approve(id, by string) (Plan, error) {
	return s.decide(id, Approved, by, "")
}

func (s *Store) Deny(id, by, reason string) (Plan, error) {
	return s.decide(id, Denied, by, reason)
}

func (s *Store) decide(id string, to State, by, reason string) (Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.plans[id]
	if !ok {
		return Plan{}, ErrNotFound
	}
	s.expire(p)
	if p.State != Pending {
		return *p, fmt.Errorf("%w: it is %s", ErrNotPending, p.State)
	}
	now := s.now().UTC()
	p.State, p.Decision, p.DecidedAt, p.DecidedBy, p.Reason = to, to, &now, by, reason
	p.ExpiresAt = now.Add(s.ttl)
	return *p, nil
}

// Spend consumes an approval. It succeeds at most once per plan, so two
// concurrent retries cannot both be forwarded.
func (s *Store) Spend(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.plans[id]
	if !ok {
		return false
	}
	s.expire(p)
	if p.State != Approved {
		return false
	}
	now := s.now().UTC()
	p.State, p.AppliedAt = Applied, &now
	return true
}

// RecordOutcome notes the upstream status of a spent plan.
func (s *Store) RecordOutcome(id string, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.plans[id]; ok {
		p.AppliedStatus = status
	}
}

// MarkStale retires an approved plan whose target has changed.
func (s *Store) MarkStale(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.plans[id]; ok && (p.State == Approved || p.State == Pending) {
		p.State = Stale
	}
}

func (s *Store) expire(p *Plan) {
	if (p.State == Pending || p.State == Approved || p.State == Denied) && s.now().After(p.ExpiresAt) {
		p.State = Expired
	}
}
