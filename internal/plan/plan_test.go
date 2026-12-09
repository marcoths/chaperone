package plan

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func newTestStore() (*Store, *time.Time) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s := NewStore(10 * time.Minute)
	s.now = func() time.Time { return now }
	return s, &now
}

func TestApprovalIsSingleUse(t *testing.T) {
	s, _ := newTestStore()
	p := s.Add(Plan{RequestHash: "h"})

	if s.Spend(p.ID) {
		t.Fatal("spent a pending plan")
	}
	if _, err := s.Approve(p.ID, "marco"); err != nil {
		t.Fatal(err)
	}
	if !s.Spend(p.ID) {
		t.Fatal("could not spend an approved plan")
	}
	if s.Spend(p.ID) {
		t.Fatal("spent the same approval twice")
	}
	if _, ok := s.Live("h"); ok {
		t.Fatal("an applied plan still answers retries")
	}
}

func TestDecisionsOnlyApplyToPendingPlans(t *testing.T) {
	s, _ := newTestStore()
	p := s.Add(Plan{RequestHash: "h"})
	if _, err := s.Deny(p.ID, "marco", "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve(p.ID, "marco"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("approving a denied plan: err = %v, want ErrNotPending", err)
	}
	if _, err := s.Approve("missing", "marco"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approving an unknown plan: err = %v, want ErrNotFound", err)
	}
	if got, _ := s.Live("h"); got.State != Denied || got.Reason != "no" {
		t.Fatalf("live plan = %+v, want the denial", got)
	}
}

func TestExpiry(t *testing.T) {
	s, now := newTestStore()
	p := s.Add(Plan{RequestHash: "h"})

	*now = now.Add(9 * time.Minute)
	if _, err := s.Approve(p.ID, "marco"); err != nil {
		t.Fatal(err)
	}
	// Approval restarts the window.
	*now = now.Add(9 * time.Minute)
	if got, _ := s.Get(p.ID); got.State != Approved {
		t.Fatalf("state = %s, want approved", got.State)
	}
	*now = now.Add(2 * time.Minute)
	if got, _ := s.Get(p.ID); got.State != Expired {
		t.Fatalf("state = %s, want expired", got.State)
	}
	if s.Spend(p.ID) {
		t.Fatal("spent an expired approval")
	}
}

func TestDiff(t *testing.T) {
	before := `{"kind":"Deployment","metadata":{"name":"web","resourceVersion":"1","managedFields":[{}]},"spec":{"replicas":2}}`
	after := `{"kind":"Deployment","metadata":{"name":"web","resourceVersion":"2","managedFields":[{},{}]},"spec":{"replicas":0}}`
	d, err := Diff([]byte(before), []byte(after))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d, "-  replicas: 2") || !strings.Contains(d, "+  replicas: 0") {
		t.Errorf("diff does not show the replica change:\n%s", d)
	}
	if strings.Contains(d, "resourceVersion") || strings.Contains(d, "managedFields") {
		t.Errorf("diff contains server-managed noise:\n%s", d)
	}

	if d, _ := Diff([]byte(before), []byte(before)); d != "" {
		t.Errorf("diff of identical objects = %q, want empty", d)
	}
}

func TestDiffRedactsSecrets(t *testing.T) {
	before := `{"kind":"Secret","metadata":{"name":"s"},"data":{"password":"aHVudGVyMg=="}}`
	after := `{"kind":"Secret","metadata":{"name":"s"},"data":{"password":"Y2hhbmdlZA=="}}`
	d, err := Diff([]byte(before), []byte(after))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(d, "aHVudGVyMg==") || strings.Contains(d, "Y2hhbmdlZA==") {
		t.Fatalf("diff leaks secret values:\n%s", d)
	}
	if !strings.Contains(d, "-  password: <redacted") || !strings.Contains(d, "+  password: <redacted") {
		t.Errorf("diff does not show that the value changed:\n%s", d)
	}
}
