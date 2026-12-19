package rollback

import (
	"errors"
	"testing"
	"time"
)

// Happy path: an issued token verifies, and the expiry boundary is exact.
func TestToken_IssueVerify(t *testing.T) {
	m := NewTokenManager([]byte("test-key-0123456789"))
	now := time.Unix(1_700_000_000, 0)

	tok, err := m.Issue("plan-a", "intent-1", now)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if tok == "" {
		t.Fatal("Issue returned an empty token")
	}
	if err := m.Verify(tok, "plan-a", "intent-1", now.Add(time.Minute)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TTL is 15 minutes: expiry must be rejected, and the reason must distinguish it (the control plane writes audit from it).
func TestToken_RejectsExpired(t *testing.T) {
	m := NewTokenManager([]byte("test-key-0123456789"))
	now := time.Unix(1_700_000_000, 0)

	tok, err := m.Issue("plan-a", "intent-1", now)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if err := m.Verify(tok, "plan-a", "intent-1", now.Add(16*time.Minute)); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("got %v, want ErrTokenExpired", err)
	}
}

// A token binds plan_hash: an admin-modified plan cannot execute with the old token.
func TestToken_RejectsWrongPlanHash(t *testing.T) {
	m := NewTokenManager([]byte("test-key-0123456789"))
	now := time.Unix(1_700_000_000, 0)

	tok, err := m.Issue("plan-a", "intent-1", now)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if err := m.Verify(tok, "plan-b", "intent-1", now); !errors.Is(err, ErrTokenPlanMismatch) {
		t.Fatalf("got %v, want ErrTokenPlanMismatch", err)
	}
}

// A token also binds intent_id: using A's token to roll back B must be rejected.
func TestToken_RejectsWrongIntent(t *testing.T) {
	m := NewTokenManager([]byte("test-key-0123456789"))
	now := time.Unix(1_700_000_000, 0)

	tok, err := m.Issue("plan-a", "intent-1", now)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if err := m.Verify(tok, "plan-a", "intent-2", now); !errors.Is(err, ErrTokenIntentMismatch) {
		t.Fatalf("got %v, want ErrTokenIntentMismatch", err)
	}
}

// Single use: the same token on a second APPLY must be rejected.
func TestToken_SingleUse(t *testing.T) {
	m := NewTokenManager([]byte("test-key-0123456789"))
	now := time.Unix(1_700_000_000, 0)

	tok, err := m.Issue("plan-a", "intent-1", now)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if err := m.Verify(tok, "plan-a", "intent-1", now); err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	if err := m.Verify(tok, "plan-a", "intent-1", now); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("second Verify: got %v, want ErrTokenUsed", err)
	}
}

// Old tokens die after process restart: a new process (same on-disk key) must not recognize tokens issued
// by the previous process — a fresh PLAN is required.
func TestToken_InvalidAfterRestart(t *testing.T) {
	key := []byte("test-key-0123456789")
	first := NewTokenManager(key)
	now := time.Unix(1_700_000_000, 0)

	tok, err := first.Issue("plan-a", "intent-1", now)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	second := NewTokenManager(key) // new process after restart
	if err := second.Verify(tok, "plan-a", "intent-1", now); !errors.Is(err, ErrTokenUnknown) {
		t.Fatalf("got %v, want ErrTokenUnknown", err)
	}
}

// Empty key is an assembly error: fail issuance instead of signing a token nobody can verify.
func TestToken_RejectsEmptyKey(t *testing.T) {
	for _, key := range [][]byte{nil, {}} {
		m := NewTokenManager(key)
		if _, err := m.Issue("plan-a", "intent-1", time.Now()); err == nil {
			t.Fatal("Issue with empty key = nil error, want error")
		}
	}
}
