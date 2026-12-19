package rollback

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
)

// tokenTTL is the approve token's lifetime.
//
// 15 minutes: long enough for a human to review a plan, short enough that a "signed then forgotten" token expires on its own.
const tokenTTL = 15 * time.Minute

// Reasons token verification can fail. Separate sentinels rather than one generic error: the control plane writes
// audit by reason (expired / hash mismatch / already used are three different things to a reviewer).
var (
	// ErrTokenUnknown means this process never issued the token (including tokens from before a restart).
	ErrTokenUnknown = errors.New("rollback: approve token unknown; plan again")
	// ErrTokenUsed means the token has already been used once.
	ErrTokenUsed = errors.New("rollback: approve token already used")
	// ErrTokenExpired means the token exceeded its TTL.
	ErrTokenExpired = errors.New("rollback: approve token expired")
	// ErrTokenPlanMismatch means the token binds a different plan.
	ErrTokenPlanMismatch = errors.New("rollback: approve token binds a different plan")
	// ErrTokenIntentMismatch means the token binds a different intent.
	ErrTokenIntentMismatch = errors.New("rollback: approve token binds a different intent")
)

// tokenRecord is the ledger entry for one issued token.
type tokenRecord struct {
	planHash string
	intentID string
	expiry   time.Time
	used     bool
}

// TokenManager issues / verifies one-time approve tokens.
//
// Semantic boundary (do not over-read it): a token proves only that "this APPLY binds that plan_hash",
// **not** that a human reviewed the plan — the control plane guarantees human-in-the-loop.
//
// Why tokens are not purely stateless credentials: Verify receives only the token string itself, and without a lookup it
// cannot know expiry; keeping the ledger in memory also makes "old tokens die after process restart" a natural result
// (spec: require a fresh PLAN after restart).
type TokenManager struct {
	key []byte

	mu     sync.Mutex
	issued map[string]tokenRecord
}

// NewTokenManager constructs with the HMAC key. The caller reads/generates the key on disk
// (<dataDir>/rollback_token.key, 0600).
func NewTokenManager(key []byte) *TokenManager {
	return &TokenManager{
		key:    append([]byte(nil), key...),
		issued: map[string]tokenRecord{},
	}
}

// Issue issues a token for (planHash, intentID), valid for tokenTTL.
func (m *TokenManager) Issue(planHash, intentID string, now time.Time) (string, error) {
	if m == nil || len(m.key) == 0 {
		// An empty key is an assembly error: a token signed with it could never be verified, so fail immediately.
		return "", fmt.Errorf("rollback: approve token key is empty")
	}
	if planHash == "" || intentID == "" {
		return "", fmt.Errorf("rollback: approve token needs plan hash and intent id")
	}
	expiry := now.Add(tokenTTL)
	token := m.mac(planHash, intentID, expiry)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.issued == nil {
		m.issued = map[string]tokenRecord{}
	}
	m.issued[token] = tokenRecord{planHash: planHash, intentID: intentID, expiry: expiry}
	return token, nil
}

// Verify checks the token and marks it used.
//
// The check order is intentional: ledger lookup (unknown tokens rejected first), then used, then
// expiry, and finally binding and HMAC. Any failure consumes nothing; only an all-pass marks it
// used — otherwise one typo could burn a valid token.
func (m *TokenManager) Verify(token, planHash, intentID string, now time.Time) error {
	if m == nil || token == "" {
		return ErrTokenUnknown
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.issued[token]
	if !ok {
		return ErrTokenUnknown
	}
	if rec.used {
		return ErrTokenUsed
	}
	if now.After(rec.expiry) {
		return ErrTokenExpired
	}
	if rec.planHash != planHash {
		return ErrTokenPlanMismatch
	}
	if rec.intentID != intentID {
		return ErrTokenIntentMismatch
	}
	// Recompute HMAC: ledger tampering or a changed key shows up here.
	if !hmac.Equal([]byte(token), []byte(m.mac(rec.planHash, rec.intentID, rec.expiry))) {
		return ErrTokenUnknown
	}
	rec.used = true
	m.issued[token] = rec
	return nil
}

// mac is the token body: base64url(HMAC-SHA256(key, plan_hash || intent_id || expiry)).
func (m *TokenManager) mac(planHash, intentID string, expiry time.Time) string {
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(planHash))
	mac.Write([]byte("|"))
	mac.Write([]byte(intentID))
	mac.Write([]byte("|"))
	mac.Write([]byte(strconv.FormatInt(expiry.Unix(), 10)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
