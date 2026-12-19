// Tests for the local ApplyIntent transaction state machine.
//
// The state machine wired in internal/tx/local.go has four
// observable paths:
//
//  1. Success: pre-snapshot → apply (nil) → return SUCCESS.
//  2. Pre-snapshot failure: backend.CreateSnapshot errors; tx
//     returns TRANSIENT_FAILURE without calling apply.
//  3. Apply failure + rollback success: apply errors, rollback
//     succeeds; tx returns TRANSIENT_FAILURE.
//  4. Apply failure + rollback failure: apply errors, rollback
//     also errors; tx returns PERSISTENT_FAILURE and logs the
//     dual failure loudly.
//
// The tests cover each path with a recording mock backend and
// a recording apply spy, so an assertion failure pinpoints the
// exact (call-count, error) tuple the tx surfaced.
//
// T7 (this task) also adds: the new `auditLog *audit.Local`
// parameter on tx.New. All existing paths are exercised with
// `auditLog=nil` so the test does not have to set up a chain
// file; a dedicated test (TestLocal_AuditEmitsOnSuccess /
// Failure / RollbackFailed) drives a real audit.Local via
// t.TempDir() and asserts the audit chain received the
// expected event.
package tx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/audit"
)

// txMockBackend is a minimal Backend for tx-level tests. Each
// method records invocation count and can be made to error to
// drive the failure paths. We keep this in the test file (not
// internal/rollback's test helpers) because the contract being
// exercised here is the tx-Backend interface, not any specific
// backend's behaviour.
type txMockBackend struct {
	mu sync.Mutex

	createCalls              int
	restoreCalls             int
	createErr                error
	restoreErr               error
	lastSrc, lastSnap        string
	lastSnapPath, lastTarget string
}

func (m *txMockBackend) CreateSnapshot(src, snap string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.createCalls++
	m.lastSrc = src
	m.lastSnap = snap
	return m.createErr
}

func (m *txMockBackend) Restore(snap, target string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.restoreCalls++
	m.lastSnapPath = snap
	m.lastTarget = target
	return m.restoreErr
}

// txSpyApply records how the apply step was invoked. `err`
// controls whether the apply succeeds or fails; `handle` is the
// rollback handle the fake reports back.
type txSpyApply struct {
	mu         sync.Mutex
	err        error
	handle     string
	calls      int
	lastIntent *agentv1.ApplyIntentRequest
}

func (s *txSpyApply) Fn(ctx context.Context, intent *agentv1.ApplyIntentRequest) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.lastIntent = intent
	return s.handle, s.err
}

// sampleIntent is the canonical happy-path intent used by the
// success / apply-error tests. The choice of Target="nginx"
// and IntentId="intent-001" is arbitrary but stable so log
// assertions can match on string literals.
//
// package has no rollback point: these cases exercise the "no snapshot, no restore" branch.
func sampleIntent() *agentv1.ApplyIntentRequest {
	return &agentv1.ApplyIntentRequest{
		IntentId:  "intent-001",
		Kind:      "package.set",
		Target:    "nginx",
		SpecJson:  `{"name":"nginx","version":"1.18"}`,
		RiskClass: agentv1.RiskClass_RISK_CLASS_LOW,
	}
}

// fileIntent is an intent with a rollback point: the target is a real existing regular file,
// so the snapshot source is the modified path itself rather than a staging dir under dataDir.
func fileIntent(t *testing.T, id string) *agentv1.ApplyIntentRequest {
	t.Helper()
	target := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(target, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &agentv1.ApplyIntentRequest{
		IntentId:  id,
		Kind:      "file",
		Target:    target,
		SpecJson:  `{"content":"v2"}`,
		RiskClass: agentv1.RiskClass_RISK_CLASS_LOW,
	}
}

// TestLocal_Run_Success covers the happy path: pre-snapshot is
// invoked, apply succeeds, tx returns SUCCESS with the expected
// tx_id (deterministic from intent_id) and a non-zero audit_seq.
// Rollback MUST NOT be called — verify the spy counter.
func TestLocal_Run_Success(t *testing.T) {
	backend := &txMockBackend{}
	apply := &txSpyApply{}
	audit := new(atomic.Uint64)
	tx := New(backend, apply.Fn, t.TempDir(), audit, nil)

	resp, err := tx.Run(context.Background(), fileIntent(t, "intent-001"))
	if err != nil {
		t.Fatalf("Run: unexpected err: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Errorf("Result = %v, want SUCCESS", resp.Result)
	}
	if resp.TxId != "tx-intent-001" {
		t.Errorf("TxId = %q, want %q (derived from intent_id)", resp.TxId, "tx-intent-001")
	}
	if resp.AuditSeq == 0 {
		t.Errorf("AuditSeq = 0; want > 0 (tx should bump it)")
	}
	if backend.createCalls != 1 {
		t.Errorf("CreateSnapshot calls = %d, want 1", backend.createCalls)
	}
	if backend.restoreCalls != 0 {
		t.Errorf("Restore calls = %d, want 0 (no rollback on success path)", backend.restoreCalls)
	}
	if apply.calls != 1 {
		t.Errorf("apply calls = %d, want 1", apply.calls)
	}
}

// TestLocal_Run_PreSnapshotError_AppliesNotCalled covers the
// path where backend.CreateSnapshot errors. The tx returns
// TRANSIENT_FAILURE (the snapshot failure may be transient —
// retryable) without ever invoking the apply step. This guards
// a critical RF3 invariant: a tx that cannot even take a
// snapshot MUST NOT proceed to apply (a silent apply with no
// rollback path would lose data on host failure).
func TestLocal_Run_PreSnapshotError_AppliesNotCalled(t *testing.T) {
	backend := &txMockBackend{createErr: errors.New("simulated no snapshot backend")}
	apply := &txSpyApply{}
	audit := new(atomic.Uint64)
	tx := New(backend, apply.Fn, t.TempDir(), audit, nil)

	resp, err := tx.Run(context.Background(), fileIntent(t, "intent-001"))
	if err != nil {
		t.Fatalf("Run: unexpected err: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_TRANSIENT_FAILURE {
		t.Errorf("Result = %v, want TRANSIENT_FAILURE", resp.Result)
	}
	if !strings.Contains(resp.ErrorMessage, "pre-snapshot failed") {
		t.Errorf("ErrorMessage must explain pre-snapshot failure; got %q", resp.ErrorMessage)
	}
	if !strings.Contains(resp.ErrorMessage, "simulated no snapshot backend") {
		t.Errorf("ErrorMessage must carry the underlying error for triage; got %q", resp.ErrorMessage)
	}
	// CRITICAL: apply must NOT have been called. A silent
	// apply after a snapshot failure would violate RF3.
	if apply.calls != 0 {
		t.Errorf("apply was called %d times AFTER snapshot failure; expected 0 (RF3 violation)", apply.calls)
	}
	if backend.restoreCalls != 0 {
		t.Errorf("Restore was called %d times; expected 0 (no rollback when no snapshot existed)", backend.restoreCalls)
	}
}

// TestLocal_Run_ApplyError_RollbackSucceeds covers the path
// where apply errors but the rollback machinery unwinds the
// state. Tx returns TRANSIENT_FAILURE — the failure was
// contained, a retry is safe.
func TestLocal_Run_ApplyError_RollbackSucceeds(t *testing.T) {
	backend := &txMockBackend{}
	apply := &txSpyApply{err: errors.New("apply failed: package not signed")}
	audit := new(atomic.Uint64)
	tx := New(backend, apply.Fn, t.TempDir(), audit, nil)

	resp, err := tx.Run(context.Background(), fileIntent(t, "intent-001"))
	if err != nil {
		t.Fatalf("Run: unexpected err: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_TRANSIENT_FAILURE {
		t.Errorf("Result = %v, want TRANSIENT_FAILURE (apply failed but rollback succeeded)", resp.Result)
	}
	if !strings.Contains(resp.ErrorMessage, "rolled back") {
		t.Errorf("ErrorMessage must mention rollback status; got %q", resp.ErrorMessage)
	}
	if !strings.Contains(resp.ErrorMessage, "apply failed: package not signed") {
		t.Errorf("ErrorMessage must carry apply error; got %q", resp.ErrorMessage)
	}
	if backend.createCalls != 1 {
		t.Errorf("CreateSnapshot calls = %d, want 1", backend.createCalls)
	}
	if backend.restoreCalls != 1 {
		t.Errorf("Restore calls = %d, want 1 (rollback triggered by apply failure)", backend.restoreCalls)
	}
}

// TestLocal_Run_ApplyError_RollbackFails_PersistentFailure covers
// the worst case: apply errors AND rollback errors. The host
// may be in an undefined state. Tx returns PERSISTENT_FAILURE
// and the error message names BOTH failures for triage.
func TestLocal_Run_ApplyError_RollbackFails_PersistentFailure(t *testing.T) {
	backend := &txMockBackend{
		restoreErr: errors.New("rollback ENOSPC"),
	}
	apply := &txSpyApply{err: errors.New("apply failed: checksum mismatch")}
	audit := new(atomic.Uint64)
	tx := New(backend, apply.Fn, t.TempDir(), audit, nil)

	resp, err := tx.Run(context.Background(), fileIntent(t, "intent-001"))
	if err != nil {
		t.Fatalf("Run: unexpected err: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_PERSISTENT_FAILURE {
		t.Errorf("Result = %v, want PERSISTENT_FAILURE (apply + rollback both failed)", resp.Result)
	}
	if !strings.Contains(resp.ErrorMessage, "apply failed") {
		t.Errorf("ErrorMessage must reference apply error; got %q", resp.ErrorMessage)
	}
	if !strings.Contains(resp.ErrorMessage, "rollback") {
		t.Errorf("ErrorMessage must reference rollback failure; got %q", resp.ErrorMessage)
	}
	if !strings.Contains(resp.ErrorMessage, "undefined state") {
		t.Errorf("ErrorMessage must warn that the host may be in an undefined state; got %q", resp.ErrorMessage)
	}
}

// TestLocal_Run_NilIntent_Errors covers the defence-in-depth
// nil-intent check inside tx.Run. The handler already validates
// this (returning codes.InvalidArgument), but a future caller
// bypassing the handler should still see a clean error.
func TestLocal_Run_NilIntent_Errors(t *testing.T) {
	backend := &txMockBackend{}
	apply := &txSpyApply{}
	tx := New(backend, apply.Fn, t.TempDir(), nil, nil)

	_, err := tx.Run(context.Background(), nil)
	if err == nil {
		t.Fatal("Run(nil): nil err; want error")
	}
	if !strings.Contains(err.Error(), "nil intent") {
		t.Errorf("err must be self-describing; got %q", err.Error())
	}
	if apply.calls != 0 || backend.createCalls != 0 {
		t.Errorf("nil intent must short-circuit before any backend / apply call")
	}
}

// TestLocal_Run_AuditSeqIncrementing verifies the audit_seq
// semantics: each tx invocation bumps the counter by 1
// (success), 2 on the dual-failure path (one for the apply
// failure, one for the rollback failure).
func TestLocal_Run_AuditSeqIncrementing(t *testing.T) {
	backend := &txMockBackend{}
	apply := &txSpyApply{}
	audit := new(atomic.Uint64)
	tx := New(backend, apply.Fn, t.TempDir(), audit, nil)

	r1, _ := tx.Run(context.Background(), sampleIntent())
	if r1.AuditSeq != 1 {
		t.Errorf("first audit_seq = %d, want 1", r1.AuditSeq)
	}
	r2, _ := tx.Run(context.Background(), sampleIntent())
	if r2.AuditSeq != 2 {
		t.Errorf("second audit_seq = %d, want 2", r2.AuditSeq)
	}
}

// TestLocal_NilAuditSeq_UsesPrivateCounter covers the audit
// fallback: passing nil for auditSeq should not panic (the
// constructor creates a private counter in that case).
func TestLocal_NilAuditSeq_UsesPrivateCounter(t *testing.T) {
	backend := &txMockBackend{}
	apply := &txSpyApply{}
	tx := New(backend, apply.Fn, t.TempDir(), nil, nil)

	resp, err := tx.Run(context.Background(), sampleIntent())
	if err != nil {
		t.Fatalf("Run with nil auditSeq: %v", err)
	}
	if resp.AuditSeq == 0 {
		t.Errorf("AuditSeq = 0; constructor should have allocated a private counter")
	}
}

// TestLocal_PathsBuildFromDataDir verifies the snapshot-path convention
// used by Run: <dataDir>/snapshots/<intent_id>.snap. The snapshot source is no longer assembled by tx
// — it is intent.Target itself, asserted separately by the file cases.
func TestLocal_PathsBuildFromDataDir(t *testing.T) {
	backend := &txMockBackend{}
	apply := &txSpyApply{}
	dir := t.TempDir()
	tx := New(backend, apply.Fn, dir, nil, nil)

	if _, err := tx.Run(context.Background(), fileIntent(t, "intent-001")); err != nil {
		t.Fatalf("Run: %v", err)
	}
	wantSnap := filepath.Join(dir, "snapshots", "intent-001.snap")
	if backend.lastSnap != wantSnap {
		t.Errorf("snapshot path = %q, want %q", backend.lastSnap, wantSnap)
	}
}

// Kinds with no rollback point must not snapshot and must not pretend to restore after failure. The error message must
// state the real reason and must not contain "rolled back".
func TestLocal_Run_NonFileKind_NoSnapshotNoRestore(t *testing.T) {
	backend := &txMockBackend{}
	apply := &txSpyApply{err: errors.New("boom")}
	tx := New(backend, apply.Fn, t.TempDir(), nil, nil)

	resp, err := tx.Run(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "i1", Kind: "package", Target: "nginx",
	})
	if err != nil {
		t.Fatal(err)
	}
	if backend.createCalls != 0 || backend.restoreCalls != 0 {
		t.Errorf("无回滚点的 kind 不应拍快照/还原: create=%d restore=%d", backend.createCalls, backend.restoreCalls)
	}
	if !strings.Contains(resp.ErrorMessage, "no rollback point") {
		t.Errorf("错误文案 = %q, want 含 no rollback point", resp.ErrorMessage)
	}
	if strings.Contains(resp.ErrorMessage, "rolled back") {
		t.Errorf("错误文案不应出现 rolled back: %q", resp.ErrorMessage)
	}
}

// For file kind the snapshot source must be the modified path itself, not a staging dir under dataDir;
// on apply failure this copy must be restored and the message must name the path.
func TestLocal_Run_FileKind_SnapshotsTargetAndRestores(t *testing.T) {
	backend := &txMockBackend{}
	apply := &txSpyApply{err: errors.New("boom")}
	tx := New(backend, apply.Fn, t.TempDir(), nil, nil)

	intent := fileIntent(t, "i2")
	resp, err := tx.Run(context.Background(), intent)
	if err != nil {
		t.Fatal(err)
	}
	if backend.createCalls != 1 {
		t.Errorf("file kind 应拍一次快照, got %d", backend.createCalls)
	}
	if backend.lastSrc != intent.Target {
		t.Errorf("快照源 = %q, want %q(被改路径本体)", backend.lastSrc, intent.Target)
	}
	if backend.restoreCalls != 1 {
		t.Errorf("apply 失败应还原一次, got %d", backend.restoreCalls)
	}
	if !strings.Contains(resp.ErrorMessage, "rolled back") {
		t.Errorf("错误文案 = %q, want 含 rolled back", resp.ErrorMessage)
	}
	if !strings.Contains(resp.ErrorMessage, intent.Target) {
		t.Errorf("错误文案 = %q, want 含被还原路径 %q", resp.ErrorMessage, intent.Target)
	}
}

// PointNone intents must not call CreateSnapshot: package / service / unknown
// kinds all change host state; file-level copies cannot save them, and snapshotting would only provide cover for "rolled back".
func TestLocal_PointNoneNeverCallsCreateSnapshot(t *testing.T) {
	for _, kind := range []string{"package", "service", "unknown.kind"} {
		t.Run(kind, func(t *testing.T) {
			backend := &txMockBackend{}
			tx := New(backend, (&txSpyApply{}).Fn, t.TempDir(), nil, nil)

			if _, err := tx.Run(context.Background(), &agentv1.ApplyIntentRequest{
				IntentId: "i-" + kind, Kind: kind, Target: "x",
			}); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if backend.createCalls != 0 {
				t.Errorf("PointNone kind=%s CreateSnapshot calls = %d, want 0", kind, backend.createCalls)
			}
			if backend.restoreCalls != 0 {
				t.Errorf("PointNone kind=%s Restore calls = %d, want 0", kind, backend.restoreCalls)
			}
		})
	}
}

// The snapshot source for PointFile must be the modified path itself.
func TestLocal_PointFileUsesIntentTargetAsSource(t *testing.T) {
	backend := &txMockBackend{}
	tx := New(backend, (&txSpyApply{}).Fn, t.TempDir(), nil, nil)

	intent := fileIntent(t, "i-pointfile")
	if _, err := tx.Run(context.Background(), intent); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if backend.createCalls != 1 {
		t.Fatalf("PointFile CreateSnapshot calls = %d, want 1", backend.createCalls)
	}
	if backend.lastSrc != intent.Target {
		t.Errorf("快照源 = %q, want intent.Target %q", backend.lastSrc, intent.Target)
	}
}

// TestLocal_AuditEmitsOnSuccess covers T7's primary contract:
// a successful ApplyIntent MUST write a hash-chained audit
// event with tool="apply_intent.success", outcome="ok", and
// args {target, kind, tx_id}. The chain lives in a t.TempDir()
// so the test is self-contained.
//
// RED: the test was written before the tx had audit plumbing;
// the first run logged "audit is nil" assertions and the GREEN
// wiring is what we're verifying here.
func TestLocal_AuditEmitsOnSuccess(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	backend := &txMockBackend{}
	apply := &txSpyApply{}
	tx := New(backend, apply.Fn, dir, new(atomic.Uint64), auditLog)

	resp, err := tx.Run(context.Background(), sampleIntent())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("Result = %v, want SUCCESS", resp.Result)
	}

	// Drain the chain: Since(0) returns all events.
	events, final, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	if final != 1 {
		t.Fatalf("audit final seq = %d, want 1 (one success event)", final)
	}
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Tool != "apply_intent.success" {
		t.Errorf("audit tool = %q, want apply_intent.success", ev.Tool)
	}
	if ev.Outcome != "ok" {
		t.Errorf("audit outcome = %q, want ok", ev.Outcome)
	}
	if ev.Identity != "intent-001" {
		t.Errorf("audit identity = %q, want intent-001", ev.Identity)
	}
	if ev.Args["target"] != "nginx" {
		t.Errorf("audit args[target] = %q, want nginx", ev.Args["target"])
	}
	if ev.Args["kind"] != "package.set" {
		t.Errorf("audit args[kind] = %q, want package.set", ev.Args["kind"])
	}
	if ev.Args["tx_id"] != "tx-intent-001" {
		t.Errorf("audit args[tx_id] = %q, want tx-intent-001", ev.Args["tx_id"])
	}
}

// TestLocal_AuditEmitsOnRollback covers the "apply failed,
// rollback succeeded" path. The audit event should have
// tool="apply_intent.failure" with outcome=... and args
// {target, kind}.
func TestLocal_AuditEmitsOnRollback(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	backend := &txMockBackend{}
	apply := &txSpyApply{err: errors.New("apply failed: package not signed")}
	tx := New(backend, apply.Fn, dir, new(atomic.Uint64), auditLog)

	intent := fileIntent(t, "intent-001")
	resp, err := tx.Run(context.Background(), intent)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_TRANSIENT_FAILURE {
		t.Fatalf("Result = %v, want TRANSIENT_FAILURE", resp.Result)
	}
	events, _, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Tool != "apply_intent.failure" {
		t.Errorf("audit tool = %q, want apply_intent.failure", ev.Tool)
	}
	if ev.Identity != "intent-001" {
		t.Errorf("audit identity = %q, want intent-001", ev.Identity)
	}
	if ev.Args["target"] != intent.Target {
		t.Errorf("audit args[target] = %q, want %q", ev.Args["target"], intent.Target)
	}
	if !strings.Contains(ev.Outcome, "apply_failed:") {
		t.Errorf("audit outcome must reference apply failure; got %q", ev.Outcome)
	}
	if !strings.Contains(ev.Outcome, "rolled back") {
		t.Errorf("audit outcome must mention rollback recovery; got %q", ev.Outcome)
	}
}

// TestLocal_AuditEmitsOnRollbackFailed covers the worst case:
// apply + rollback both fail. The audit event should have
// tool="apply_intent.rollback_failed" with the dual-failure
// outcome. This is the event the control plane uses to
// surface PERSISTENT_FAILURE to the human.
func TestLocal_AuditEmitsOnRollbackFailed(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	backend := &txMockBackend{
		restoreErr: errors.New("rollback ENOSPC"),
	}
	apply := &txSpyApply{err: errors.New("apply failed: checksum mismatch")}
	tx := New(backend, apply.Fn, dir, new(atomic.Uint64), auditLog)

	resp, err := tx.Run(context.Background(), fileIntent(t, "intent-001"))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_PERSISTENT_FAILURE {
		t.Fatalf("Result = %v, want PERSISTENT_FAILURE", resp.Result)
	}
	events, _, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Tool != "apply_intent.rollback_failed" {
		t.Errorf("audit tool = %q, want apply_intent.rollback_failed", ev.Tool)
	}
	if ev.Identity != "intent-001" {
		t.Errorf("audit identity = %q, want intent-001", ev.Identity)
	}
	if !strings.Contains(ev.Outcome, "apply_failed:") {
		t.Errorf("audit outcome must reference apply failure; got %q", ev.Outcome)
	}
	if !strings.Contains(ev.Outcome, "rollback_failed:") {
		t.Errorf("audit outcome must reference rollback failure; got %q", ev.Outcome)
	}
}

// TestLocal_NilAuditSkipsEmission covers the case where the
// caller passes audit=nil (test fixture, or a deployment that
// has not yet set up a chain dir). The tx must not panic and
// must still return the correct response shape.
func TestLocal_NilAuditSkipsEmission(t *testing.T) {
	backend := &txMockBackend{}
	apply := &txSpyApply{}
	tx := New(backend, apply.Fn, t.TempDir(), new(atomic.Uint64), nil)

	resp, err := tx.Run(context.Background(), sampleIntent())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Errorf("Result = %v, want SUCCESS", resp.Result)
	}
}

// Failure to resolve snapshot paths must leave an audit trace: tx's convention is "every terminal outcome goes on the chain", and this new
// early-return branch is no exception.
func TestLocal_AuditEmitsOnSnapshotPathResolutionFailure(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	backend := &txPathSetBackend{}
	apply := &txSpyApply{}
	tx := New(backend, apply.Fn, dir, new(atomic.Uint64), auditLog,
		WithSnapshotPaths(func(*agentv1.ApplyIntentRequest) ([]string, error) {
			return nil, errors.New("spec has no named paths")
		}))

	resp, err := tx.Run(context.Background(), treeIntent(t, "intent-nopaths"))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_PERSISTENT_FAILURE {
		t.Errorf("Result = %v, want PERSISTENT_FAILURE", resp.Result)
	}
	if apply.calls != 0 {
		t.Errorf("apply 被调用 %d 次, want 0", apply.calls)
	}

	events, _, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	found := false
	for _, ev := range events {
		if ev.Tool == "apply_intent.presnapshot_failed" {
			found = true
		}
	}
	if !found {
		t.Errorf("链上没有 presnapshot_failed 事件, got %+v", events)
	}
}

// The success path returns the executor's handle to the control plane verbatim.
func TestLocal_SuccessCarriesRollbackHandle(t *testing.T) {
	apply := &txSpyApply{handle: "dnf-history:42"}
	tx := New(nil, apply.Fn, t.TempDir(), nil, nil)

	resp, err := tx.Run(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "i-handle", Kind: "package", Target: "nginx",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("Result = %v, want SUCCESS", resp.Result)
	}
	if resp.RollbackHandle != "dnf-history:42" {
		t.Fatalf("RollbackHandle = %q, want dnf-history:42", resp.RollbackHandle)
	}
}

// An empty handle does not change the apply outcome, but the chain must record it separately: otherwise later
// it is impossible to distinguish "this kind never had a handle" from "the handle was not captured".
func TestLocal_HandleUnavailableIsRecordedOnChain(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	apply := &txSpyApply{} // empty handle: simulate capture failure
	tx := New(nil, apply.Fn, dir, nil, auditLog)

	resp, err := tx.Run(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "i-nohandle", Kind: "package", Target: "nginx",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("Result = %v, want SUCCESS(句柄缺失不改变 apply 结局)", resp.Result)
	}
	if resp.RollbackHandle != "" {
		t.Fatalf("RollbackHandle = %q, want empty", resp.RollbackHandle)
	}

	events, _, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	var found bool
	for _, ev := range events {
		if ev.Tool == "apply_intent.rollback_handle_unavailable" {
			found = true
			if ev.Identity != "i-nohandle" {
				t.Errorf("identity = %q, want i-nohandle", ev.Identity)
			}
			if ev.Args["kind"] != "package" {
				t.Errorf("args[kind] = %q, want package", ev.Args["kind"])
			}
		}
	}
	if !found {
		t.Fatalf("链上缺 apply_intent.rollback_handle_unavailable, got %+v", events)
	}
}

// file having no handle is normal; must not write rollback_handle_unavailable noise.
func TestLocal_FileKindDoesNotRecordHandleUnavailable(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	apply := &txSpyApply{}
	tx := New(&txMockBackend{}, apply.Fn, dir, nil, auditLog)

	intent := fileIntent(t, "i-file-nohandle")
	if _, err := tx.Run(context.Background(), intent); err != nil {
		t.Fatalf("Run: %v", err)
	}
	events, _, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	for _, ev := range events {
		if ev.Tool == "apply_intent.rollback_handle_unavailable" {
			t.Errorf("file kind 不该写 rollback_handle_unavailable: %+v", ev)
		}
	}
}
