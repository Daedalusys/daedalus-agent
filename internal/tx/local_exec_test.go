package tx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	sdkAudit "github.com/Daedalusys/daedalus-sdk/audit"
	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/audit"
	"github.com/Daedalusys/daedalus-agent/internal/exec"
)

// Tests for the apply path driven through the real exec dispatcher: a test
// kind is registered so an executor error returning non-SUCCESS and an audit
// entry is exercised end to end rather than through a spy.

// txTestKind is the intent kind used by tx tests themselves. After registering an executor whose error is configurable,
// these tests drive tx through the **real exec.Apply dispatch** rather than a spy bypassing the dispatch layer —
// so the chain "executor returns error ⇒ non-SUCCESS and audit entry" is covered end to end.
const txTestKind = "tx.test.kind"

// txTestApplyErr controls the return value of txTestExecutor. Tests set it and t.Cleanup restores it;
// package tests do not run in parallel, so a package-level variable suffices.
var txTestApplyErr error

type txTestExecutor struct{}

func (txTestExecutor) Apply(_ context.Context, _ *agentv1.ApplyIntentRequest) error {
	return txTestApplyErr
}

var txTestRegOnce sync.Once

// execApplyForTest returns the real exec.ApplyWithHandle dispatch function (registering the
// test executor on first call).
func execApplyForTest() ApplyFunc {
	txTestRegOnce.Do(func() { exec.Register(txTestKind, txTestExecutor{}) })
	return exec.ApplyWithHandle
}

func execIntent() *agentv1.ApplyIntentRequest {
	return &agentv1.ApplyIntentRequest{IntentId: "intent-exec-1", Kind: txTestKind, Target: "nginx"}
}

func setApplyErr(t *testing.T, err error) {
	t.Helper()
	prev := txTestApplyErr
	txTestApplyErr = err
	t.Cleanup(func() { txTestApplyErr = prev })
}

// A successful apply adds exactly one success entry to the chain.
func TestLocal_ApplyWritesAuditEntry(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	setApplyErr(t, nil)

	tx := New(&txMockBackend{}, execApplyForTest(), dir, new(atomic.Uint64), auditLog)
	resp, err := tx.Run(context.Background(), execIntent())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("Result = %v, want SUCCESS", resp.Result)
	}

	events, final, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	if final != 1 || len(events) != 1 {
		t.Fatalf("chain entries = %d (final=%d), got %d, want 1", len(events), final, len(events))
	}
	if events[0].Tool != "apply_intent.success" {
		t.Errorf("tool = %q, got %q, want apply_intent.success", events[0].Tool, events[0].Tool)
	}
	if events[0].Outcome != "ok" {
		t.Errorf("outcome = %q, got %q, want ok", events[0].Outcome, events[0].Outcome)
	}
}

// When the executor errors, the chain records one failure entry (rather than silently dropping it).
func TestLocal_ApplyFailureWritesFailureEntry(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	setApplyErr(t, errors.New("executor exploded"))

	tx := New(&txMockBackend{}, execApplyForTest(), dir, new(atomic.Uint64), auditLog)
	resp, err := tx.Run(context.Background(), execIntent())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result == agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("Result = SUCCESS despite executor error (Review Focus #1)")
	}

	events, _, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("chain entries = %d, got %d, want 1", len(events), len(events))
	}
	if events[0].Tool != "apply_intent.failure" {
		t.Errorf("tool = %q, got %q, want apply_intent.failure", events[0].Tool, events[0].Tool)
	}
	if !strings.Contains(events[0].Outcome, "executor exploded") {
		t.Errorf("outcome = %q must carry the executor error", events[0].Outcome)
	}
	// Without a rollback point, do not write "rolled back" in audit: that word is for paths that actually restored.
	if !strings.Contains(events[0].Outcome, "no rollback point") {
		t.Errorf("outcome = %q must say there was no rollback point", events[0].Outcome)
	}
	if strings.Contains(events[0].Outcome, "rolled back") {
		t.Errorf("outcome = %q must not claim a rollback", events[0].Outcome)
	}
}

// After apply the chain is still a complete verifiable hash chain (the SDK is the authoritative verifier).
func TestLocal_ChainStaysIntactAfterApply(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	setApplyErr(t, nil)

	tx := New(&txMockBackend{}, execApplyForTest(), dir, new(atomic.Uint64), auditLog)
	if _, err := tx.Run(context.Background(), execIntent()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	n, err := sdkAudit.Verify(auditLog.ChainPath())
	if err != nil {
		t.Fatalf("hash chain is not intact: %v", err)
	}
	if n != 1 {
		t.Errorf("verified entries = %d, got %d, want 1", n, n)
	}
}

// Non-retryable executor failures must map to PERSISTENT_FAILURE, otherwise the control plane would automatically
// retry an operation that can never succeed (Review Focus #2). txTestKind has no rollback point, so this
// also asserts "do not pretend to restore".
func TestLocal_PersistentApplyErrorYieldsPersistentFailure(t *testing.T) {
	backend := &txMockBackend{}
	setApplyErr(t, fmt.Errorf("%w: package nope does not exist", exec.ErrPersistent))

	tx := New(backend, execApplyForTest(), t.TempDir(), new(atomic.Uint64), nil)
	resp, err := tx.Run(context.Background(), execIntent())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_PERSISTENT_FAILURE {
		t.Fatalf("Result = %v, got %v, want PERSISTENT_FAILURE", resp.Result, resp.Result)
	}
	if backend.restoreCalls != 0 {
		t.Errorf("Restore calls = %d, got %d, want 0 (kind 无回滚点)", backend.restoreCalls, backend.restoreCalls)
	}
}

// With a rollback point, a non-retryable failure still restores first and then reports PERSISTENT — the result
// code and "restored" are two different things; do not skip restoration just because there is no retry.
func TestLocal_FileKindPersistentErrorStillRollsBack(t *testing.T) {
	backend := &txMockBackend{}
	apply := &txSpyApply{err: fmt.Errorf("%w: package nope does not exist", exec.ErrPersistent)}

	tx := New(backend, apply.Fn, t.TempDir(), new(atomic.Uint64), nil)
	resp, err := tx.Run(context.Background(), fileIntent(t, "intent-001"))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_PERSISTENT_FAILURE {
		t.Fatalf("Result = %v, got %v, want PERSISTENT_FAILURE", resp.Result, resp.Result)
	}
	if backend.restoreCalls != 1 {
		t.Errorf("Restore calls = %d, got %d, want 1 (rollback still runs)", backend.restoreCalls, backend.restoreCalls)
	}
	if !strings.Contains(resp.ErrorMessage, "rolled back") {
		t.Errorf("ErrorMessage = %q, want 含 rolled back", resp.ErrorMessage)
	}
}

// Retryable executor failures stay TRANSIENT_FAILURE (rollback succeeded, retry is safe).
func TestLocal_TransientApplyErrorYieldsTransientFailure(t *testing.T) {
	backend := &txMockBackend{}
	setApplyErr(t, fmt.Errorf("%w: dpkg lock held", exec.ErrTransient))

	tx := New(backend, execApplyForTest(), t.TempDir(), new(atomic.Uint64), nil)
	resp, err := tx.Run(context.Background(), execIntent())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_TRANSIENT_FAILURE {
		t.Fatalf("Result = %v, got %v, want TRANSIENT_FAILURE", resp.Result, resp.Result)
	}
}

// ctx cancellation must not be silently dropped: the chain must leave an explicit record (Review Focus #4).
func TestLocal_CancelledApplyWritesCancelledEntry(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	setApplyErr(t, fmt.Errorf("exec: package.set cancelled: %w", context.Canceled))

	tx := New(&txMockBackend{}, execApplyForTest(), dir, new(atomic.Uint64), auditLog)
	resp, err := tx.Run(context.Background(), execIntent())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result == agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("Result = SUCCESS despite cancellation")
	}

	events, _, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("chain entries = %d, got %d, want 1", len(events), len(events))
	}
	if events[0].Tool != "apply_intent.cancelled" {
		t.Errorf("tool = %q, got %q, want apply_intent.cancelled", events[0].Tool, events[0].Tool)
	}
	if !strings.Contains(events[0].Outcome, "cancelled") {
		t.Errorf("outcome = %q must mark the cancellation", events[0].Outcome)
	}
}

// Kinds with no rollback point must leave nothing under dataDir: no snapshot, hence no snapshot
// directory to create.
func TestLocal_Run_NonFileKindLeavesNoArtifacts(t *testing.T) {
	dir := t.TempDir()
	tx := New(&txMockBackend{}, (&txSpyApply{}).Fn, dir, nil, nil)

	if _, err := tx.Run(context.Background(), sampleIntent()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("package kind 不该留下产物, got %v", names)
	}
}

// Rollback point present but backend is nil: an assembly error must fail immediately, not defer to a nil pointer in CreateSnapshot.
func TestLocal_NilBackendWithRollbackPointFailsClosed(t *testing.T) {
	apply := &txSpyApply{}
	tx := New(nil, apply.Fn, t.TempDir(), nil, nil)

	_, err := tx.Run(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "i-nil-backend", Kind: "file", Target: "/etc/app.conf",
	})
	if err == nil {
		t.Fatal("nil backend + file intent: nil err; want fail-closed error")
	}
	if apply.calls != 0 {
		t.Errorf("apply 被调用 %d 次,应在快照之前就失败", apply.calls)
	}
}

// Kind with no rollback point: nil backend is normal and must not error (low-risk runs as usual).
func TestLocal_NilBackendWithoutRollbackPointRuns(t *testing.T) {
	apply := &txSpyApply{}
	tx := New(nil, apply.Fn, t.TempDir(), nil, nil)

	resp, err := tx.Run(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "i-nil-backend-pkg", Kind: "package", Target: "nginx",
	})
	if err != nil {
		t.Fatalf("PointNone + nil backend 不该报错: %v", err)
	}
	if resp == nil {
		t.Fatal("resp 为 nil")
	}
	if apply.calls != 1 {
		t.Errorf("apply 次数 = %d, want 1", apply.calls)
	}
}
