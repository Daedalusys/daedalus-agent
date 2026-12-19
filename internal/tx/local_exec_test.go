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

// --- apply 结果进本地哈希链(Task 5) ----------------------------------------

// txTestKind 是 tx 测试自用的 intent kind。注册一个可配置错误的执行器后,
// 这些测试经**真实的 exec.Apply 分派**驱动 tx,而不是绕过分派层用 spy ——
// 这样"执行器返回 error ⇒ 非 SUCCESS 且进审计链"这条链路是被端到端覆盖的。
const txTestKind = "tx.test.kind"

// txTestApplyErr 控制 txTestExecutor 的返回值。测试内设置,t.Cleanup 还原;
// 本包测试不并行,故包级变量够用。
var txTestApplyErr error

type txTestExecutor struct{}

func (txTestExecutor) Apply(_ context.Context, _ *agentv1.ApplyIntentRequest) error {
	return txTestApplyErr
}

var txTestRegOnce sync.Once

// execApplyForTest 返回真实的 exec.ApplyWithHandle 分派函数(首次调用时注册
// 测试执行器)。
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

// apply 成功后链上恰好多一条成功条目。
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

// 执行器报错时链上落一条 failure 条目(而不是静默丢弃)。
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
	// 没有回滚点就别在审计里写 "rolled back":那是留给真的拷回过的路径的。
	if !strings.Contains(events[0].Outcome, "no rollback point") {
		t.Errorf("outcome = %q must say there was no rollback point", events[0].Outcome)
	}
	if strings.Contains(events[0].Outcome, "rolled back") {
		t.Errorf("outcome = %q must not claim a rollback", events[0].Outcome)
	}
}

// apply 之后链仍然是完整可验的哈希链(SDK 是权威校验器)。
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

// 不可重试的执行器失败必须映射成 PERSISTENT_FAILURE,否则控制面会自动重试
// 一个永远不会成功的操作(Review Focus #2)。txTestKind 没有回滚点,所以
// 这里同时断言"不假装还原"。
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

// 有回滚点时,不可重试的失败仍然先还原再报 PERSISTENT —— 结果码与
// "已还原"是两件事,不能因为不重试就跳过还原。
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

// 可重试的执行器失败仍是 TRANSIENT_FAILURE(回滚成功、重试安全)。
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

// ctx 取消不得被静默丢弃:链上要留一条明确记录(Review Focus #4)。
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

// 没有回滚点的 kind 不该在 dataDir 下留下任何东西:不快照,也就没有快照
// 目录要建。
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

// 有回滚点却没有后端:装配错误必须当场失败,不能拖到 CreateSnapshot 上空指针。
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

// 没有回滚点的 kind:backend 为 nil 是正常的,不得报错(低危照常执行)。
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
