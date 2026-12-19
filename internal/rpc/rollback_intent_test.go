// RollbackIntent RPC behaviour: PLAN only produces a plan, APPLY verifies the token then executes;
// plus ApplyIntent rollback-handle backfill and high-risk admission.
package rpc_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/audit"
	"github.com/Daedalusys/daedalus-agent/internal/config"
	"github.com/Daedalusys/daedalus-agent/internal/rollback"
	"github.com/Daedalusys/daedalus-agent/internal/rpc"
	"github.com/Daedalusys/daedalus-agent/internal/tx"
)

// fakeRollbackRunner records rollback execution; does not touch the host.
type fakeRollbackRunner struct {
	mu    sync.Mutex
	calls [][]rollback.Step
	err   error
}

func (f *fakeRollbackRunner) Run(_ context.Context, steps []rollback.Step) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]rollback.Step(nil), steps...))
	return f.err
}

func (f *fakeRollbackRunner) recorded() [][]rollback.Step {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]rollback.Step(nil), f.calls...)
}

// startRollbackRig starts a service with an injected fake runner; a non-empty dataDir reuses
// the same data dir (to simulate process restart: the token key is the same one).
func startRollbackRig(t *testing.T, runner rpc.RollbackRunner, dataDir string) *testRig {
	t.Helper()
	return startTestServerFull(t, agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_NONE,
		func(cfg *config.Config) {
			if dataDir != "" {
				cfg.DataDir = dataDir
			}
		},
		func(d *rpc.ServiceDeps) {
			d.RollbackRunner = runner
		})
}

// planDnf sends a PLAN and returns the response (helper so APPLY cases reuse the same plan).
func planDnf(t *testing.T, rig *testRig, intentID string) *agentv1.RollbackIntentResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.RollbackIntent(ctx, &agentv1.RollbackIntentRequest{
		IntentId:       intentID,
		RollbackHandle: "dnf-history:42",
		Mode:           agentv1.RollbackMode_ROLLBACK_MODE_PLAN,
	})
	if err != nil {
		t.Fatalf("RollbackIntent(PLAN): %v", err)
	}
	return resp
}

// PLAN only produces a plan: returns steps + plan_hash + token, executing no command.
func TestRollbackIntent_PlanDoesNotExecute(t *testing.T) {
	runner := &fakeRollbackRunner{}
	rig := startRollbackRig(t, runner, "")
	defer rig.Cleanup()

	resp := planDnf(t, rig, "i-rb-plan")
	if resp.GetResult() != agentv1.RollbackResult_ROLLBACK_RESULT_PLANNED {
		t.Fatalf("result = %v, want PLANNED (%s)", resp.GetResult(), resp.GetErrorMessage())
	}
	if resp.GetApproveToken() == "" {
		t.Error("PLAN 必须返回 approve_token")
	}
	if resp.GetPlanHash() == "" {
		t.Error("PLAN 必须返回 plan_hash")
	}
	if len(resp.GetSteps()) != 1 {
		t.Fatalf("steps = %d, want 1", len(resp.GetSteps()))
	}
	if got := resp.GetSteps()[0].GetCommand(); got != "dnf history undo 42" {
		t.Errorf("command = %q, want dnf history undo 42", got)
	}
	if calls := runner.recorded(); len(calls) != 0 {
		t.Fatalf("PLAN 执行了 %d 次回滚, want 0", len(calls))
	}
}

// APPLY missing token → REFUSED, and executes no steps.
func TestRollbackIntent_ApplyWithoutTokenRefused(t *testing.T) {
	runner := &fakeRollbackRunner{}
	rig := startRollbackRig(t, runner, "")
	defer rig.Cleanup()

	plan := planDnf(t, rig, "i-rb-notoken")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.RollbackIntent(ctx, &agentv1.RollbackIntentRequest{
		IntentId:       "i-rb-notoken",
		RollbackHandle: "dnf-history:42",
		Mode:           agentv1.RollbackMode_ROLLBACK_MODE_APPLY,
		Steps:          plan.GetSteps(),
		PlanHash:       plan.GetPlanHash(),
	})
	if err != nil {
		t.Fatalf("RollbackIntent(APPLY): %v", err)
	}
	if resp.GetResult() != agentv1.RollbackResult_ROLLBACK_RESULT_REFUSED {
		t.Fatalf("result = %v, want REFUSED", resp.GetResult())
	}
	if calls := runner.recorded(); len(calls) != 0 {
		t.Fatalf("缺 token 时执行了 %d 次回滚, want 0", len(calls))
	}
}

// APPLY happy path: token verifies → execute the plan's steps → APPLIED.
func TestRollbackIntent_ApplyHappyPath(t *testing.T) {
	runner := &fakeRollbackRunner{}
	rig := startRollbackRig(t, runner, "")
	defer rig.Cleanup()

	plan := planDnf(t, rig, "i-rb-apply")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.RollbackIntent(ctx, &agentv1.RollbackIntentRequest{
		IntentId:       "i-rb-apply",
		RollbackHandle: "dnf-history:42",
		Mode:           agentv1.RollbackMode_ROLLBACK_MODE_APPLY,
		Steps:          plan.GetSteps(),
		PlanHash:       plan.GetPlanHash(),
		ApproveToken:   plan.GetApproveToken(),
	})
	if err != nil {
		t.Fatalf("RollbackIntent(APPLY): %v", err)
	}
	if resp.GetResult() != agentv1.RollbackResult_ROLLBACK_RESULT_APPLIED {
		t.Fatalf("result = %v, want APPLIED (%s)", resp.GetResult(), resp.GetErrorMessage())
	}
	calls := runner.recorded()
	if len(calls) != 1 {
		t.Fatalf("回滚执行次数 = %d, want 1", len(calls))
	}
	if len(calls[0]) != 1 || calls[0][0].Command != "dnf history undo 42" {
		t.Fatalf("执行的步骤 = %+v, want dnf history undo 42", calls[0])
	}
}

// The same token applied a second time must be refused (single-use).
func TestRollback_TokenSingleUse(t *testing.T) {
	runner := &fakeRollbackRunner{}
	rig := startRollbackRig(t, runner, "")
	defer rig.Cleanup()

	plan := planDnf(t, rig, "i-rb-single")
	apply := func() *agentv1.RollbackIntentResponse {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := rig.Client.RollbackIntent(ctx, &agentv1.RollbackIntentRequest{
			IntentId:       "i-rb-single",
			RollbackHandle: "dnf-history:42",
			Mode:           agentv1.RollbackMode_ROLLBACK_MODE_APPLY,
			Steps:          plan.GetSteps(),
			PlanHash:       plan.GetPlanHash(),
			ApproveToken:   plan.GetApproveToken(),
		})
		if err != nil {
			t.Fatalf("RollbackIntent(APPLY): %v", err)
		}
		return resp
	}

	if resp := apply(); resp.GetResult() != agentv1.RollbackResult_ROLLBACK_RESULT_APPLIED {
		t.Fatalf("first APPLY = %v, want APPLIED (%s)", resp.GetResult(), resp.GetErrorMessage())
	}
	if resp := apply(); resp.GetResult() != agentv1.RollbackResult_ROLLBACK_RESULT_REFUSED {
		t.Fatalf("second APPLY = %v, want REFUSED", resp.GetResult())
	}
	if calls := runner.recorded(); len(calls) != 1 {
		t.Fatalf("回滚执行次数 = %d, want 1(第二次必须被拒)", len(calls))
	}
}

// Old tokens are invalid after process restart: a new service on the same data dir does not accept tokens signed by the previous process.
func TestRollback_TokenInvalidAfterRestart(t *testing.T) {
	dataDir := t.TempDir()

	first := startRollbackRig(t, &fakeRollbackRunner{}, dataDir)
	plan := planDnf(t, first, "i-rb-restart")
	first.Cleanup()

	runner := &fakeRollbackRunner{}
	second := startRollbackRig(t, runner, dataDir)
	defer second.Cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := second.Client.RollbackIntent(ctx, &agentv1.RollbackIntentRequest{
		IntentId:       "i-rb-restart",
		RollbackHandle: "dnf-history:42",
		Mode:           agentv1.RollbackMode_ROLLBACK_MODE_APPLY,
		Steps:          plan.GetSteps(),
		PlanHash:       plan.GetPlanHash(),
		ApproveToken:   plan.GetApproveToken(),
	})
	if err != nil {
		t.Fatalf("RollbackIntent(APPLY): %v", err)
	}
	if resp.GetResult() != agentv1.RollbackResult_ROLLBACK_RESULT_REFUSED {
		t.Fatalf("重启后 APPLY = %v, want REFUSED", resp.GetResult())
	}
	if calls := runner.recorded(); len(calls) != 0 {
		t.Fatalf("重启后执行了 %d 次回滚, want 0", len(calls))
	}
}

// Plan hash swapped (admin changed steps midway) → REFUSED.
func TestRollback_RejectsTamperedPlan(t *testing.T) {
	runner := &fakeRollbackRunner{}
	rig := startRollbackRig(t, runner, "")
	defer rig.Cleanup()

	plan := planDnf(t, rig, "i-rb-tamper")
	steps := plan.GetSteps()
	steps[0].Command = "dnf history undo 43" // command changed; the hash no longer matches

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.RollbackIntent(ctx, &agentv1.RollbackIntentRequest{
		IntentId:       "i-rb-tamper",
		RollbackHandle: "dnf-history:42",
		Mode:           agentv1.RollbackMode_ROLLBACK_MODE_APPLY,
		Steps:          steps,
		PlanHash:       plan.GetPlanHash(),
		ApproveToken:   plan.GetApproveToken(),
	})
	if err != nil {
		t.Fatalf("RollbackIntent(APPLY): %v", err)
	}
	if resp.GetResult() != agentv1.RollbackResult_ROLLBACK_RESULT_REFUSED {
		t.Fatalf("result = %v, want REFUSED", resp.GetResult())
	}
	if calls := runner.recorded(); len(calls) != 0 {
		t.Fatalf("被篡改的计划执行了 %d 次, want 0", len(calls))
	}
}

// Admin-modified plan with an unmarked-for-review rm -rf → PLAN refuses.
func TestRollback_RejectsUnmarkedDestructiveStep(t *testing.T) {
	rig := startRollbackRig(t, &fakeRollbackRunner{}, "")
	defer rig.Cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.RollbackIntent(ctx, &agentv1.RollbackIntentRequest{
		IntentId:       "i-rb-rm",
		RollbackHandle: "dnf-history:42",
		Mode:           agentv1.RollbackMode_ROLLBACK_MODE_PLAN,
		Steps: []*agentv1.RollbackStep{{
			Kind:    agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_FILE_DELETE,
			Command: "rm -rf /var/lib/nginx",
			// HumanReviewRequired left unset
		}},
	})
	if err != nil {
		t.Fatalf("RollbackIntent(PLAN): %v", err)
	}
	if resp.GetResult() != agentv1.RollbackResult_ROLLBACK_RESULT_REFUSED {
		t.Fatalf("result = %v, want REFUSED", resp.GetResult())
	}
}

// Marked for human review but paths are not owned by the package → still refused.
func TestRollback_RejectsNonPackageOwnedRm(t *testing.T) {
	rig := startRollbackRig(t, &fakeRollbackRunner{}, "")
	defer rig.Cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.RollbackIntent(ctx, &agentv1.RollbackIntentRequest{
		IntentId:       "i-rb-rm-owned",
		RollbackHandle: "dnf-history:42",
		Mode:           agentv1.RollbackMode_ROLLBACK_MODE_PLAN,
		Steps: []*agentv1.RollbackStep{{
			Kind:                agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_FILE_DELETE,
			Command:             "rm -rf /etc/shadow",
			HumanReviewRequired: true,
		}},
	})
	if err != nil {
		t.Fatalf("RollbackIntent(PLAN): %v", err)
	}
	if resp.GetResult() != agentv1.RollbackResult_ROLLBACK_RESULT_REFUSED {
		t.Fatalf("result = %v, want REFUSED", resp.GetResult())
	}
}

// handleTxFactory returns a transaction that always succeeds and fills in the given handle.
func handleTxFactory(handle string) rpc.TxFactory {
	return func(rollback.Backend, string, *atomic.Uint64, *audit.Local) tx.Tx {
		return cannedTx{onRun: func(_ context.Context, req *agentv1.ApplyIntentRequest) (*agentv1.ApplyIntentResponse, error) {
			return &agentv1.ApplyIntentResponse{
				Result:         agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS,
				TxId:           "tx-" + req.IntentId,
				RollbackHandle: handle,
			}, nil
		}}
	}
}

// Handle capture failure (empty handle) must not mark apply as failed: the change is already on the host.
func TestApplyIntent_HandleCaptureFailureStillSucceeds(t *testing.T) {
	rig := startTestServerWithTx(t, agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_NONE, handleTxFactory(""))
	defer rig.Cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.ApplyIntent(ctx, &agentv1.ApplyIntentRequest{
		IntentId:  "i-cap-fail",
		Kind:      "package",
		Target:    "nginx",
		RiskClass: agentv1.RiskClass_RISK_CLASS_LOW,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.GetResult() != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("result = %v, want SUCCESS (句柄缺失不改变 apply 结局)", resp.GetResult())
	}
	if resp.GetRollbackHandle() != "" {
		t.Fatalf("rollback_handle = %q, want empty", resp.GetRollbackHandle())
	}
}

// High-risk + non-empty handle → allowed, and the handle is returned to the control plane.
func TestApplyIntent_HighRiskWithHandleAllowed(t *testing.T) {
	rig := startTestServerWithTx(t, agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_NONE, handleTxFactory("dnf-history:42"))
	defer rig.Cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.ApplyIntent(ctx, &agentv1.ApplyIntentRequest{
		IntentId:  "i-high-handle",
		Kind:      "package",
		Target:    "kernel-core",
		RiskClass: agentv1.RiskClass_RISK_CLASS_HIGH,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.GetResult() != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("result = %v, want SUCCESS (%s)", resp.GetResult(), resp.GetErrorMessage())
	}
	if resp.GetRollbackHandle() != "dnf-history:42" {
		t.Fatalf("rollback_handle = %q, want dnf-history:42", resp.GetRollbackHandle())
	}
}

// High-risk + package/service + empty handle → reclassified as refused (low-risk unaffected).
func TestApplyIntent_HighRiskWithoutHandleRefused(t *testing.T) {
	rig := startTestServerWithTx(t, agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_NONE, handleTxFactory(""))
	defer rig.Cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.ApplyIntent(ctx, &agentv1.ApplyIntentRequest{
		IntentId:  "i-high-nohandle",
		Kind:      "service",
		Target:    "nginx.service",
		RiskClass: agentv1.RiskClass_RISK_CLASS_HIGH,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.GetResult() != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_REFUSED_SNAPSHOT_CAPABILITY_NONE {
		t.Fatalf("result = %v, want REFUSED", resp.GetResult())
	}
	if !strings.Contains(resp.GetErrorMessage(), "rollback handle") {
		t.Errorf("文案 = %q, want 含 rollback handle", resp.GetErrorMessage())
	}
}

// A failure outcome of high-risk package must not be rewritten by the "no handle" rule: a retryable failure must stay
// TRANSIENT_FAILURE, otherwise the control plane would not retry a package install that could still succeed.
func TestApplyIntent_HighRiskTransientFailureNotRejudged(t *testing.T) {
	rig := startTestServerWithTx(t, agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_NONE,
		func(rollback.Backend, string, *atomic.Uint64, *audit.Local) tx.Tx {
			return cannedTx{onRun: func(_ context.Context, req *agentv1.ApplyIntentRequest) (*agentv1.ApplyIntentResponse, error) {
				return &agentv1.ApplyIntentResponse{
					Result:       agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_TRANSIENT_FAILURE,
					ErrorMessage: "package manager lock held",
				}, nil
			}}
		})
	defer rig.Cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.ApplyIntent(ctx, &agentv1.ApplyIntentRequest{
		IntentId:  "i-high-transient",
		Kind:      "package",
		Target:    "kernel-core",
		RiskClass: agentv1.RiskClass_RISK_CLASS_HIGH,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.GetResult() != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_TRANSIENT_FAILURE {
		t.Fatalf("result = %v, want TRANSIENT_FAILURE(失败结局不该被改判)", resp.GetResult())
	}
}

// If any step in the plan requires human review, the whole plan cannot be marked auto-executable — otherwise an admin
// could insert a human-review step into an auto plan and the control plane would run it unattended via auto_ok.
func TestRollback_PlanWithHumanReviewIsNotAuto(t *testing.T) {
	rig := startRollbackRig(t, &fakeRollbackRunner{}, "")
	defer rig.Cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.RollbackIntent(ctx, &agentv1.RollbackIntentRequest{
		IntentId:       "i-rb-review",
		RollbackHandle: "dnf-history:42",
		Mode:           agentv1.RollbackMode_ROLLBACK_MODE_PLAN,
		Steps: []*agentv1.RollbackStep{{
			Kind:                agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_NATIVE_UNDO,
			Command:             "dnf history undo 42",
			Rationale:           "admin 改过的步骤,要求人审",
			HumanReviewRequired: true,
		}},
	})
	if err != nil {
		t.Fatalf("RollbackIntent(PLAN): %v", err)
	}
	if resp.GetResult() != agentv1.RollbackResult_ROLLBACK_RESULT_PLANNED {
		t.Fatalf("result = %v, want PLANNED (%s)", resp.GetResult(), resp.GetErrorMessage())
	}

	events, _, err := rig.Audit.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	var autoOK string
	for _, ev := range events {
		if ev.Tool == "rollback.planned" && ev.Identity == "i-rb-review" {
			autoOK = ev.Args["auto_ok"]
		}
	}
	if autoOK != "false" {
		t.Fatalf("链上 auto_ok = %q, want false(含人审步骤的计划不得自动执行)", autoOK)
	}
}

// Mid-execution failure → FAILED (not APPLIED, not REFUSED), and rollback.failed is left on the chain.
// "non-zero exit code means failure" is pinned in the rollback package by TestApply_StopsOnFirstFailure;
// this pins the wire-level outcome mapping.
func TestRollback_NativeUndoFailure(t *testing.T) {
	runner := &fakeRollbackRunner{err: fmt.Errorf("%w: step 0 (dnf history undo 42): exit status 1", rollback.ErrStepFailed)}
	rig := startRollbackRig(t, runner, "")
	defer rig.Cleanup()

	plan := planDnf(t, rig, "i-rb-fail")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rig.Client.RollbackIntent(ctx, &agentv1.RollbackIntentRequest{
		IntentId:       "i-rb-fail",
		RollbackHandle: "dnf-history:42",
		Mode:           agentv1.RollbackMode_ROLLBACK_MODE_APPLY,
		Steps:          plan.GetSteps(),
		PlanHash:       plan.GetPlanHash(),
		ApproveToken:   plan.GetApproveToken(),
	})
	if err != nil {
		t.Fatalf("RollbackIntent(APPLY): %v", err)
	}
	if resp.GetResult() != agentv1.RollbackResult_ROLLBACK_RESULT_FAILED {
		t.Fatalf("result = %v, want FAILED", resp.GetResult())
	}
	if !strings.Contains(resp.GetErrorMessage(), "exit status 1") {
		t.Errorf("error_message = %q, want 含底层退出信息(不吞输出)", resp.GetErrorMessage())
	}

	events, _, err := rig.Audit.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	var failed bool
	for _, ev := range events {
		if ev.Tool == "rollback.failed" && ev.Identity == "i-rb-fail" {
			failed = true
		}
	}
	if !failed {
		t.Fatalf("链上缺 rollback.failed, got %+v", events)
	}
}
