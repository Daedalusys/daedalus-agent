package rpc

import (
	"context"
	"sync/atomic"
	"testing"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/audit"
	"github.com/Daedalusys/daedalus-agent/internal/config"
	"github.com/Daedalusys/daedalus-agent/internal/rollback"
	"github.com/Daedalusys/daedalus-agent/internal/snapshot"
	"github.com/Daedalusys/daedalus-agent/internal/tx"
)

// stubTx records the received intent and immediately succeeds: this file only verifies admission
// and backend-selection wiring, not the transaction state machine (that is internal/tx's job).
type stubTx struct{ seen **agentv1.ApplyIntentRequest }

func (s stubTx) Run(_ context.Context, req *agentv1.ApplyIntentRequest) (*agentv1.ApplyIntentResponse, error) {
	if s.seen != nil {
		*s.seen = req
	}
	return &agentv1.ApplyIntentResponse{
		Result: agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS,
		TxId:   "tx-" + req.IntentId,
	}, nil
}

func stubTxFactory(seen **agentv1.ApplyIntentRequest) TxFactory {
	return func(rollback.Backend, string, *atomic.Uint64, *audit.Local) tx.Tx {
		return stubTx{seen: seen}
	}
}

// Kinds with no rollback point do **not** enter backend selection: they create no snapshot at all,
// so "no backend selected" must not become a refusal reason (D9: low-risk is not refused for lacking a rollback point).
//
// 2026-11-12 real-machine regression: this test used to assert that a service reaching selectedBackend
// must end in backend_unavailable, pinning the contradiction between D9 and "PointNone also selects a backend"
// as contract; low-risk package intents on vma (AlmaLinux 9) were refused because of it. Now it pins the
// positive contract: enter the transaction as usual, no backend_unavailable on the chain, pending returns to
// zero. Unknown capability (99) must not affect PointNone either — with no rollback point, capability is irrelevant.
func TestApplyIntent_PointNoneSkipsBackendSelectionAndRuns(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	det := snapshot.NewDetector()
	det.SetCapability(agentv1.SnapshotCapability(99))
	var got *agentv1.ApplyIntentRequest
	svc := newAgentService(&config.Config{DataDir: dir}, nil, det, nil, nil, stubTxFactory(&got), auditLog, nil)

	resp, err := svc.ApplyIntent(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "intent-point-none", Kind: "service", Target: "nginx.service",
		RiskClass: agentv1.RiskClass_RISK_CLASS_LOW,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.Result == agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_REFUSED_SNAPSHOT_CAPABILITY_NONE {
		t.Fatalf("低危 service 应放行, got REFUSED: %q", resp.GetErrorMessage())
	}
	if got == nil {
		t.Fatal("intent 没有进入事务")
	}
	if n := svc.pendingIntentCount(); n != 0 {
		t.Errorf("pending = %d, want 0(事务已收尾)", n)
	}

	events, _, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	for _, ev := range events {
		if ev.Tool == "apply_intent.backend_unavailable" {
			t.Errorf("PointNone 不该产生 backend_unavailable 事件, got %+v", ev)
		}
	}
}

// No rollback point + unconfigured audit chain: enters the transaction as usual and must not panic (recordOutcome skips on a nil chain).
func TestApplyIntent_PointNoneNilAuditDoesNotPanic(t *testing.T) {
	det := snapshot.NewDetector()
	det.SetCapability(agentv1.SnapshotCapability(99))
	var got *agentv1.ApplyIntentRequest
	svc := newAgentService(&config.Config{DataDir: t.TempDir()}, nil, det, nil, nil, stubTxFactory(&got), nil, nil)

	resp, err := svc.ApplyIntent(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "intent-point-none-nil-audit", Kind: "service", Target: "nginx.service",
		RiskClass: agentv1.RiskClass_RISK_CLASS_LOW,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.Result == agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_REFUSED_SNAPSHOT_CAPABILITY_NONE {
		t.Errorf("低危 service 应放行, got REFUSED: %q", resp.GetErrorMessage())
	}
	if got == nil {
		t.Fatal("intent 没有进入事务")
	}
}

// selectedBackend forwards the rollback point shape to SelectBackend: PointVolume + unknown
// capability must be refused. This release has no producer for PointVolume; this pins the RPC-layer forwarding contract.
func TestSelectedBackend_RefusesUnknownCapabilityForVolume(t *testing.T) {
	det := snapshot.NewDetector()
	det.SetCapability(agentv1.SnapshotCapability(99))
	svc := newAgentService(&config.Config{DataDir: t.TempDir()}, nil, det, nil, nil, nil, nil, nil)

	if _, err := svc.selectedBackend(rollback.PointVolume); err == nil {
		t.Fatal("selectedBackend(PointVolume, unknown): nil err; want refusal")
	}
}
