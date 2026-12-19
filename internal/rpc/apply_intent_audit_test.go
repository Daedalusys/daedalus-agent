package rpc

import (
	"context"
	"sync/atomic"
	"testing"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/audit"
	"github.com/Daedalusys/daedalus-agent/internal/config"
	"github.com/Daedalusys/daedalus-agent/internal/snapshot"
)

// highRiskRefusalOutcome is the outcome left on the chain by "high-risk + package/service + empty handle".
//
// The decision lands after the transaction: a handle is only obtainable after apply, so
// high-risk package runs the transaction first, then the handler reclassifies it as refused for lacking a rollback anchor.
const highRiskRefusalOutcome = "refused: high-risk intent applied but produced no rollback handle: kind=package target=nginx"

// Refusal outcomes must be recorded on the chain: the tool / outcome / identity / args tuple is the
// control plane's bucketing basis; missing any one makes it impossible to read who wanted to change what and why it was refused.
func TestApplyIntent_RefusalWritesAuditEvent(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	det := snapshot.NewDetector()
	det.SetCapability(agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_NONE)
	svc := newAgentService(&config.Config{DataDir: dir}, nil, det, nil, nil, stubTxFactory(nil), auditLog, nil)

	resp, err := svc.ApplyIntent(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "intent-high-risk", Kind: "package", Target: "nginx",
		RiskClass: agentv1.RiskClass_RISK_CLASS_HIGH,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_REFUSED_SNAPSHOT_CAPABILITY_NONE {
		t.Fatalf("Result = %v, want REFUSED_SNAPSHOT_CAPABILITY_NONE", resp.Result)
	}
	if resp.AuditSeq != 1 {
		t.Errorf("AuditSeq = %d, want 1 (per-process counter unchanged)", resp.AuditSeq)
	}

	events, final, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	if final != 1 {
		t.Fatalf("chain final seq = %d, want 1", final)
	}
	if len(events) != 1 {
		t.Fatalf("chain events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Tool != "apply_intent.refused" {
		t.Errorf("tool = %q, want apply_intent.refused", ev.Tool)
	}
	if ev.Identity != "intent-high-risk" {
		t.Errorf("identity = %q, want intent-high-risk", ev.Identity)
	}
	if ev.Outcome != highRiskRefusalOutcome {
		t.Errorf("outcome = %q, want %q", ev.Outcome, highRiskRefusalOutcome)
	}
	if ev.Args["target"] != "nginx" {
		t.Errorf("args[target] = %q, want nginx", ev.Args["target"])
	}
	if ev.Args["kind"] != "package" {
		t.Errorf("args[kind] = %q, want package", ev.Args["kind"])
	}
}

// Unknown kinds outside the table are also admission refusals and must be recorded on the chain —
// the control plane must not mistake an unknown kind for "the agent will do something".
func TestApplyIntent_UnknownKindRefusalWritesAuditEvent(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	svc := newAgentService(&config.Config{DataDir: dir}, nil, snapshot.NewDetector(), nil, nil, nil, auditLog, nil)

	if _, err := svc.ApplyIntent(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "intent-unknown-kind", Kind: "widget", Target: "w-1",
	}); err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	events, _, err := auditLog.Since(0)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	if len(events) != 1 || events[0].Tool != "apply_intent.refused" {
		t.Fatalf("events = %+v, want one apply_intent.refused", events)
	}
	if want := `refused: unknown intent kind "widget"`; events[0].Outcome != want {
		t.Errorf("outcome = %q, want %q", events[0].Outcome, want)
	}
}

// With a nil audit chain (tests / unconfigured), the refusal path must not panic and the response shape stays unchanged.
func TestApplyIntent_RefusalNilAuditDoesNotPanic(t *testing.T) {
	det := snapshot.NewDetector()
	det.SetCapability(agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_NONE)
	svc := newAgentService(&config.Config{DataDir: t.TempDir()}, nil, det, nil, nil, stubTxFactory(nil), nil, nil)

	resp, err := svc.ApplyIntent(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "intent-nil-audit", Kind: "package", Target: "nginx",
		RiskClass: agentv1.RiskClass_RISK_CLASS_HIGH,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_REFUSED_SNAPSHOT_CAPABILITY_NONE {
		t.Errorf("Result = %v, want REFUSED_SNAPSHOT_CAPABILITY_NONE", resp.Result)
	}
	if resp.AuditSeq != 1 {
		t.Errorf("AuditSeq = %d, want 1", resp.AuditSeq)
	}
}

// Refusal leaves no pending entry: high-risk package now runs the transaction first (a handle is only
// obtainable after apply), but the transaction has finished, so refusal must not leave the in-flight count behind.
func TestApplyIntent_RefusalIsNotPending(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	det := snapshot.NewDetector()
	det.SetCapability(agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_NONE)
	svc := newAgentService(&config.Config{DataDir: dir}, nil, det, nil, nil, stubTxFactory(nil), auditLog, nil)

	if _, err := svc.ApplyIntent(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "intent-pending", Kind: "package", Target: "nginx",
		RiskClass: agentv1.RiskClass_RISK_CLASS_HIGH,
	}); err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if got := svc.pendingIntentCount(); got != 0 {
		t.Errorf("pending after refusal = %d, want 0 (事务/拒绝都必须收尾)", got)
	}
}

// audit_seq (per-process counter) and chain seq (on-disk line number) are two separate sequences:
// the chain continues across restarts while the counter resets. Seed one chain record here to simulate "a previous process wrote the chain", then exercise refusal.
func TestApplyIntent_AuditSeqIsNotChainSeq(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.New(dir)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	if _, err := auditLog.Log(audit.Event{
		Identity: "previous-process", Tool: "apply_intent.success", Outcome: "ok",
	}); err != nil {
		t.Fatalf("seed chain: %v", err)
	}

	det := snapshot.NewDetector()
	det.SetCapability(agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_NONE)
	svc := newAgentService(&config.Config{DataDir: dir}, nil, det, new(atomic.Uint64), nil, stubTxFactory(nil), auditLog, nil)

	resp, err := svc.ApplyIntent(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "intent-after-restart", Kind: "package", Target: "nginx",
		RiskClass: agentv1.RiskClass_RISK_CLASS_HIGH,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.AuditSeq != 1 {
		t.Errorf("AuditSeq = %d, want 1 (fresh per-process counter)", resp.AuditSeq)
	}

	events, final, err := auditLog.Since(1)
	if err != nil {
		t.Fatalf("audit.Since: %v", err)
	}
	if final != 2 {
		t.Errorf("chain final seq = %d, want 2", final)
	}
	if len(events) != 1 || events[0].Seq != 2 {
		t.Fatalf("new chain records = %+v, want exactly seq 2", events)
	}
	if events[0].Tool != "apply_intent.refused" {
		t.Errorf("tool = %q, want apply_intent.refused", events[0].Tool)
	}
}
