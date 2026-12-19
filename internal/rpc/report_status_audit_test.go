package rpc_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

// The control plane sees the chain only through ReportStatus: refusal events must be visible on
// the wire, and the payload must recover identity/outcome/args; otherwise a refusal never happened to the control plane.
func TestReportStatus_SurfacesRefusedApplyIntent(t *testing.T) {
	// Use a fake transaction (empty handle): the outcome for high-risk package stops at the handler's
	// reclassified refusal, leaving only one apply_intent.refused on the chain so assertions are not muddied by transaction events.
	rig := startTestServerWithTx(t, agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_NONE, handleTxFactory(""))
	defer rig.Cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := rig.Client.Register(ctx, &agentv1.RegisterRequest{AgentId: "agent-test-1"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := rig.Client.ApplyIntent(ctx, &agentv1.ApplyIntentRequest{
		IntentId:  "intent-wire-high-risk",
		Kind:      "package",
		Target:    "nginx",
		RiskClass: agentv1.RiskClass_RISK_CLASS_HIGH,
	}); err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}

	resp, err := rig.Client.ReportStatus(ctx, &agentv1.ReportStatusRequest{SinceAuditSeq: 0, MaxEvents: 100})
	if err != nil {
		t.Fatalf("ReportStatus: %v", err)
	}
	if resp.FinalSeq != 1 {
		t.Fatalf("FinalSeq = %d, want 1", resp.FinalSeq)
	}
	if len(resp.Events) != 1 {
		t.Fatalf("events = %d, want 1", len(resp.Events))
	}
	ev := resp.Events[0]
	if ev.EventType != "apply_intent.refused" {
		t.Errorf("EventType = %q, want apply_intent.refused", ev.EventType)
	}
	if ev.PrevHash == "" || ev.CurrentHash == "" {
		t.Errorf("hashes empty (prev=%q cur=%q); chain evidence must be on the wire", ev.PrevHash, ev.CurrentHash)
	}
	var payload struct {
		Identity string            `json:"identity"`
		Outcome  string            `json:"outcome"`
		Args     map[string]string `json:"args"`
	}
	if err := json.Unmarshal([]byte(ev.PayloadJson), &payload); err != nil {
		t.Fatalf("PayloadJson: %v", err)
	}
	if payload.Identity != "intent-wire-high-risk" {
		t.Errorf("payload.identity = %q, want intent-wire-high-risk", payload.Identity)
	}
	if want := "refused: high-risk intent applied but produced no rollback handle: kind=package target=nginx"; payload.Outcome != want {
		t.Errorf("payload.outcome = %q, want %q", payload.Outcome, want)
	}
	if payload.Args["target"] != "nginx" || payload.Args["kind"] != "package" {
		t.Errorf("payload.args = %+v, want target=nginx kind=package", payload.Args)
	}

	// After the cursor advances, the same event is not delivered again.
	next, err := rig.Client.ReportStatus(ctx, &agentv1.ReportStatusRequest{SinceAuditSeq: resp.FinalSeq, MaxEvents: 100})
	if err != nil {
		t.Fatalf("ReportStatus(since=%d): %v", resp.FinalSeq, err)
	}
	if len(next.Events) != 0 || next.FinalSeq != 1 {
		t.Errorf("caught-up report = %d events (final %d), want 0 (final 1)", len(next.Events), next.FinalSeq)
	}
}
