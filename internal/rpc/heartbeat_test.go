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

// noopBackend lets ApplyIntent get past RF3 backend selection without touching the real host.
type noopBackend struct{}

func (noopBackend) CreateSnapshot(string, string) error { return nil }
func (noopBackend) Restore(string, string) error        { return nil }

// heartbeatTestService builds a minimally registered agentService (Heartbeat only reads
// node_id and the pending set; no cert / snapshot truth needed).
func heartbeatTestService(t *testing.T) *agentService {
	t.Helper()
	svc := newAgentService(&config.Config{DataDir: t.TempDir()}, nil, snapshot.NewDetector(), nil, nil, nil, nil, nil)
	svc.nodeID = "node-1"
	return svc
}

func heartbeatFrom(t *testing.T, svc *agentService) *agentv1.HeartbeatResponse {
	t.Helper()
	resp, err := svc.Heartbeat(context.Background(), &agentv1.HeartbeatRequest{NodeId: svc.nodeID})
	if err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	return resp
}

// With two unfinished intents, pending_intents must report 2 (no longer hardcoded 0).
func TestHeartbeat_PendingReflectsQueued(t *testing.T) {
	svc := heartbeatTestService(t)
	svc.beginIntent("intent-a")
	svc.beginIntent("intent-b")

	resp := heartbeatFrom(t, svc)
	if resp.PendingIntents != 2 {
		t.Errorf("PendingIntents = %d, want 2", resp.PendingIntents)
	}
	if !resp.Ack {
		t.Errorf("Ack = false, got %v, want true", resp.Ack)
	}
}

// Idle reports 0.
func TestHeartbeat_PendingZeroWhenIdle(t *testing.T) {
	svc := heartbeatTestService(t)
	if resp := heartbeatFrom(t, svc); resp.PendingIntents != 0 {
		t.Errorf("PendingIntents = %d, want 0", resp.PendingIntents)
	}
}

// After an intent finishes the count must drop (a counter that only grows is meaningless).
func TestHeartbeat_PendingDropsWhenIntentFinishes(t *testing.T) {
	svc := heartbeatTestService(t)
	svc.beginIntent("intent-a")
	svc.endIntent("intent-a")

	if resp := heartbeatFrom(t, svc); resp.PendingIntents != 0 {
		t.Errorf("PendingIntents = %d, want 0 after the intent finished", resp.PendingIntents)
	}
}

// recordingTx records the pending count as seen by the service when Run is called, and reports SUCCESS.
type recordingTx struct {
	svc     *agentService
	seen    int
	runDone bool
}

func (r *recordingTx) Run(_ context.Context, _ *agentv1.ApplyIntentRequest) (*agentv1.ApplyIntentResponse, error) {
	r.seen = r.svc.pendingIntentCount()
	r.runDone = true
	return &agentv1.ApplyIntentResponse{
		Result: agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS,
		TxId:   "tx-test",
	}, nil
}

// ApplyIntent must count the intent as pending for the duration of its transaction and clear
// it before returning — only then does pending_intents mean "currently unfinished".
func TestApplyIntent_MarksPendingDuringRun(t *testing.T) {
	det := snapshot.NewDetector()
	det.SetCapability(agentv1.SnapshotCapability_SNAPSHOT_CAPABILITY_BTRFS_SUBVOLUME)
	svc := newAgentService(&config.Config{DataDir: t.TempDir()}, nil, det, nil, noopBackend{}, nil, nil, nil)

	rt := &recordingTx{svc: svc}
	svc.txFactory = func(rollback.Backend, string, *atomic.Uint64, *audit.Local) tx.Tx { return rt }

	resp, err := svc.ApplyIntent(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId: "intent-1", Kind: "package", Target: "nginx",
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("Result = %v, want SUCCESS", resp.Result)
	}
	if !rt.runDone {
		t.Fatal("tx.Run was never called")
	}
	if rt.seen != 1 {
		t.Errorf("pending during tx.Run = %d, want 1", rt.seen)
	}
	if got := svc.pendingIntentCount(); got != 0 {
		t.Errorf("pending after ApplyIntent returned = %d, want 0", got)
	}
}

// Same intent_id delivered concurrently twice: both must be counted. The first to finish
// must not erase the one still running (otherwise pending_intents under-reports and the control plane thinks the node is idle).
func TestHeartbeat_PendingCountsConcurrentDuplicateIntent(t *testing.T) {
	svc := heartbeatTestService(t)
	svc.beginIntent("intent-a")
	svc.beginIntent("intent-a")

	if got := svc.pendingIntentCount(); got != 2 {
		t.Errorf("pending count = %d, want 2", got)
	}
	svc.endIntent("intent-a")
	if got := svc.pendingIntentCount(); got != 1 {
		t.Errorf("pending count after one finished = %d, want 1", got)
	}
	svc.endIntent("intent-a")
	if got := svc.pendingIntentCount(); got != 0 {
		t.Errorf("pending count after both finished = %d, want 0", got)
	}
}
