// agent_service.go assembles agentService and holds helpers shared across RPCs.
//
// Each RPC handler lives in its own file (register / heartbeat / apply_intent /
// snapshot_request / report_status / rollback_intent / tool_call); this file
// only composes the struct and shared logic.
//
// Embedding UnimplementedAgentServiceServer keeps compilation working as the proto grows, but new RPCs
// silently return codes.Unimplemented — they must be implemented here and covered by tests.
package rpc

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/audit"
	"github.com/Daedalusys/daedalus-agent/internal/cert"
	"github.com/Daedalusys/daedalus-agent/internal/config"
	"github.com/Daedalusys/daedalus-agent/internal/exec"
	"github.com/Daedalusys/daedalus-agent/internal/rollback"
	"github.com/Daedalusys/daedalus-agent/internal/snapshot"
	"github.com/Daedalusys/daedalus-agent/internal/toolcall"
	"github.com/Daedalusys/daedalus-agent/internal/tx"
)

// heartbeatIntervalSeconds is the interval the agent advertises
// in its Register response. The control plane can override this
// (the proto's HeartbeatIntervalSeconds field is editable), but
// until it does, this constant is the answer.
//
// 30s is chosen to balance:
//   - Low heartbeat rate: less control-plane-side load, less
//     network chatter.
//   - High heartbeat rate: faster dead-node detection.
//
// 30s is a standard compromise for fleet agents; we can revisit
// if the control plane flags false-positive dead nodes.
const heartbeatIntervalSeconds = 30

// agentService is the production implementation of agentv1.AgentServiceServer. Each RPC has
// its own handler file; the embedded stub only keeps compilation working as the proto grows
// and provides no real behaviour.
//
// Concurrency: agentService's mutable state (nodeID, pending) is protected by mu. nodeID is
// written once during Register and read-only afterwards; pending is mutated in pairs around
// each ApplyIntent. Other dependencies (cfg / certInfo / snapshot) are set at construction and
// never mutated afterwards; snapshot.Detector's own cache has separate mutex protection.
type agentService struct {
	agentv1.UnimplementedAgentServiceServer

	mu sync.Mutex // protects nodeID (written once by the first Register) and pending

	// cfg is the daemon's runtime configuration (agent_id, cert paths, etc.). The Register handler reads
	// agent_id and PolicyPath from here: PolicyPath is read from disk to compute policy_hash;
	// main() consumes the cert paths in cfg to build the TLS config.
	cfg *config.Config

	// certInfo carries the cert's NotAfter and SHA-256 fingerprint for the Register response.
	// nil is acceptable (tests that do not care about cert metadata): Register then returns
	// CertValidUntilUnix=0 and an empty fingerprint, a shape the proto permits.
	certInfo *cert.Info

	// snapshot is the node's snapshot capability detector. Register reads it; ApplyIntent uses
	// it to select a rollback backend. SnapshotRequest does not use it (requests carry no target path and are always refused).
	snapshot *snapshot.Detector

	// auditSeq is the in-process monotonically increasing audit sequence number. ApplyIntent advances
	// it via the transaction state machine on each outcome. Only tests that never reach ApplyIntent
	// may pass nil; the constructor allocates a private counter then.
	auditSeq *atomic.Uint64

	// audit is the per-process hash-chained audit log. ReportStatus reads events from it; the
	// transaction writes success / failure events on each ApplyIntent outcome. Tests that do not
	// run ReportStatus / ApplyIntent may pass nil; report_status then returns an empty response
	// (the existing wire shape for "no audit yet").
	audit *audit.Local

	// backend optionally overrides rollback backend selection per RPC. When non-nil, ApplyIntent
	// uses it directly (skipping SelectBackend). Production leaves it nil; tests inject a fake
	// backend so the handler runs the state machine without touching the host.
	backend rollback.Backend

	// When txFactory is non-nil it replaces tx.New for constructing each ApplyIntent transaction;
	// nil means the production default (tx.New + internal/exec's real executor).
	txFactory TxFactory

	// rollbackTokens issues / verifies rollback approve tokens. nil means the rollback channel is
	// not armed (dataDir unavailable), so RollbackIntent is always REFUSED.
	rollbackTokens *rollback.TokenManager

	// rollbackRunner executes rollback steps. It is an interface so PLAN tests can assert
	// "not a single command ran".
	rollbackRunner RollbackRunner

	// nodeID is the node identifier assigned by the control plane. It is written once after the first
	// successful Register and stays unchanged for the process lifetime. The Heartbeat handler rejects
	// requests with mismatched node_id so stale clients cannot drive old registrations.
	nodeID string

	// toolCaller is the node-side read-only tool-call surface. nil means not configured: ListTools
	// returns an empty tool set and CallTool always returns FailedPrecondition.
	toolCaller *toolcall.Caller

	// pending counts accepted-but-unfinished ApplyIntent calls per intent_id.
	// Heartbeat reports its sum as pending_intents so the control plane sees real
	// in-flight work instead of a hardcoded 0. Protected by mu.
	//
	// Use a reference count rather than a set: when the control plane delivers the same intent_id
	// twice concurrently, the first to finish must not erase the one still running (otherwise the count under-reports).
	pending map[string]int

	// startedAt is the wall-clock time when the service was constructed. Kept for information only
	// (a future health RPC can expose uptime from it); not exposed yet.
	startedAt time.Time
}

// Compile-time assertion: *agentService satisfies agentv1.AgentServiceServer.
//
// It does **not** catch newly added proto methods: the embedded UnimplementedAgentServiceServer
// already satisfies them, so compilation still passes and the node silently returns codes.Unimplemented
// for unimplemented methods at runtime. New RPCs must add their own handler and test — this only
// guards compile-time errors such as the interface signature changing.
var _ agentv1.AgentServiceServer = (*agentService)(nil)

// RollbackRunner executes a rollback plan.
//
// It is an interface (rather than *rollback.StepRunner directly) so tests can inject an implementation
// that only records calls without touching the host — PLAN tests must assert "not a single step executed".
type RollbackRunner interface {
	Run(ctx context.Context, steps []rollback.Step) error
}

// rollbackKeyFile is the on-disk filename (under dataDir) of the approve token HMAC key.
const rollbackKeyFile = "rollback_token.key"

// loadOrCreateRollbackKey reads <dataDir>/rollback_token.key; if missing it generates 32 random
// bytes and writes them with mode 0600.
//
// The mode must be 0600: this key is the root of the rollback channel — anyone who has it can sign
// approve tokens for themselves.
func loadOrCreateRollbackKey(dataDir string) ([]byte, error) {
	path := filepath.Join(dataDir, rollbackKeyFile)
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(b) == 0 {
			return nil, fmt.Errorf("rpc: rollback token key %s is empty", path)
		}
		return b, nil
	case !os.IsNotExist(err):
		return nil, fmt.Errorf("rpc: read rollback token key %s: %w", path, err)
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("rpc: generate rollback token key: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("rpc: mkdir %s: %w", dataDir, err)
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, fmt.Errorf("rpc: write rollback token key %s: %w", path, err)
	}
	return key, nil
}

// initRollbackTokens arms the rollback channel's token manager.
//
// An empty dataDir only marks the channel as not armed (handler always REFUSED) without refusing startup:
// production config validation already requires data_dir, so an empty value here can only come from tests
// bypassing validation. Key file I/O failures still fail startup — that is a real I/O fault, and a rollback channel
// silently degrading into "always REFUSED" is harder to notice than a startup error.
func (s *agentService) initRollbackTokens() error {
	if s.cfg == nil || s.cfg.DataDir == "" {
		return nil
	}
	key, err := loadOrCreateRollbackKey(s.cfg.DataDir)
	if err != nil {
		return err
	}
	s.rollbackTokens = rollback.NewTokenManager(key)
	return nil
}

// newAgentService constructs agentService from injected dependencies. Both main() and tests' rigs
// go through here; all optional dependencies express "not configured" as zero values.
//
// Parameter semantics:
//   - auditSeq is advanced by the transaction on each ApplyIntent outcome; nil allocates a private counter.
//   - non-nil backend overrides ApplyIntent's rollback backend selection (used by tests).
//   - non-nil txFactory replaces tx.New for constructing transactions; production passes nil for the real executor.
//   - auditLog is the per-process hash chain; nil makes ReportStatus return empty and transactions skip the chain.
//   - toolCaller is the read-only tool-call surface; nil means the node has no remote surface.
//
// startedAt is recorded at construction; uptime counts from construction (differs from actual listen time only by bind time).
func newAgentService(cfg *config.Config, certInfo *cert.Info, det *snapshot.Detector, auditSeq *atomic.Uint64, backend rollback.Backend, txFactory TxFactory, auditLog *audit.Local, toolCaller *toolcall.Caller) *agentService {
	if auditSeq == nil {
		auditSeq = new(atomic.Uint64)
	}
	return &agentService{
		cfg:            cfg,
		certInfo:       certInfo,
		snapshot:       det,
		auditSeq:       auditSeq,
		backend:        backend,
		txFactory:      txFactory,
		audit:          auditLog,
		toolCaller:     toolCaller,
		rollbackRunner: rollback.NewStepRunner(),
		pending:        map[string]int{},
		startedAt:      time.Now().UTC(),
	}
}

// beginIntent / endIntent / pendingIntentCount maintain the "accepted but unfinished" intent count.
// ApplyIntent calls them in pairs around the transaction, so this number reflects **in-flight**
// work, not historical totals.
func (s *agentService) beginIntent(intentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = map[string]int{}
	}
	s.pending[intentID]++
}

func (s *agentService) endIntent(intentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.pending[intentID]
	if !ok {
		return
	}
	if n <= 1 {
		delete(s.pending, intentID)
		return
	}
	s.pending[intentID] = n - 1
}

func (s *agentService) pendingIntentCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for _, n := range s.pending {
		total += n
	}
	return total
}

// selectedBackend returns the rollback backend for the
// current RPC invocation. If a test-injected backend is set,
// it is returned as-is (the detector is bypassed). Otherwise
// the agent selects via rollback.SelectBackend based on the
// live detector capability.
//
// The rollback point shape is passed in by the caller (PointForIntent is already computed in the handler);
// host capability is read from the detector: PointFile / PointTree always use built-in backends, and
// capability only participates in selection for PointVolume. The tree backend needs cfg.DataDir to locate
// the snapshot set, so it goes through SelectBackendFor with the data directory.
func (s *agentService) selectedBackend(point rollback.Point) (rollback.Backend, error) {
	if s.backend != nil {
		return s.backend, nil
	}
	return rollback.SelectBackendFor(point, s.snapshot.Capability(), s.cfg.DataDir)
}

// buildTx constructs each ApplyIntent transaction: a test-injected txFactory wins, otherwise the
// production default (tx.New + internal/exec dispatcher). The given backend and auditSeq are
// forwarded to the transaction verbatim.
//
// opts only take effect on the production default path: txFactory is a test stand-in, and whether it
// supports directory snapshots is up to the test itself.
//
// Also forwards the per-process hash-chain audit log (shared with report_status.go):
// tx.Local writes success / failure events to the chain on each ApplyIntent outcome.
func (s *agentService) buildTx(backend rollback.Backend, opts ...tx.Option) tx.Tx {
	if s.txFactory != nil {
		return s.txFactory(backend, s.cfg.DataDir, s.auditSeq, s.audit)
	}
	return tx.New(backend, exec.ApplyWithHandle, s.cfg.DataDir, s.auditSeq, s.audit, opts...)
}
