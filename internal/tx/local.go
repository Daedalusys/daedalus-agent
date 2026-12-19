// Package tx owns daedalus-agent's local transaction state machine, giving ApplyIntent
// pre-snapshot → apply → post-snapshot / rollback semantics.
//
// State machine (pseudo-code):
//
//		point = rollback.PointFor(intent.Kind)
//		if point == file:
//		    pre-snapshot: backend.CreateSnapshot(intent.Target → <dataDir>/snapshots/<intent_id>.snap)
//		apply:            applyFn(ctx, intent)              [internal/exec]
//		if apply.ok:
//		    success:      result = SUCCESS, audit_seq++, log
//		else if point == file:
//		    rollback:     backend.Restore(snap → intent.Target)
//		    if rollback.ok:
//	           result = PERSISTENT_FAILURE, if the executor classifies the failure as non-retryable
//		                 (exec.ErrPersistent / ErrUnsupportedKind);
//	                    otherwise TRANSIENT_FAILURE (rolled back, retry is safe)
//		    else:
//	           result = PERSISTENT_FAILURE (the rollback mechanism itself is broken; needs manual intervention)
//		else:
//	       no rollback:  result still follows retryability; message clearly says no rollback point
//
// The three failure modes (snapshot failure, apply failure with successful rollback, apply failure with failed
// rollback) are deliberately reported separately so the control plane can give useful failure buckets. A generic "ApplyIntent
// failed" would lose the difference between "rollback still works, safe to retry" and "rollback broken, host state undefined".
//
// Retryability comes from executor error sentinels (internal/exec): a missing package or unknown kind should
// not be retried automatically; package manager lock contention or network blips can. When the executor cannot
// tell, report non-retryable — automatically retrying an operation that never succeeds costs more.
//
// Admission boundary:
//
//	handler-level admission (high-risk with no rollback point → refuse) lives in internal/rpc/apply_intent.go,
//	not here. tx assumes the caller already admitted the intent. Defence in depth: even if a future caller skips
//	the admission check, pre-snapshot here on a nil backend blows up with a clear nil dereference rather than
//	being swallowed silently by "best-effort".
//
// Audit / audit_seq:
//
//	The audit sequence comes from the in-process atomic.Uint64 counter; events persist through internal/audit
//	(single entry, the hash chain written by sdkAudit.LogAudit).
//
// Rollback capability boundary:
//
//	Only kind=file has a rollback point, and the snapshot source is the modified file itself. package / service
//	change host state (package database / unit files); file-level copies cannot restore them, so they neither
//	snapshot nor restore, and never say "rolled back".
package tx

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync/atomic"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/audit"
	"github.com/Daedalusys/daedalus-agent/internal/exec"
	"github.com/Daedalusys/daedalus-agent/internal/rollback"
)

// ApplyFunc is the apply step the transaction state machine calls between pre-snapshot and
// post-snapshot. The production implementation is internal/exec's ApplyWithHandle: it dispatches by
// intent.Kind and returns a durably referenceable rollback handle (empty string when none).
//
// Implementations **must** honour ctx.Done(): a long apply that ignores ctx stalls graceful
// shutdown of the gRPC service — see internal/daemon's 30s ShutdownTimeout.
type ApplyFunc func(ctx context.Context, intent *agentv1.ApplyIntentRequest) (handle string, err error)

// Tx is the per-intent transaction. Construct via New() with
// a non-nil rollback.Backend (the handler enforces the
// admission check separately).
type Tx interface {
	// Run executes the pre-snapshot → apply → post-snapshot
	// state machine and returns the wire-level response.
	//
	// Tx.Run ALWAYS returns a non-nil (*ApplyIntentResponse,
	// nil) — even on tx failures. The result-code field
	// (SUCCESS / TRANSIENT_FAILURE / PERSISTENT_FAILURE) is
	// the tx-level outcome, NOT a gRPC transport error. Only
	// truly exceptional conditions (out of memory, nil
	// pointer on a nil backend, etc.) return a non-nil
	// error — the handler maps those to codes.Internal.
	Run(ctx context.Context, intent *agentv1.ApplyIntentRequest) (*agentv1.ApplyIntentResponse, error)
}

// Local is the production Tx implementation. Holds the
// rollback backend, the apply step, and the data dir under
// which snapshot files live. Safe for concurrent use across
// goroutines IF the backend is safe (BtrfsBackend /
// RsyncBackend are both safe per-call as long as the same
// backend is not invoked in parallel on the same path — the
// gRPC server processes one ApplyIntent per stream, so this
// is true in practice).
type Local struct {
	backend  rollback.Backend
	apply    ApplyFunc
	dataDir  string
	auditSeq *atomic.Uint64
	audit    *audit.Local

	// pathsFn resolves "which paths does this intent copy". nil means the default:
	// a single-file intent snapshots intent.Target itself. Directory-level intents must inject it —
	// otherwise no snapshot point is available; better to write nothing than "write first, figure out restore later".
	pathsFn func(*agentv1.ApplyIntentRequest) ([]string, error)
}

// Option is an optional assembly knob for Local.
type Option func(*Local)

// WithSnapshotPaths injects the snapshot-path resolver function.
//
// Why a function rather than a path list: paths are determined by the spec, and the spec is parsed outside tx.
// The handler parses it and passes the result to tx; tx does not need to know the spec's shape.
func WithSnapshotPaths(fn func(*agentv1.ApplyIntentRequest) ([]string, error)) Option {
	return func(l *Local) {
		l.pathsFn = fn
	}
}

// postStateRecorder can record post-apply state into the snapshot manifest for pre-restore conflict detection.
//
// It is an optional capability rather than part of PathSetBackend: not every path-set backend can do
// conflict detection (no manifest means no post state to record).
type postStateRecorder interface {
	RecordPostState(snapshotDir string, paths []string) error
}

// New constructs a Local transaction. backend may be nil when the intent has no rollback point
// (PointNone) — such an intent creates no snapshot at all; once there is a rollback point with a nil
// backend, Run fails closed with an error rather than waiting for a nil pointer in CreateSnapshot.
//
// auditSeq may be nil — in that case the tx uses a private
// counter. Production wires a shared *atomic.Uint64 so audit
// sequence numbers are unique across all RPCs.
//
// audit may be nil — the tx then skips audit-event emission
// (no error). Production wires the per-process *audit.Local
// shared with report_status.go; tests pass nil to avoid
// the chain file.
func New(backend rollback.Backend, apply ApplyFunc, dataDir string, auditSeq *atomic.Uint64, auditLog *audit.Local, opts ...Option) *Local {
	if auditSeq == nil {
		auditSeq = new(atomic.Uint64)
	}
	l := &Local{
		backend:  backend,
		apply:    apply,
		dataDir:  dataDir,
		auditSeq: auditSeq,
		audit:    auditLog,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(l)
		}
	}
	return l
}

// resolveSnapshotPaths returns the paths this intent should copy. A directory-level intent without
// an injected resolver does not guess a default: the whole target directory is not "a set of named subpaths".
func (t *Local) resolveSnapshotPaths(intent *agentv1.ApplyIntentRequest) ([]string, error) {
	if t.pathsFn == nil {
		return nil, errors.New("no snapshot path resolver configured for a directory rollback point")
	}
	paths, err := t.pathsFn(intent)
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, errors.New("snapshot path resolver returned no paths")
	}
	return paths, nil
}

// Run executes the state machine. See the package comment
// for the semantics. The returned response's result field is
// the wire-level outcome; ErrorMessage carries a
// human-readable triage string; AuditSeq is the per-process
// monotonic sequence number (T7 replaces with the JSONL
// chain).
func (t *Local) Run(ctx context.Context, intent *agentv1.ApplyIntentRequest) (*agentv1.ApplyIntentResponse, error) {
	if intent == nil {
		// Defence in depth: handler already validates
		// this, but a tx caller bypassing the handler
		// (e.g. a future test) should still see a clean
		// error rather than a nil-deref.
		return nil, fmt.Errorf("tx: nil intent")
	}

	// 1. Resolve the rollback point from kind + spec shape. Unknown kinds never have a rollback point —
	// "unrecognized" does not mean "has restoration means"; for file, an entries-shaped spec is a set of
	// paths (directory rollback point), while the old shape is still single-file.
	point := rollback.PointForIntent(intent)

	// A rollback point requires a backend: fail immediately on assembly error rather than waiting for a nil
	// pointer in CreateSnapshot. Without a rollback point, backend may be nil (handler does not select one for PointNone).
	if point != rollback.PointNone && t.backend == nil {
		return nil, fmt.Errorf("tx: rollback point %v needs a backend, got nil", point)
	}

	// Directory-level rollback points must be served by a backend that can store a set of paths. A single-path
	// backend would only fail at snapshot time; a type mismatch cannot even express that failure clearly, so reject it here.
	var pathSet rollback.PathSetBackend
	if point == rollback.PointTree {
		var ok bool
		pathSet, ok = t.backend.(rollback.PathSetBackend)
		if !ok {
			return nil, fmt.Errorf("tx: rollback point %v needs a path-set backend, got %T", point, t.backend)
		}
	}

	// 2. Snapshot paths are fixed by intent_id: when the same intent is redelivered it must recognize the previous
	// round's copy rather than creating a new one each time. Base blocks path separators in intent_id — it comes
	// from the control plane and must not be able to carry write points outside dataDir.
	//
	// A single-file snapshot is one .snap file; a directory snapshot is a directory (manifest.json +
	// objects/). Their lifetimes and GC rules differ, so they cannot share a path.
	snapshotPath := filepath.Join(t.dataDir, "snapshots", filepath.Base(intent.IntentId)+".snap")
	if point == rollback.PointTree {
		snapshotPath = filepath.Join(t.dataDir, "snapshots", filepath.Base(intent.IntentId))
	}

	// A directory-level intent must know "which paths were named" before it can snapshot. If it cannot,
	// fail closed: better not write the whole intent than snapshot the entire directory as one file.
	var snapshotPaths []string
	if point == rollback.PointTree {
		paths, perr := t.resolveSnapshotPaths(intent)
		if perr != nil {
			rbSeq := t.auditSeq.Add(1)
			log.Printf("agent: tx cannot resolve snapshot paths: intent_id=%q err=%v audit_seq=%d",
				intent.IntentId, perr, rbSeq)
			// This is also a terminal outcome: without a trace on the chain, later it is impossible to distinguish
			// "never received this intent" from "received but could not even parse snapshot paths".
			if t.audit != nil {
				if _, aerr := t.audit.Log(audit.Event{
					Identity: intent.IntentId,
					Tool:     "apply_intent.presnapshot_failed",
					Args: map[string]string{
						"target": intent.Target,
						"kind":   intent.Kind,
					},
					Outcome: fmt.Sprintf("presnapshot_failed: %v", perr),
				}); aerr != nil {
					log.Printf("agent: audit log (presnapshot_failed) failed: %v", aerr)
				}
			}
			return &agentv1.ApplyIntentResponse{
				Result:       agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_PERSISTENT_FAILURE,
				ErrorMessage: fmt.Sprintf("directory rollback needs snapshot paths: %v", perr),
				AuditSeq:     rbSeq,
			}, nil
		}
		snapshotPaths = paths
	}

	seq := t.auditSeq.Add(1)

	// 3. Pre-snapshot. Only kinds with a rollback point snapshot: package / service change host state,
	// and file-level copies cannot restore them; snapshotting would only provide cover for the lie
	// "rolled back".
	var sourcePath string
	if point == rollback.PointFile || point == rollback.PointTree {
		var snapErr error
		if point == rollback.PointFile {
			sourcePath = intent.Target
			snapErr = t.backend.CreateSnapshot(sourcePath, snapshotPath)
		} else {
			snapErr = pathSet.CreateSnapshotSet(snapshotPaths, snapshotPath)
		}
		// Failure means the host has not been modified yet — report TRANSIENT so the control plane retries
		// (typically snapshot volume ENOSPC).
		if snapErr != nil {
			log.Printf("agent: tx pre-snapshot failed: intent_id=%q target=%q err=%v audit_seq=%d",
				intent.IntentId, intent.Target, snapErr, seq)
			// Snapshot failure must also leave a trace: although nothing modified the host, "the transaction was
			// attempted and the snapshot broke" itself needs a traceable record.
			if t.audit != nil {
				if _, aerr := t.audit.Log(audit.Event{
					Identity: intent.IntentId,
					Tool:     "apply_intent.presnapshot_failed",
					Args: map[string]string{
						"target": intent.Target,
						"kind":   intent.Kind,
					},
					Outcome: fmt.Sprintf("presnapshot_failed: %v", snapErr),
				}); aerr != nil {
					log.Printf("agent: audit log (presnapshot_failed) failed: %v", aerr)
				}
			}
			return &agentv1.ApplyIntentResponse{
				Result:       agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_TRANSIENT_FAILURE,
				ErrorMessage: fmt.Sprintf("pre-snapshot failed: %v", snapErr),
				AuditSeq:     seq,
			}, nil
		}
	}

	// 4. Apply. The real executor (internal/exec) changes the machine here. On failure, first inspect whether
	// the error is retryable or not, then decide whether to restore and which result code to report —
	// the control plane uses that to decide automatic retries (TRANSIENT up to 3 times; PERSISTENT no retry).
	//
	// A handle exists only on success: on failure paths the package manager history may contain an old
	// transaction with the same name; grabbing an old id would roll back a change unrelated to this one.
	handle, err := t.apply(ctx, intent)
	if err != nil {
		cancelled := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		persistent := errors.Is(err, exec.ErrPersistent) || errors.Is(err, exec.ErrUnsupportedKind)

		// 4a. No rollback point (PointNone, and PointVolume which has no producer this release).
		// No snapshot means no restore, and the message must say so honestly — this "no rollback point"
		// is the control plane's only basis for distinguishing "restored and retryable" from "host state unknown".
		if point != rollback.PointFile && point != rollback.PointTree {
			rbSeq := t.auditSeq.Add(1)
			log.Printf("agent: tx apply failed, no rollback point: intent_id=%q kind=%q apply_err=%v audit_seq=%d",
				intent.IntentId, intent.Kind, err, rbSeq)
			if t.audit != nil {
				tool := "apply_intent.failure"
				outcome := fmt.Sprintf("apply_failed: %v (no rollback point for kind=%s)", err, intent.Kind)
				if cancelled {
					tool = "apply_intent.cancelled"
					outcome = fmt.Sprintf("cancelled: %v (no rollback point for kind=%s)", err, intent.Kind)
				}
				if _, aerr := t.audit.Log(audit.Event{
					Identity: intent.IntentId,
					Tool:     tool,
					Args: map[string]string{
						"target": intent.Target,
						"kind":   intent.Kind,
					},
					Outcome: outcome,
				}); aerr != nil {
					log.Printf("agent: audit log (failure) failed: %v", aerr)
				}
			}
			result := agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_TRANSIENT_FAILURE
			if persistent {
				result = agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_PERSISTENT_FAILURE
			}
			return &agentv1.ApplyIntentResponse{
				Result:       result,
				ErrorMessage: fmt.Sprintf("apply failed, no rollback point for kind=%s: %v", intent.Kind, err),
				AuditSeq:     rbSeq,
			}, nil
		}

		// 4b. Rollback point present: copy the snapshot back first. Directory-level intents restore a set of
		// paths; single-file intents restore that one file.
		var rbErr error
		restoredDesc := sourcePath
		if point == rollback.PointTree {
			rbErr = pathSet.RestoreSet(snapshotPath, snapshotPaths)
			restoredDesc = strings.Join(snapshotPaths, ",")
		} else {
			rbErr = t.backend.Restore(snapshotPath, sourcePath)
		}
		if rbErr != nil {
			// Restore also failed. This is the PERSISTENT_FAILURE case — the host may be in an undefined
			// state and the agent must shout about it.
			rbSeq := t.auditSeq.Add(1)
			log.Printf("agent: tx apply failed AND rollback failed: intent_id=%q apply_err=%v rollback_err=%v audit_seq=%d",
				intent.IntentId, err, rbErr, rbSeq)
			if t.audit != nil {
				if _, aerr := t.audit.Log(audit.Event{
					Identity: intent.IntentId,
					Tool:     "apply_intent.rollback_failed",
					Args: map[string]string{
						"target": intent.Target,
						"kind":   intent.Kind,
					},
					Outcome: fmt.Sprintf("apply_failed: %v; rollback_failed: %v", err, rbErr),
				}); aerr != nil {
					log.Printf("agent: audit log (rollback_failed) failed: %v", aerr)
				}
			}
			return &agentv1.ApplyIntentResponse{
				Result:       agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_PERSISTENT_FAILURE,
				ErrorMessage: fmt.Sprintf("apply failed AND rollback failed (host may be in undefined state): apply=%v rollback=%v", err, rbErr),
				AuditSeq:     rbSeq,
			}, nil
		}
		// Restore succeeded. The result code still depends on whether the failure is worth retrying: even
		// after a successful restore, a non-retryable failure must report PERSISTENT, otherwise the control
		// plane would retry an operation that can never succeed.
		rbSeq := t.auditSeq.Add(1)
		log.Printf("agent: tx apply failed, rolled back: intent_id=%q path=%q apply_err=%v audit_seq=%d",
			intent.IntentId, restoredDesc, err, rbSeq)
		if t.audit != nil {
			tool := "apply_intent.failure"
			outcome := fmt.Sprintf("apply_failed: %v (rolled back)", err)
			if cancelled {
				// Cancellation by control-plane timeout must leave a distinguishable record, not be
				// conflated with an ordinary failure.
				tool = "apply_intent.cancelled"
				outcome = fmt.Sprintf("cancelled: %v (rolled back)", err)
			}
			if _, aerr := t.audit.Log(audit.Event{
				Identity: intent.IntentId,
				Tool:     tool,
				Args: map[string]string{
					"target": intent.Target,
					"kind":   intent.Kind,
				},
				Outcome: outcome,
			}); aerr != nil {
				log.Printf("agent: audit log (failure) failed: %v", aerr)
			}
		}
		result := agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_TRANSIENT_FAILURE
		if persistent {
			result = agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_PERSISTENT_FAILURE
		}
		return &agentv1.ApplyIntentResponse{
			Result:       result,
			ErrorMessage: fmt.Sprintf("apply failed, rolled back %s: %v", restoredDesc, err),
			AuditSeq:     rbSeq,
		}, nil
	}

	// 4. Success. Build the response with a deterministic
	// tx_id derived from intent_id (so retry / re-apply of
	// the same intent yields the same tx_id — useful for
	// the audit chain in T7).
	//
	// Directory-level intents also record post-apply state: conflict detection before restore uses it to tell
	// whether a path was touched by someone else after apply. If recording fails only log it — the apply has
	// already happened and must not be reported as failed because state recording failed.
	if point == rollback.PointTree {
		if recorder, ok := t.backend.(postStateRecorder); ok {
			if perr := recorder.RecordPostState(snapshotPath, snapshotPaths); perr != nil {
				log.Printf("agent: tx post state recording failed: intent_id=%q err=%v", intent.IntentId, perr)
			}
		}
	}
	txID := "tx-" + intent.IntentId
	if t.audit != nil {
		if _, aerr := t.audit.Log(audit.Event{
			Identity: intent.IntentId,
			Tool:     "apply_intent.success",
			Args: map[string]string{
				"target": intent.Target,
				"kind":   intent.Kind,
				"tx_id":  txID,
			},
			Outcome: "ok",
		}); aerr != nil {
			log.Printf("agent: audit log (success) failed: %v", aerr)
		}
		// Changes landed but left no restorable anchor: the chain must record this separately. Otherwise later
		// it is impossible to distinguish "this kind never had a handle" from "the handle was not captured".
		if exec.HandleCapable(intent.Kind) && handle == "" {
			if _, aerr := t.audit.Log(audit.Event{
				Identity: intent.IntentId,
				Tool:     "apply_intent.rollback_handle_unavailable",
				Args: map[string]string{
					"target": intent.Target,
					"kind":   intent.Kind,
				},
				Outcome: "rollback_handle_unavailable: 变更已落地,但没抓到包管理器/服务管理器的事务标识",
			}); aerr != nil {
				log.Printf("agent: audit log (rollback_handle_unavailable) failed: %v", aerr)
			}
		}
	}
	return &agentv1.ApplyIntentResponse{
		Result:         agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS,
		TxId:           txID,
		AuditSeq:       seq,
		RollbackHandle: handle,
	}, nil
}
