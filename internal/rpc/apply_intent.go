// ApplyIntent handler: admission + local transaction + audit reporting.
//
// Admission is decided by "does this change have a rollback point", not by "does the host have a snapshot mechanism":
// the latter answers how restoration would be done, unrelated to whether a restore point exists. Only high-risk
// intents with no rollback point are refused; unknown kinds are always refused (fail-closed). Host snapshot
// mechanisms (btrfs/lvm/snapper) do not enter MVP judgement; `snapshot_capability` only reports what the host provides.
//
// Audit:
//
// Every ApplyIntent terminal outcome goes into the per-process JSONL hash chain (internal/audit, single write entry
// sdkAudit.LogAudit): outcomes that enter the transaction are written by internal/tx as success / failure /
// rollback_failed / cancelled / presnapshot_failed; the two terminal outcomes that happen before tx.Run
// (admission refusal, backend selection failure) are written here as refused / backend_unavailable.
// Standard library log lines stay — journald's immediate troubleshooting view and the chain's forensic view serve two different purposes.
//
// audit_seq and chain seq are two different sequences: the former is an in-process monotonic counter (+1 per
// outcome, reset on process restart); the latter is the chain file's line number (continuous across restarts).
// They happen to be numerically equal on some paths, but that is not a contract: the response's
// AuditSeq keeps the former, and the report_status cursor uses the latter.
package rpc

import (
	"context"
	"fmt"
	"log"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/audit"
	"github.com/Daedalusys/daedalus-agent/internal/exec"
	"github.com/Daedalusys/daedalus-agent/internal/filespec"
	"github.com/Daedalusys/daedalus-agent/internal/rollback"
	"github.com/Daedalusys/daedalus-agent/internal/tx"
)

// knownIntentKinds is the whitelist of resource kinds the agent recognizes. Use an explicit list rather than
// "PointFor does not return None means recognized": package / service are known yet have no rollback point,
// and mixing the two would make "unsupported kind" and "supported but no rollback promise" share one reason.
var knownIntentKinds = map[string]struct{}{
	"file":    {},
	"package": {},
	"service": {},
}

func isKnownIntentKind(kind string) bool {
	_, ok := knownIntentKinds[kind]
	return ok
}

// refuseIntent records an admission refusal and returns an in-body refusal response.
//
// The only refusal code available is REFUSED_SNAPSHOT_CAPABILITY_NONE (the proto has no closer
// enum); the real reason goes in error_message — this is a known naming wart, so readers of the enum
// should not treat the result code as the whole reason. A refusal is a **successful** RPC: the control plane needs
// this record, and transport errors cannot distinguish "logical refusal" from "link broken".
func (s *agentService) refuseIntent(req *agentv1.ApplyIntentRequest, tool, outcome string, extra map[string]string) *agentv1.ApplyIntentResponse {
	auditSeq := s.auditSeq.Add(1)
	log.Printf("agent: ApplyIntent refused: intent_id=%q kind=%q target=%q audit_seq=%d — %s",
		req.IntentId, req.Kind, req.Target, auditSeq, outcome)
	args := map[string]string{"target": req.Target, "kind": req.Kind}
	for k, v := range extra {
		args[k] = v
	}
	s.recordOutcome(req.IntentId, tool, outcome, args)
	return &agentv1.ApplyIntentResponse{
		Result:       agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_REFUSED_SNAPSHOT_CAPABILITY_NONE,
		ErrorMessage: outcome,
		AuditSeq:     auditSeq,
	}
}

// ApplyIntent implements agentv1.AgentServiceServer.ApplyIntent.
func (s *agentService) ApplyIntent(ctx context.Context, req *agentv1.ApplyIntentRequest) (*agentv1.ApplyIntentResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "ApplyIntent: nil request")
	}

	point := rollback.PointForIntent(req)

	// 1. Unknown kind: it has neither a rollback point nor an executor. Allowing it
	// would make the control plane think the agent will do something when it will do nothing.
	if !isKnownIntentKind(req.Kind) {
		return s.refuseIntent(req, "apply_intent.refused", fmt.Sprintf("refused: unknown intent kind %q", req.Kind), nil), nil
	}

	// 2. High-risk on a kind that cannot even "possibly produce a handle": refuse. Low-risk is not
	// refused for lacking a rollback point — whether to act is a risk question, not a capability question.
	//
	// package / service handles are only obtainable after apply, so their decision happens
	// after the transaction (step 5): a non-empty handle passes; an empty handle refuses for high-risk.
	if point == rollback.PointNone && req.RiskClass == agentv1.RiskClass_RISK_CLASS_HIGH && !exec.HandleCapable(req.Kind) {
		return s.refuseIntent(req, "apply_intent.refused", fmt.Sprintf("refused: high-risk intent on a kind without rollback point: kind=%s", req.Kind), nil), nil
	}

	// 3. Directory-level file intent: parse the spec once here and inject snapshot paths into the transaction.
	// Validation must happen before entering the transaction — an out-of-bounds or mistyped spec must not
	// create a snapshot first, let alone write files; on failure there is no "partial snapshot" to clean up.
	//
	// Parsing/validation rules live only in internal/filespec; do not duplicate checks here.
	var txOpts []tx.Option
	if point == rollback.PointTree {
		spec, serr := filespec.Parse(req.SpecJson)
		if serr != nil {
			return s.refuseIntent(req, "apply_intent.refused", fmt.Sprintf("refused: invalid file spec_json: %v", serr), nil), nil
		}
		if verr := spec.Validate(req.Target); verr != nil {
			return s.refuseIntent(req, "apply_intent.refused", fmt.Sprintf("refused: directory file spec rejected: %v", verr), nil), nil
		}
		paths := spec.SnapshotPaths(req.Target)
		txOpts = append(txOpts, tx.WithSnapshotPaths(func(*agentv1.ApplyIntentRequest) ([]string, error) {
			return paths, nil
		}))
	}

	// 4. Everything else is allowed. Only intents with a **rollback point** need a backend: file always uses the
	// built-in copy/tree, and volume-level (no producer in v0) consults host capability. Low-risk intents with
	// no rollback point create no snapshot at all; if backend selection ran here too, "no rollback point" would
	// be misclassified as "configuration error" and the whole low-risk leg would be refused (real-machine
	// regression: low-risk package on vma/AlmaLinux 9 was refused exactly this way).
	var backend rollback.Backend
	if point != rollback.PointNone {
		var berr error
		backend, berr = s.selectedBackend(point)
		if berr != nil {
			return s.refuseIntent(req, "apply_intent.backend_unavailable", fmt.Sprintf("backend_unavailable: %v", berr), map[string]string{"error": berr.Error()}), nil
		}
	}

	// pending only covers intents that actually enter the transaction: admission refusals have already
	// terminated and must not inflate the "unfinished work" count.
	s.beginIntent(req.IntentId)
	defer s.endIntent(req.IntentId)

	tx := s.buildTx(backend, txOpts...)
	resp, err := tx.Run(ctx, req)
	if err != nil {
		return nil, err
	}

	// 5. High-risk package / service: without a rollback anchor it does not count.
	//
	// Why after the transaction: the handle is only known to the executor after apply, so it cannot be decided before.
	// Why "reclassify" rather than "refuse early": refusing early would block all high-risk package installs —
	// the exact thing this rollback handle exists to solve (high-risk changes generally have no promisable rollback point).
	// Low-risk is unaffected: whether to perform a low-risk change is a risk question, not a capability question.
	//
	// Only reclassify SUCCESS: failure outcomes (TRANSIENT / PERSISTENT) are already failures; turning them into
	// REFUSED would make the control plane abandon a retry that might still succeed.
	if resp.GetResult() == agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS &&
		req.RiskClass == agentv1.RiskClass_RISK_CLASS_HIGH && exec.HandleCapable(req.Kind) && resp.GetRollbackHandle() == "" {
		return s.refuseIntent(req, "apply_intent.refused",
			fmt.Sprintf("refused: high-risk intent applied but produced no rollback handle: kind=%s target=%s", req.Kind, req.Target),
			map[string]string{"reason": "rollback_handle_unavailable"}), nil
	}
	return resp, nil
}

// recordOutcome writes an ApplyIntent outcome that terminated before entering the transaction into the
// per-process hash chain (same chain and write entry as internal/tx).
//
// Why in the handler rather than tx: admission refusals and backend selection failures return before tx.Run
// and never reach the state machine; without this entry the chain could not distinguish "never received the
// intent" from "received but refused fail-closed" — exactly the distinction the control plane shows auditors.
//
// When audit is nil (tests or unconfigured chain) skip it; a chain write failure only logs and never
// changes the RPC's outward outcome — consistent with internal/tx.
func (s *agentService) recordOutcome(intentID, tool, outcome string, args map[string]string) {
	if s.audit == nil {
		return
	}
	if _, err := s.audit.Log(audit.Event{
		Identity: intentID,
		Tool:     tool,
		Args:     args,
		Outcome:  outcome,
	}); err != nil {
		log.Printf("agent: audit log (%s) failed: %v", tool, err)
	}
}
