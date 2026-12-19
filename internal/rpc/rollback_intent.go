// RollbackIntent handler: PLAN builds a plan, APPLY verifies the token and executes.
//
// Boundaries (aligned with design D2/D3):
//
//   - PLAN **executes no commands**, only read-only queries of package manager history / versions;
//   - APPLY must carry plan_hash + approve_token, and the request's steps must recompute the same hash —
//     the plan cannot be silently swapped at APPLY time;
//   - The plan hash only covers fields that went on the wire, so an admin who wants to change commands must re-PLAN;
//   - Every outcome goes on the chain: rollback.planned / applied / refused / failed.
//
// Token semantics (do not over-read): it only proves that this APPLY is bound to that plan_hash,
// not that a human reviewed the plan — human-in-the-loop is guaranteed by the control plane.
package rpc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/rollback"
)

// RollbackIntent implements agentv1.AgentServiceServer.RollbackIntent.
func (s *agentService) RollbackIntent(ctx context.Context, req *agentv1.RollbackIntentRequest) (*agentv1.RollbackIntentResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "RollbackIntent: nil request")
	}
	if req.GetIntentId() == "" {
		return s.refuseRollback(req, "refused: intent_id is required"), nil
	}
	if req.GetRollbackHandle() == "" {
		return s.refuseRollback(req, "refused: rollback_handle is required"), nil
	}
	switch req.GetMode() {
	case agentv1.RollbackMode_ROLLBACK_MODE_PLAN:
		return s.rollbackPlan(ctx, req), nil
	case agentv1.RollbackMode_ROLLBACK_MODE_APPLY:
		return s.rollbackApply(ctx, req), nil
	}
	return s.refuseRollback(req, fmt.Sprintf("refused: unknown rollback mode %v", req.GetMode())), nil
}

// rollbackPlan builds an immutable plan + plan_hash + one-time token. Executes no commands.
func (s *agentService) rollbackPlan(ctx context.Context, req *agentv1.RollbackIntentRequest) *agentv1.RollbackIntentResponse {
	if s.rollbackTokens == nil {
		return s.refuseRollback(req, "refused: rollback channel is not armed")
	}
	plan, err := rollback.BuildPlan(ctx, req.GetRollbackHandle(), rollback.NewCommandAllower())
	if err != nil {
		return s.refuseRollback(req, fmt.Sprintf("refused: cannot build a rollback plan: %v", err))
	}
	// Steps modified by the admin are validated with the same rules as the execution phase before entering the plan.
	if len(req.GetSteps()) > 0 {
		steps, verr := s.validatePlanSteps(req.GetRollbackHandle(), req.GetSteps())
		if verr != nil {
			return s.refuseRollback(req, fmt.Sprintf("refused: %v", verr))
		}
		plan.Steps = steps
	}
	// If any step requires human review, the whole plan cannot be marked auto-executable: otherwise an admin
	// could insert a human-review step into an auto plan and the control plane would run it unattended via auto_ok.
	if hasHumanReview(plan.Steps) {
		plan.AutoOK = false
	}

	planHash := plan.Hash()
	token, err := s.rollbackTokens.Issue(planHash, req.GetIntentId(), time.Now())
	if err != nil {
		return s.refuseRollback(req, fmt.Sprintf("refused: cannot issue an approve token: %v", err))
	}

	seq := s.auditSeq.Add(1)
	s.recordOutcome(req.GetIntentId(), "rollback.planned", "planned", map[string]string{
		"handle":    plan.Handle,
		"plan_hash": planHash,
		"steps":     strconv.Itoa(len(plan.Steps)),
		"auto_ok":   strconv.FormatBool(plan.AutoOK),
	})
	return &agentv1.RollbackIntentResponse{
		Result:       agentv1.RollbackResult_ROLLBACK_RESULT_PLANNED,
		Steps:        protoSteps(plan.Steps),
		PlanHash:     planHash,
		ApproveToken: token,
		AuditSeq:     seq,
	}
}

// rollbackApply verifies the token and plan hash, then executes the steps.
func (s *agentService) rollbackApply(ctx context.Context, req *agentv1.RollbackIntentRequest) *agentv1.RollbackIntentResponse {
	if s.rollbackTokens == nil {
		return s.refuseRollback(req, "refused: rollback channel is not armed")
	}
	if req.GetApproveToken() == "" {
		return s.refuseRollback(req, "refused: approve_token is required for APPLY")
	}
	if req.GetPlanHash() == "" {
		return s.refuseRollback(req, "refused: plan_hash is required for APPLY")
	}
	if len(req.GetSteps()) == 0 {
		return s.refuseRollback(req, "refused: steps are required for APPLY")
	}

	steps, err := stepsFromProto(req.GetSteps(), req.GetRollbackHandle())
	if err != nil {
		return s.refuseRollback(req, fmt.Sprintf("refused: %v", err))
	}
	// Steps must match the plan: a hash mismatch means "the plan was swapped".
	plan := rollback.Plan{Handle: req.GetRollbackHandle(), Steps: steps}
	if plan.Hash() != req.GetPlanHash() {
		return s.refuseRollback(req, "refused: plan_hash does not match the steps")
	}
	// Path ownership of rm steps is re-checked by the agent against the package file list looked up by handle;
	// the request neither carries that list nor is trusted to declare it. This runs before token verification: a
	// failure to fetch the list must not burn a valid token for nothing. Execution-phase ValidateStep re-checks again, so it cannot be bypassed.
	if err := rollback.VerifyOwnership(steps); err != nil {
		return s.refuseRollback(req, fmt.Sprintf("refused: %v", err))
	}
	// The token binds plan_hash + intent_id and is single-use. Placed after the hash check: first confirm
	// this is the same plan, then consume the token.
	if err := s.rollbackTokens.Verify(req.GetApproveToken(), req.GetPlanHash(), req.GetIntentId(), time.Now()); err != nil {
		return s.refuseRollback(req, fmt.Sprintf("refused: %v", err))
	}

	if err := s.rollbackRunner.Run(ctx, steps); err != nil {
		// Execution failure and "plan failed validation" are two different outcomes: with the former the host may
		// have been modified, with the latter not a single step ran. The control plane sees different result codes.
		if errors.Is(err, rollback.ErrStepFailed) {
			return s.failedRollback(req, err)
		}
		return s.refuseRollback(req, fmt.Sprintf("refused: %v", err))
	}

	seq := s.auditSeq.Add(1)
	s.recordOutcome(req.GetIntentId(), "rollback.applied", "applied", map[string]string{
		"handle":    plan.Handle,
		"plan_hash": req.GetPlanHash(),
		"token_id":  tokenID(req.GetApproveToken()),
	})
	return &agentv1.RollbackIntentResponse{
		Result:   agentv1.RollbackResult_ROLLBACK_RESULT_APPLIED,
		Steps:    protoSteps(steps),
		PlanHash: req.GetPlanHash(),
		AuditSeq: seq,
	}
}

// validatePlanSteps merges admin-modified steps into the plan and validates them with the same rules
// as the execution phase.
//
// Path ownership for delete steps does not come from the request or the base plan: ValidateStep re-queries
// the package manager's file list by handle. The requester cannot widen deletion scope outside the package by "declaring these paths mine".
func (s *agentService) validatePlanSteps(handle string, protoSteps []*agentv1.RollbackStep) ([]rollback.Step, error) {
	steps, err := stepsFromProto(protoSteps, handle)
	if err != nil {
		return nil, err
	}
	for i := range steps {
		if err := rollback.ValidateStep(steps[i]); err != nil {
			return nil, fmt.Errorf("step %d: %w", i, err)
		}
	}
	return steps, nil
}

// hasHumanReview reports whether any step requires human review.
func hasHumanReview(steps []rollback.Step) bool {
	for _, s := range steps {
		if s.HumanReview {
			return true
		}
	}
	return false
}

// refuseRollback records a rollback refusal and returns an in-body refusal response.
//
// A refusal is a **successful** RPC: the control plane needs this record, and a transport error cannot
// distinguish "logical refusal" from "link broken".
func (s *agentService) refuseRollback(req *agentv1.RollbackIntentRequest, outcome string) *agentv1.RollbackIntentResponse {
	seq := s.auditSeq.Add(1)
	log.Printf("agent: RollbackIntent refused: intent_id=%q handle=%q mode=%v audit_seq=%d — %s",
		req.GetIntentId(), req.GetRollbackHandle(), req.GetMode(), seq, outcome)
	s.recordOutcome(req.GetIntentId(), "rollback.refused", outcome, map[string]string{
		"handle": req.GetRollbackHandle(),
		"reason": outcome,
	})
	return &agentv1.RollbackIntentResponse{
		Result:       agentv1.RollbackResult_ROLLBACK_RESULT_REFUSED,
		ErrorMessage: outcome,
		AuditSeq:     seq,
	}
}

// failedRollback records a mid-execution failure. Completed steps are not rolled back (no automatic rerun).
func (s *agentService) failedRollback(req *agentv1.RollbackIntentRequest, runErr error) *agentv1.RollbackIntentResponse {
	seq := s.auditSeq.Add(1)
	log.Printf("agent: RollbackIntent failed: intent_id=%q handle=%q audit_seq=%d err=%v",
		req.GetIntentId(), req.GetRollbackHandle(), seq, runErr)
	s.recordOutcome(req.GetIntentId(), "rollback.failed", fmt.Sprintf("failed: %v", runErr), map[string]string{
		"handle":    req.GetRollbackHandle(),
		"plan_hash": req.GetPlanHash(),
		"error":     runErr.Error(),
	})
	return &agentv1.RollbackIntentResponse{
		Result:       agentv1.RollbackResult_ROLLBACK_RESULT_FAILED,
		ErrorMessage: runErr.Error(),
		AuditSeq:     seq,
	}
}

// tokenID leaves a token fingerprint on the chain instead of the token itself.
func tokenID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:8])
}

// protoSteps moves internal steps onto the wire.
func protoSteps(steps []rollback.Step) []*agentv1.RollbackStep {
	out := make([]*agentv1.RollbackStep, 0, len(steps))
	for _, s := range steps {
		out = append(out, &agentv1.RollbackStep{
			Kind:                kindToProto(s.Kind),
			Command:             s.Command,
			Rationale:           s.Rationale,
			HumanReviewRequired: s.HumanReview,
		})
	}
	return out
}

// stepsFromProto moves wire steps back to the internal form. The handle comes from the request (steps carry no handle).
func stepsFromProto(steps []*agentv1.RollbackStep, handle string) ([]rollback.Step, error) {
	out := make([]rollback.Step, 0, len(steps))
	for i, s := range steps {
		if s == nil {
			return nil, fmt.Errorf("step %d is nil", i)
		}
		kind, err := kindFromProto(s.GetKind())
		if err != nil {
			return nil, fmt.Errorf("step %d: %w", i, err)
		}
		out = append(out, rollback.Step{
			Kind:        kind,
			Command:     s.GetCommand(),
			Rationale:   s.GetRationale(),
			HumanReview: s.GetHumanReviewRequired(),
			Handle:      handle,
		})
	}
	return out, nil
}

// kindToProto is the only mapping from internal step kind → wire enum.
func kindToProto(k rollback.StepKind) agentv1.RollbackStepKind {
	switch k {
	case rollback.StepNativeUndo:
		return agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_NATIVE_UNDO
	case rollback.StepPackageRemove:
		return agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_PACKAGE_REMOVE
	case rollback.StepFileDelete:
		return agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_FILE_DELETE
	case rollback.StepManual:
		return agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_MANUAL
	}
	return agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_UNSPECIFIED
}

// kindFromProto maps wire enum → internal step kind. Unknown enums are always refused
// (fail-closed, no guessing).
func kindFromProto(k agentv1.RollbackStepKind) (rollback.StepKind, error) {
	switch k {
	case agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_NATIVE_UNDO:
		return rollback.StepNativeUndo, nil
	case agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_PACKAGE_REMOVE:
		return rollback.StepPackageRemove, nil
	case agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_FILE_DELETE:
		return rollback.StepFileDelete, nil
	case agentv1.RollbackStepKind_ROLLBACK_STEP_KIND_MANUAL:
		return rollback.StepManual, nil
	}
	return rollback.StepUnspecified, fmt.Errorf("unknown rollback step kind %v", k)
}
