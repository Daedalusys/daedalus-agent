// SnapshotRequest handler: always refuses.
//
// This RPC's request body only carries reason (see proto), with no target path, so there
// is no way to decide what to snapshot. Per-kind snapshot points are created inside
// ApplyIntent — that call knows both kind and target, and the transaction layer has
// already checked by kind whether a rollback point exists. Guessing a directory here
// would only produce a copy unrelated to the intent, yet recorded as a "pre-plan snapshot".
// Use a gRPC status instead of an in-body refusal: without a snapshot there is no payload
// for the control plane to record, so transport-level failure semantics suffice.
package rpc

import (
	"context"
	"log"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

// SnapshotRequest implements agentv1.AgentServiceServer.SnapshotRequest.
func (s *agentService) SnapshotRequest(ctx context.Context, req *agentv1.SnapshotRequestRequest) (*agentv1.SnapshotResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "SnapshotRequest: nil request")
	}

	log.Printf("agent: SnapshotRequest refused (request carries no target path): reason=%q", req.Reason)
	return nil, status.Error(codes.FailedPrecondition,
		"SnapshotRequest: request carries no target path; per-kind snapshot points are created inside ApplyIntent")
}
