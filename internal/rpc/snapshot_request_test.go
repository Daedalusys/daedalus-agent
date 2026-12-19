package rpc

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/config"
	"github.com/Daedalusys/daedalus-agent/internal/snapshot"
)

// SnapshotRequest's request body only carries reason and has no target path — no information
// about what to snapshot. Per-kind snapshot points are created in ApplyIntent; guessing a
// directory here would only produce a copy unrelated to the intent.
func TestSnapshotRequest_RefusedNoTarget(t *testing.T) {
	svc := newAgentService(&config.Config{DataDir: t.TempDir()}, nil, snapshot.NewDetector(), nil, noopBackend{}, nil, nil, nil)

	_, err := svc.SnapshotRequest(context.Background(), &agentv1.SnapshotRequestRequest{Reason: "manual"})
	if err == nil {
		t.Fatal("应拒绝")
	}
	st, _ := status.FromError(err)
	if st.Code() != codes.FailedPrecondition {
		t.Errorf("code = %v, want FailedPrecondition", st.Code())
	}
	if !strings.Contains(st.Message(), "no target path") {
		t.Errorf("文案 = %q, want 含 no target path", st.Message())
	}
	if !strings.Contains(st.Message(), "ApplyIntent") {
		t.Errorf("文案 = %q, want 指向 ApplyIntent(快照点在那边建)", st.Message())
	}
}
