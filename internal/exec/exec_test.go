package exec_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/exec"
)

// fakeExecutor records whether dispatch really reached it; used to verify Apply's kind lookup,
// not any real execution semantics (that belongs to package/file/service tests).
type fakeExecutor struct {
	calls      int
	lastIntent *agentv1.ApplyIntentRequest
	err        error
}

var (
	registerFakeOnce sync.Once
)

func (f *fakeExecutor) Apply(_ context.Context, intent *agentv1.ApplyIntentRequest) error {
	f.calls++
	f.lastIntent = intent
	return f.err
}

// Kinds outside the table (or misspelled) must fail closed: no guessing, no silent success.
func TestApply_UnknownKindIsUnsupported(t *testing.T) {
	err := exec.Apply(context.Background(), &agentv1.ApplyIntentRequest{Kind: "bogus.set"})
	if !errors.Is(err, exec.ErrUnsupportedKind) {
		t.Fatalf("got %v, want %v", err, exec.ErrUnsupportedKind)
	}
}

// A matching kind must be forwarded verbatim to the registered executor, and the request must not be copied/mutated.
func TestApply_DispatchesToRegisteredKind(t *testing.T) {
	fake := &fakeExecutor{}
	registerFakeOnce.Do(func() { exec.Register("fake.set", fake) })
	intent := &agentv1.ApplyIntentRequest{IntentId: "i-1", Kind: "fake.set", Target: "x"}

	if err := exec.Apply(context.Background(), intent); err != nil {
		t.Fatalf("Apply: unexpected err: %v", err)
	}
	if fake.calls != 1 {
		t.Fatalf("fake calls = %d, want 1", fake.calls)
	}
	if fake.lastIntent != intent {
		t.Errorf("dispatched intent = %v, want the original request", fake.lastIntent)
	}
}

// Empty kind is as invalid as unknown kind: fail closed.
func TestApply_EmptyKindIsUnsupported(t *testing.T) {
	err := exec.Apply(context.Background(), &agentv1.ApplyIntentRequest{Kind: ""})
	if !errors.Is(err, exec.ErrUnsupportedKind) {
		t.Fatalf("got %v, want %v", err, exec.ErrUnsupportedKind)
	}
}

// A second fake beyond fakeExecutor: returns a bare error **without a sentinel**, to verify
// the dispatch boundary falls back to non-retryable for unclassified executor errors (otherwise upper-layer default routing
// would treat it as retryable).
type unclassifiedExecutor struct{}

func (unclassifiedExecutor) Apply(_ context.Context, _ *agentv1.ApplyIntentRequest) error {
	return errors.New("executor forgot to classify this failure")
}

var unclassifiedOnce sync.Once

func TestApply_UnclassifiedExecutorErrorIsPersistent(t *testing.T) {
	unclassifiedOnce.Do(func() { exec.Register("unclassified.set", unclassifiedExecutor{}) })

	err := exec.Apply(context.Background(), &agentv1.ApplyIntentRequest{Kind: "unclassified.set", Target: "x"})
	if !errors.Is(err, exec.ErrPersistent) {
		t.Fatalf("got %v, want ErrPersistent", err)
	}
}
