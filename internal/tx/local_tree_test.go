package tx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

// Tests for the PathSetBackend branch: a backend that records per-path-set
// snapshot and restore calls, so each test can tell which branch the tx took.

// txPathSetBackend is a backend stand-in that snapshots a set of paths at once: it implements both
// single-path Backend and PathSetBackend, counting each branch separately so assertions can see which path tx took.
type txPathSetBackend struct {
	mu sync.Mutex

	createCalls     int
	restoreCalls    int
	createSetCalls  int
	restoreSetCalls int
	postCalls       int

	createSetErr  error
	restoreSetErr error

	lastPaths       []string
	lastSnapshotDir string
}

func (m *txPathSetBackend) CreateSnapshot(string, string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.createCalls++
	return nil
}

func (m *txPathSetBackend) Restore(string, string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.restoreCalls++
	return nil
}

func (m *txPathSetBackend) CreateSnapshotSet(paths []string, snapshotDir string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.createSetCalls++
	m.lastPaths = append([]string(nil), paths...)
	m.lastSnapshotDir = snapshotDir
	return m.createSetErr
}

func (m *txPathSetBackend) RestoreSet(snapshotPath string, paths []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.restoreSetCalls++
	m.lastPaths = append([]string(nil), paths...)
	m.lastSnapshotDir = snapshotPath
	return m.restoreSetErr
}

func (m *txPathSetBackend) RecordPostState(snapshotPath string, paths []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.postCalls++
	m.lastPaths = append([]string(nil), paths...)
	m.lastSnapshotDir = snapshotPath
	return nil
}

// treeIntent is a directory-level file intent: target is the directory root and spec names a subpath.
func treeIntent(t *testing.T, id string) *agentv1.ApplyIntentRequest {
	t.Helper()
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "a.conf"), []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &agentv1.ApplyIntentRequest{
		IntentId:  id,
		Kind:      "file",
		Target:    target,
		SpecJson:  `{"entries":[{"path":"a.conf","op":"write","content":"v2"}]}`,
		RiskClass: agentv1.RiskClass_RISK_CLASS_LOW,
	}
}

// Directory-level intents use the snapshot-set branch: the single-path backend is not called, and paths come from the injected option.
func TestTx_SnapshotSetUsedForTree(t *testing.T) {
	backend := &txPathSetBackend{}
	apply := &txSpyApply{}
	intent := treeIntent(t, "intent-tree")
	wantPaths := []string{filepath.Join(intent.Target, "a.conf")}

	tx := New(backend, apply.Fn, t.TempDir(), new(atomic.Uint64), nil,
		WithSnapshotPaths(func(*agentv1.ApplyIntentRequest) ([]string, error) { return wantPaths, nil }))

	resp, err := tx.Run(context.Background(), intent)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("Result = %v, want SUCCESS (%s)", resp.Result, resp.GetErrorMessage())
	}
	if backend.createSetCalls != 1 {
		t.Errorf("CreateSnapshotSet calls = %d, want 1", backend.createSetCalls)
	}
	if backend.createCalls != 0 {
		t.Errorf("CreateSnapshot calls = %d, want 0(目录级 intent 不走单路径快照)", backend.createCalls)
	}
	if len(backend.lastPaths) != 1 || backend.lastPaths[0] != wantPaths[0] {
		t.Errorf("快照路径 = %v, want %v", backend.lastPaths, wantPaths)
	}
	if want := filepath.Join(tx.dataDir, "snapshots", "intent-tree"); backend.lastSnapshotDir != want {
		t.Errorf("快照目录 = %q, want %q", backend.lastSnapshotDir, want)
	}
}

// Snapshot failure writes no files at all: content and mtime stay untouched.
func TestTx_SnapshotFailureWritesNothing(t *testing.T) {
	backend := &txPathSetBackend{createSetErr: errors.New("simulated no space left on device")}
	apply := &txSpyApply{}
	intent := treeIntent(t, "intent-tree-fail")
	target := filepath.Join(intent.Target, "a.conf")
	before, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}

	tx := New(backend, apply.Fn, t.TempDir(), new(atomic.Uint64), nil,
		WithSnapshotPaths(func(*agentv1.ApplyIntentRequest) ([]string, error) {
			return []string{target}, nil
		}))

	resp, err := tx.Run(context.Background(), intent)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result == agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("快照失败不该报成功: %s", resp.GetErrorMessage())
	}
	if apply.calls != 0 {
		t.Errorf("apply 被调用 %d 次, want 0(快照失败后不得写文件)", apply.calls)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "v1" {
		t.Errorf("内容 = %q, want v1(快照失败不该改文件)", got)
	}
	after, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("mtime 变了: %v -> %v", before.ModTime(), after.ModTime())
	}
}

// After a successful apply, the post-apply state must be recorded: conflict detection before restore relies on it.
func TestTx_PostStateRecordedOnSuccess(t *testing.T) {
	backend := &txPathSetBackend{}
	apply := &txSpyApply{}
	intent := treeIntent(t, "intent-tree-post")
	wantPaths := []string{filepath.Join(intent.Target, "a.conf")}

	tx := New(backend, apply.Fn, t.TempDir(), new(atomic.Uint64), nil,
		WithSnapshotPaths(func(*agentv1.ApplyIntentRequest) ([]string, error) { return wantPaths, nil }))

	if _, err := tx.Run(context.Background(), intent); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if backend.postCalls != 1 {
		t.Errorf("RecordPostState calls = %d, want 1", backend.postCalls)
	}
	if len(backend.lastPaths) != 1 || backend.lastPaths[0] != wantPaths[0] {
		t.Errorf("写后状态路径 = %v, want %v", backend.lastPaths, wantPaths)
	}
}

// On apply failure, restore via the snapshot set, not the single-path restore.
func TestTx_RestoreSetUsedOnFailure(t *testing.T) {
	backend := &txPathSetBackend{}
	apply := &txSpyApply{err: errors.New("apply blew up")}
	intent := treeIntent(t, "intent-tree-fail")
	wantPaths := []string{filepath.Join(intent.Target, "a.conf")}

	tx := New(backend, apply.Fn, t.TempDir(), new(atomic.Uint64), nil,
		WithSnapshotPaths(func(*agentv1.ApplyIntentRequest) ([]string, error) { return wantPaths, nil }))

	resp, err := tx.Run(context.Background(), intent)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_TRANSIENT_FAILURE {
		t.Errorf("Result = %v, want TRANSIENT_FAILURE(%s)", resp.Result, resp.GetErrorMessage())
	}
	if backend.restoreSetCalls != 1 {
		t.Errorf("RestoreSet calls = %d, want 1", backend.restoreSetCalls)
	}
	if backend.restoreCalls != 0 {
		t.Errorf("Restore calls = %d, want 0(目录级 intent 走集合还原)", backend.restoreCalls)
	}
}

// Legacy single-file spec paths are unchanged byte-for-byte: still one CreateSnapshot, and the snapshot file is still
// <dataDir>/snapshots/<intent_id>.snap.
func TestTx_DefaultSinglePathUnchanged(t *testing.T) {
	backend := &txMockBackend{}
	apply := &txSpyApply{}
	dataDir := t.TempDir()
	tx := New(backend, apply.Fn, dataDir, new(atomic.Uint64), nil)

	if _, err := tx.Run(context.Background(), fileIntent(t, "intent-001")); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if backend.createCalls != 1 {
		t.Errorf("CreateSnapshot calls = %d, want 1", backend.createCalls)
	}
	want := filepath.Join(dataDir, "snapshots", "intent-001.snap")
	if backend.lastSnap != want {
		t.Errorf("snapshot path = %q, want %q", backend.lastSnap, want)
	}
}

// Directory-level intent without an injected path list fails closed: better to write nothing than snapshot
// "the whole directory as one file".
func TestTx_TreeWithoutPathsFailsClosed(t *testing.T) {
	backend := &txPathSetBackend{}
	apply := &txSpyApply{}
	tx := New(backend, apply.Fn, t.TempDir(), new(atomic.Uint64), nil)

	resp, err := tx.Run(context.Background(), treeIntent(t, "intent-tree-nopaths"))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.Result == agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("没有路径列表时不该成功: %s", resp.GetErrorMessage())
	}
	if apply.calls != 0 {
		t.Errorf("apply 被调用 %d 次, want 0", apply.calls)
	}
	if backend.createSetCalls != 0 {
		t.Errorf("CreateSnapshotSet calls = %d, want 0", backend.createSetCalls)
	}
}
