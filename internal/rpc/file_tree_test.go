package rpc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/config"
	"github.com/Daedalusys/daedalus-agent/internal/rollback"
	"github.com/Daedalusys/daedalus-agent/internal/snapshot"
)

// Directory-level file intents must be wired end-to-end at the RPC layer: the handler parses the
// spec and injects paths, the transaction snapshots with the path-set backend, and the executor
// writes entry by entry. This uses real tx + exec and only swaps the backend to a tree backend pointing at a temp directory, ensuring the wiring itself (not a stand-in) is verified.
func TestApplyIntent_TreeUsesPathSetBackend(t *testing.T) {
	dataDir := t.TempDir()
	target := t.TempDir()
	targetFile := filepath.Join(target, "a.conf")
	if err := os.WriteFile(targetFile, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}

	svc := newAgentService(&config.Config{DataDir: dataDir}, nil, snapshot.NewDetector(), nil,
		rollback.NewTreeBackend(dataDir), nil, nil, nil)

	resp, err := svc.ApplyIntent(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId:  "intent-tree",
		Kind:      "file",
		Target:    target,
		SpecJson:  `{"entries":[{"path":"a.conf","op":"write","content":"v2"}]}`,
		RiskClass: agentv1.RiskClass_RISK_CLASS_LOW,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("Result = %v, want SUCCESS(%s)", resp.Result, resp.GetErrorMessage())
	}
	got, err := os.ReadFile(targetFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "v2" {
		t.Errorf("内容 = %q, want v2", got)
	}

	manifestPath := filepath.Join(dataDir, "snapshots", "intent-tree", "manifest.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("目录快照 manifest 缺失(接线没走到集合后端): %v", err)
	}
	if !strings.Contains(string(raw), targetFile) {
		t.Errorf("manifest 没记录 %q: %s", targetFile, raw)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "snapshots", "intent-tree.snap")); !os.IsNotExist(err) {
		t.Errorf("目录 intent 不该产生单文件 .snap, stat err = %v", err)
	}
}

// Out-of-bounds entries are refused before entering the transaction: no snapshot is created and no file is written.
func TestApplyIntent_TreeRejectsEscape(t *testing.T) {
	dataDir := t.TempDir()
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}

	svc := newAgentService(&config.Config{DataDir: dataDir}, nil, snapshot.NewDetector(), nil,
		rollback.NewTreeBackend(dataDir), nil, nil, nil)

	resp, err := svc.ApplyIntent(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId:  "intent-escape",
		Kind:      "file",
		Target:    target,
		SpecJson:  `{"entries":[{"path":"../escape.conf","op":"write","content":"x"}]}`,
		RiskClass: agentv1.RiskClass_RISK_CLASS_LOW,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.Result == agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatal("越界 entry 不该成功")
	}
	if !strings.Contains(resp.GetErrorMessage(), "escape") {
		t.Errorf("error_message = %q, want 说明越界", resp.GetErrorMessage())
	}
	if _, err := os.Stat(filepath.Join(parent, "escape.conf")); !os.IsNotExist(err) {
		t.Errorf("越界文件被写出来了, stat err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "snapshots", "intent-escape")); !os.IsNotExist(err) {
		t.Errorf("被拒的 intent 不该留下快照, stat err = %v", err)
	}
	if n := svc.pendingIntentCount(); n != 0 {
		t.Errorf("pending = %d, want 0(拒绝发生在进事务之前)", n)
	}
}

// Legacy single-file specs keep their path byte-for-byte: copy backend, <intent_id>.snap, content overwritten.
func TestApplyIntent_LegacyFileUnchanged(t *testing.T) {
	dataDir := t.TempDir()
	target := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(target, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}

	svc := newAgentService(&config.Config{DataDir: dataDir}, nil, snapshot.NewDetector(), nil,
		&rollback.CopyBackend{}, nil, nil, nil)

	resp, err := svc.ApplyIntent(context.Background(), &agentv1.ApplyIntentRequest{
		IntentId:  "intent-legacy",
		Kind:      "file",
		Target:    target,
		SpecJson:  `{"content":"v2"}`,
		RiskClass: agentv1.RiskClass_RISK_CLASS_LOW,
	})
	if err != nil {
		t.Fatalf("ApplyIntent: %v", err)
	}
	if resp.Result != agentv1.ApplyIntentResult_APPLY_INTENT_RESULT_SUCCESS {
		t.Fatalf("Result = %v, want SUCCESS(%s)", resp.Result, resp.GetErrorMessage())
	}
	got, _ := os.ReadFile(target)
	if string(got) != "v2" {
		t.Errorf("内容 = %q, want v2", got)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "snapshots", "intent-legacy.snap")); err != nil {
		t.Errorf("单文件快照缺失: %v", err)
	}
}
