package rollback

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func treeFixture(t *testing.T) (dataDir string, b *TreeBackend) {
	t.Helper()
	dataDir = t.TempDir()
	return dataDir, NewTreeBackend(dataDir)
}

func treeSnapDir(dataDir, id string) string {
	return filepath.Join(dataDir, "snapshots", id)
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// The same content appearing twice stores only one object: content addressing keeps directory snapshot cost down.
func TestTree_SnapshotDedupsObjects(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	a := filepath.Join(root, "a.conf")
	c := filepath.Join(root, "b.conf")
	writeFile(t, a, "same", 0o644)
	writeFile(t, c, "same", 0o644)

	snap := treeSnapDir(dataDir, "intent-1")
	if err := b.CreateSnapshotSet([]string{a, c}, snap); err != nil {
		t.Fatalf("CreateSnapshotSet: %v", err)
	}

	objs, err := os.ReadDir(filepath.Join(snap, "objects"))
	if err != nil {
		t.Fatalf("read objects dir: %v", err)
	}
	if len(objs) != 1 {
		t.Fatalf("objects 个数 = %d, want 1(同内容只存一份): %v", len(objs), objs)
	}

	m := readManifest(t, snap)
	if len(m.Entries) != 2 {
		t.Fatalf("manifest entries = %d, want 2", len(m.Entries))
	}
	if m.Entries[0].SHA256 == "" || m.Entries[0].SHA256 != m.Entries[1].SHA256 {
		t.Errorf("同内容的两条 entry 应共享 sha256, got %q / %q", m.Entries[0].SHA256, m.Entries[1].SHA256)
	}
	if !strings.HasPrefix(m.Entries[0].Path, "/") {
		t.Errorf("manifest entry path = %q, want 绝对路径", m.Entries[0].Path)
	}
}

// Paths under /usr use a baseline: only a reference, zero-byte objects. Storing full content is both wasteful and duplicates the image.
func TestTree_UsesBaselineForUsr(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	b.baselineRoots = []string{filepath.Join(root, "usr")}
	p := filepath.Join(root, "usr", "lib", "app.conf")
	writeFile(t, p, "from-image", 0o644)

	snap := treeSnapDir(dataDir, "intent-usr")
	if err := b.CreateSnapshotSet([]string{p}, snap); err != nil {
		t.Fatalf("CreateSnapshotSet: %v", err)
	}
	m := readManifest(t, snap)
	if len(m.Entries) != 1 {
		t.Fatalf("manifest entries = %d, want 1", len(m.Entries))
	}
	if m.Entries[0].Baseline == nil {
		t.Fatalf("entry.Baseline = nil, want 基线引用")
	}
	if m.Entries[0].SHA256 != "" || m.Entries[0].Size != 0 {
		t.Errorf("基线 entry 不该带内容, got sha=%q size=%d", m.Entries[0].SHA256, m.Entries[0].Size)
	}
	objs, err := os.ReadDir(filepath.Join(snap, "objects"))
	if err == nil && len(objs) != 0 {
		t.Errorf("基线路径不该写 object, got %v", objs)
	}
}

// manifest is the on-disk contract: re-reading must yield the same entry info (write content and symlink target).
func TestTree_ManifestRoundTrip(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	f := filepath.Join(root, "app.conf")
	writeFile(t, f, "v1", 0o640)
	link := filepath.Join(root, "current")
	if err := os.Symlink("../releases/1", link); err != nil {
		t.Fatal(err)
	}

	snap := treeSnapDir(dataDir, "intent-rt")
	if err := b.CreateSnapshotSet([]string{f, link}, snap); err != nil {
		t.Fatalf("CreateSnapshotSet: %v", err)
	}

	// Read raw bytes too to confirm it is JSON and field names match the spec.
	raw, err := os.ReadFile(filepath.Join(snap, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"version"`, `"intent_id"`, `"created_at"`, `"target"`, `"entries"`, `"post"`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("manifest.json 缺字段 %s: %s", key, raw)
		}
	}

	m := readManifest(t, snap)
	if m.IntentID != "intent-rt" {
		t.Errorf("intent_id = %q, want intent-rt", m.IntentID)
	}
	byPath := map[string]treeManifestEntry{}
	for _, e := range m.Entries {
		byPath[e.Path] = e
	}
	fe, ok := byPath[f]
	if !ok {
		t.Fatalf("manifest 缺 %q", f)
	}
	if fe.Type != treeTypeFile || fe.Mode != "0640" || fe.Size != 2 {
		t.Errorf("file entry = %+v, want type=file mode=0640 size=2", fe)
	}
	le, ok := byPath[link]
	if !ok {
		t.Fatalf("manifest 缺 symlink %q", link)
	}
	if le.Type != treeTypeSymlink || le.SymlinkTarget != "../releases/1" {
		t.Errorf("symlink entry = %+v, want type=symlink target=../releases/1", le)
	}
}

// Restore must be verbatim: content, mode, uid/gid, and symlink target string all return exactly.
func TestTree_RestoreExact(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	f := filepath.Join(root, "app.conf")
	writeFile(t, f, "original", 0o640)
	if err := os.Chmod(f, 0o640); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	wantUID, wantGID, ok := ownerOf(fi)
	if !ok {
		t.Fatal("无法读取属主")
	}

	link := filepath.Join(root, "current")
	if err := os.Symlink("../releases/1", link); err != nil {
		t.Fatal(err)
	}

	snap := treeSnapDir(dataDir, "intent-exact")
	if err := b.CreateSnapshotSet([]string{f, link}, snap); err != nil {
		t.Fatalf("CreateSnapshotSet: %v", err)
	}

	// Simulate apply corrupting both.
	writeFile(t, f, "broken", 0o600)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", link); err != nil {
		t.Fatal(err)
	}
	if err := b.RecordPostState(snap, []string{f, link}); err != nil {
		t.Fatalf("RecordPostState: %v", err)
	}

	if err := b.RestoreSet(snap, []string{f, link}); err != nil {
		t.Fatalf("RestoreSet: %v", err)
	}

	got, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Errorf("内容 = %q, want original", got)
	}
	gfi, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	if gfi.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want 0640", gfi.Mode().Perm())
	}
	gotUID, gotGID, ok := ownerOf(gfi)
	if !ok {
		t.Fatal("无法读取属主")
	}
	if gotUID != wantUID || gotGID != wantGID {
		t.Errorf("owner = %d:%d, want %d:%d", gotUID, gotGID, wantUID, wantGID)
	}

	tgt, err := os.Readlink(link)
	if err != nil {
		t.Fatalf("readlink: %v", err)
	}
	if tgt != "../releases/1" {
		t.Errorf("symlink target = %q, want ../releases/1", tgt)
	}
}

// Someone else changed the path after apply: refuse automatic restore, do not overwrite the new change.
func TestTree_RestoreRefusesOnConflict(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	f := filepath.Join(root, "app.conf")
	writeFile(t, f, "v1", 0o644)

	snap := treeSnapDir(dataDir, "intent-conflict")
	if err := b.CreateSnapshotSet([]string{f}, snap); err != nil {
		t.Fatalf("CreateSnapshotSet: %v", err)
	}
	writeFile(t, f, "v2-applied", 0o644)
	if err := b.RecordPostState(snap, []string{f}); err != nil {
		t.Fatalf("RecordPostState: %v", err)
	}
	// Someone else wrote again after apply.
	writeFile(t, f, "v3-someone-else", 0o644)

	err := b.RestoreSet(snap, []string{f})
	if err == nil {
		t.Fatal("post 哈希不符时应拒绝自动还原")
	}
	if !strings.Contains(err.Error(), f) {
		t.Errorf("冲突错误应点名路径 %q, got %v", f, err)
	}
	got, _ := os.ReadFile(f)
	if string(got) != "v3-someone-else" {
		t.Errorf("冲突时不该覆盖别人的改动, got %q", got)
	}
}

// Files created by apply that did not exist at snapshot time must be removed on restore.
func TestTree_RestoreRemovesFileCreatedAfterSnapshot(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	f := filepath.Join(root, "new.conf")

	snap := treeSnapDir(dataDir, "intent-absent")
	if err := b.CreateSnapshotSet([]string{f}, snap); err != nil {
		t.Fatalf("CreateSnapshotSet: %v", err)
	}
	writeFile(t, f, "created-by-apply", 0o644)
	if err := b.RecordPostState(snap, []string{f}); err != nil {
		t.Fatalf("RecordPostState: %v", err)
	}
	if err := b.RestoreSet(snap, []string{f}); err != nil {
		t.Fatalf("RestoreSet: %v", err)
	}
	if _, err := os.Lstat(f); !os.IsNotExist(err) {
		t.Errorf("还原后文件应不存在, stat err = %v", err)
	}
}

// Snapshot source is a directory: reject. A directory would drag unrelated files into restore scope.
func TestTree_SnapshotRefusesDirectory(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	dir := filepath.Join(root, "conf.d")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	err := b.CreateSnapshotSet([]string{dir}, treeSnapDir(dataDir, "intent-dir"))
	if err == nil {
		t.Fatal("目录快照源应被拒绝")
	}
}

// Restore requested a path absent from manifest: reject, no guessing.
func TestTree_RestoreRefusesUnknownPath(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	f := filepath.Join(root, "app.conf")
	writeFile(t, f, "v1", 0o644)
	snap := treeSnapDir(dataDir, "intent-unknown")
	if err := b.CreateSnapshotSet([]string{f}, snap); err != nil {
		t.Fatalf("CreateSnapshotSet: %v", err)
	}
	if err := b.RestoreSet(snap, []string{filepath.Join(root, "other.conf")}); err == nil {
		t.Fatal("manifest 里没有的路径应被拒绝")
	}
}

// With no post recorded (process crash / old snapshot), restore still works but skips conflict detection.
func TestTree_RestoreWithoutPostSkipsConflictCheck(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	f := filepath.Join(root, "app.conf")
	writeFile(t, f, "v1", 0o644)
	snap := treeSnapDir(dataDir, "intent-nopost")
	if err := b.CreateSnapshotSet([]string{f}, snap); err != nil {
		t.Fatalf("CreateSnapshotSet: %v", err)
	}
	writeFile(t, f, "v2", 0o644)
	if err := b.RestoreSet(snap, []string{f}); err != nil {
		t.Fatalf("post 缺失时应允许还原: %v", err)
	}
	got, _ := os.ReadFile(f)
	if string(got) != "v1" {
		t.Errorf("内容 = %q, want v1", got)
	}
}

// GC must not delete objects still referenced by retained manifests; only unreferenced orphans are deleted.
func TestTree_GCKeepsReferencedObjects(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	old := filepath.Join(root, "old.conf")
	cur := filepath.Join(root, "cur.conf")
	writeFile(t, old, "old-content", 0o644)
	writeFile(t, cur, "current-content", 0o644)

	oldSnap := treeSnapDir(dataDir, "intent-old")
	if err := b.CreateSnapshotSet([]string{old}, oldSnap); err != nil {
		t.Fatalf("CreateSnapshotSet(old): %v", err)
	}
	curSnap := treeSnapDir(dataDir, "intent-current")
	if err := b.CreateSnapshotSet([]string{cur}, curSnap); err != nil {
		t.Fatalf("CreateSnapshotSet(cur): %v", err)
	}
	// Orphan object: not in any manifest.
	orphanDir := filepath.Join(curSnap, "objects")
	orphan := filepath.Join(orphanDir, strings.Repeat("0", 64))
	if err := os.WriteFile(orphan, []byte("stray"), 0o600); err != nil {
		t.Fatal(err)
	}

	m := readManifest(t, curSnap)
	refObj := filepath.Join(curSnap, "objects", m.Entries[0].SHA256)

	if err := b.GC(1, 1<<30); err != nil {
		t.Fatalf("GC: %v", err)
	}
	if _, err := os.Stat(refObj); err != nil {
		t.Errorf("被引用的 object 被删了: %v", err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Errorf("孤儿 object 应被删除, stat err = %v", err)
	}
	if _, err := os.Stat(oldSnap); !os.IsNotExist(err) {
		t.Errorf("超出保留数的旧快照应被删除, stat err = %v", err)
	}
}

// --- helpers ---------------------------------------------------------------

func readManifest(t *testing.T, snap string) treeManifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(snap, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var m treeManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	return m
}

func writeManifest(t *testing.T, snap string, m treeManifest) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Lets tests set created_at explicitly: GC sorts by time, and the real clock is unreliable within the same millisecond.
func setCreatedAt(t *testing.T, snap string, at time.Time) {
	t.Helper()
	m := readManifest(t, snap)
	m.CreatedAt = at.UTC().Format(time.RFC3339Nano)
	writeManifest(t, snap, m)
}

// Keep the latest N snapshots: when the 21st arrives, the oldest is deleted.
func TestTree_GCKeepsNewestN(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	base := time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)

	const total = 21
	dirs := make([]string, 0, total)
	for i := 0; i < total; i++ {
		p := filepath.Join(root, "f"+string(rune('a'+i))+".conf")
		writeFile(t, p, "content-"+string(rune('a'+i)), 0o644)
		dir := treeSnapDir(dataDir, "intent-"+string(rune('a'+i)))
		if err := b.CreateSnapshotSet([]string{p}, dir); err != nil {
			t.Fatalf("CreateSnapshotSet(%d): %v", i, err)
		}
		setCreatedAt(t, dir, base.Add(time.Duration(i)*time.Minute))
		dirs = append(dirs, dir)
	}

	if err := b.GC(20, 1<<30); err != nil {
		t.Fatalf("GC: %v", err)
	}
	if _, err := os.Stat(dirs[0]); !os.IsNotExist(err) {
		t.Errorf("最旧的快照应被删除, stat err = %v", err)
	}
	for _, dir := range dirs[1:] {
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("应保留 %q: %v", dir, err)
		}
	}
}

// Total byte limit: when over, delete oldest first until back within limit.
func TestTree_GCRespectsByteLimit(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	base := time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)

	names := []string{"old", "mid", "new"}
	sizes := []int{100, 400, 1600}
	dirs := make([]string, 0, len(names))
	for i, name := range names {
		p := filepath.Join(root, name+".conf")
		writeFile(t, p, strings.Repeat("x", sizes[i]), 0o644)
		dir := treeSnapDir(dataDir, "intent-"+name)
		if err := b.CreateSnapshotSet([]string{p}, dir); err != nil {
			t.Fatalf("CreateSnapshotSet(%s): %v", name, err)
		}
		setCreatedAt(t, dir, base.Add(time.Duration(i)*time.Minute))
		dirs = append(dirs, dir)
	}

	// Limit fits exactly the newest one.
	maxBytes := dirSize(dirs[2])
	if err := b.GC(100, maxBytes); err != nil {
		t.Fatalf("GC: %v", err)
	}
	for _, dir := range dirs[:2] {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("超出字节上限的旧快照应被删除 %q, stat err = %v", dir, err)
		}
	}
	if _, err := os.Stat(dirs[2]); err != nil {
		t.Errorf("最新的快照应保留: %v", err)
	}
}

// Automatic default-policy GC after creating a snapshot: after the 21st arrives, the old one is cleaned.
func TestTree_CreateSnapshotSetTriggersGC(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()

	oldest := ""
	for i := 0; i <= defaultKeepSnapshotSets; i++ {
		p := filepath.Join(root, fmt.Sprintf("f%d.conf", i))
		writeFile(t, p, fmt.Sprintf("content-%d", i), 0o644)
		dir := treeSnapDir(dataDir, fmt.Sprintf("intent-%02d", i))
		if err := b.CreateSnapshotSet([]string{p}, dir); err != nil {
			t.Fatalf("CreateSnapshotSet(%d): %v", i, err)
		}
		if i == 0 {
			oldest = dir
		}
		// Make created_at strictly increasing: snapshots created in the same millisecond cannot be ordered by the clock.
		setCreatedAt(t, dir, time.Date(2026, 11, 14, 0, 0, i, 0, time.UTC))
	}
	if _, err := os.Stat(oldest); !os.IsNotExist(err) {
		t.Errorf("超过保留数后最旧的快照应被自动清理, stat err = %v", err)
	}
}

// Byte limit is soft: the newest snapshot stays even if it alone exceeds the limit — it may be the
// restore point of the intent currently executing, and deleting it would leave it unprotected.
func TestTree_GCKeepsNewestEvenOverByteLimit(t *testing.T) {
	dataDir, b := treeFixture(t)
	root := t.TempDir()
	p := filepath.Join(root, "big.conf")
	writeFile(t, p, strings.Repeat("x", 4096), 0o644)
	dir := treeSnapDir(dataDir, "intent-big")
	if err := b.CreateSnapshotSet([]string{p}, dir); err != nil {
		t.Fatalf("CreateSnapshotSet: %v", err)
	}

	if err := b.GC(20, 1); err != nil {
		t.Fatalf("GC: %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("最新快照即便超出字节上限也必须保留: %v", err)
	}
}
