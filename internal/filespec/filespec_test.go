package filespec

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Legacy specs (only content) must still be recognized: failing to tell
// "is this legacy" would treat every existing caller as a directory spec.
func TestParse_LegacyContent(t *testing.T) {
	spec, err := Parse(`{"content":"hello"}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !spec.IsLegacy() {
		t.Fatalf("IsLegacy = false, want true")
	}
	if spec.Content != "hello" {
		t.Errorf("Content = %q, want %q", spec.Content, "hello")
	}
	if len(spec.Entries) != 0 {
		t.Errorf("Entries = %v, want 空", spec.Entries)
	}
}

// Directory form: two entries, one write and one repoint.
func TestParse_Entries(t *testing.T) {
	raw := `{"entries":[` +
		`{"path":"conf.d/a.conf","op":"write","content":"A"},` +
		`{"path":"current","op":"repoint","symlink_target":"../releases/2"}` +
		`]}`
	spec, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if spec.IsLegacy() {
		t.Fatalf("IsLegacy = true, want false")
	}
	if len(spec.Entries) != 2 {
		t.Fatalf("Entries 条数 = %d, want 2", len(spec.Entries))
	}
	if spec.Entries[0].Path != "conf.d/a.conf" || spec.Entries[0].Op != OpWrite || spec.Entries[0].Content != "A" {
		t.Errorf("entry[0] = %+v, want path=conf.d/a.conf op=write content=A", spec.Entries[0])
	}
	if spec.Entries[1].Path != "current" || spec.Entries[1].Op != OpRepoint || spec.Entries[1].SymlinkTarget != "../releases/2" {
		t.Errorf("entry[1] = %+v, want path=current op=repoint symlink_target=../releases/2", spec.Entries[1])
	}
}

// Misspelled keys must be rejected: if content were written as contents and
// ignored, an empty file would be written while the control plane thinks the
// content landed.
func TestParse_RejectsUnknownField(t *testing.T) {
	if _, err := Parse(`{"contents":"x"}`); err == nil {
		t.Fatal("未知顶层键应被拒绝")
	}
	if _, err := Parse(`{"entries":[{"path":"a","op":"write","content":"x","contnet":"typo"}]}`); err == nil {
		t.Fatal("未知 entry 键应被拒绝")
	}
}

// Unknown ops must not be guessed: guessing wrong would turn "repoint symlink" into "write file".
func TestParse_RejectsUnknownOp(t *testing.T) {
	if _, err := Parse(`{"entries":[{"path":"a","op":"delete","content":"x"}]}`); err == nil {
		t.Fatal("未知 op 应被拒绝")
	}
}

// write must carry content (empty string allowed); repoint must carry
// symlink_target. Missing payload is rejected, not written as empty content.
func TestParse_RejectsMissingPayload(t *testing.T) {
	if _, err := Parse(`{"entries":[{"path":"a","op":"write"}]}`); err == nil {
		t.Fatal("write 缺 content 应被拒绝")
	}
	if _, err := Parse(`{"entries":[{"path":"a","op":"repoint"}]}`); err == nil {
		t.Fatal("repoint 缺 symlink_target 应被拒绝")
	}
}

// An empty entries array means "nothing named", not the legacy form: it must
// error, or an intent would silently do nothing.
func TestParse_RejectsEmptyEntries(t *testing.T) {
	if _, err := Parse(`{"entries":[]}`); err == nil {
		t.Fatal("空 entries 应被拒绝")
	}
}

func TestSpec_RejectsAbsolutePath(t *testing.T) {
	target := t.TempDir()
	spec := mustParse(t, `{"entries":[{"path":"/etc/passwd","op":"write","content":"x"}]}`)
	if err := spec.Validate(target); err == nil {
		t.Fatal("绝对路径应被拒绝")
	}
}

func TestSpec_RejectsDotDot(t *testing.T) {
	target := t.TempDir()
	spec := mustParse(t, `{"entries":[{"path":"../escape.conf","op":"write","content":"x"}]}`)
	if err := spec.Validate(target); err == nil {
		t.Fatal(".. 路径应被拒绝")
	}
}

// When the parent is a symlink pointing outside target, reject the whole
// batch: writing through it would land outside target and the snapshot would
// not capture the place that should have been written.
func TestSpec_RejectsSymlinkedParentEscape(t *testing.T) {
	target := t.TempDir()
	if err := os.Symlink("/etc", filepath.Join(target, "a")); err != nil {
		t.Fatal(err)
	}
	spec := mustParse(t, `{"entries":[{"path":"a/passwd","op":"write","content":"x"}]}`)
	if err := spec.Validate(target); err == nil {
		t.Fatal("软链父目录逃逸应被拒绝")
	}
}

// A symlinked parent that still resolves inside target is allowed (the common sites-enabled layout).
func TestSpec_AllowsSymlinkedParentInsideTarget(t *testing.T) {
	target := t.TempDir()
	if err := os.Mkdir(filepath.Join(target, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(target, "real"), filepath.Join(target, "link")); err != nil {
		t.Fatal(err)
	}
	spec := mustParse(t, `{"entries":[{"path":"link/a.conf","op":"write","content":"x"}]}`)
	if err := spec.Validate(target); err != nil {
		t.Fatalf("target 内的软链父目录应被接受: %v", err)
	}
}

// The same path as both write and repoint is ambiguous; reject the whole batch.
func TestSpec_RejectsDuplicatePathOps(t *testing.T) {
	target := t.TempDir()
	spec := mustParse(t, `{"entries":[`+
		`{"path":"a.conf","op":"write","content":"x"},`+
		`{"path":"a.conf","op":"repoint","symlink_target":"../r1"}`+
		`]}`)
	if err := spec.Validate(target); err == nil {
		t.Fatal("同路径两种 op 应被拒绝")
	}
}

// Reject when write's final component is a symlink: writing through it would modify elsewhere.
func TestSpec_RejectsWriteToSymlink(t *testing.T) {
	target := t.TempDir()
	elsewhere := filepath.Join(t.TempDir(), "elsewhere.conf")
	if err := os.WriteFile(elsewhere, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(target, "link.conf")); err != nil {
		t.Fatal(err)
	}
	spec := mustParse(t, `{"entries":[{"path":"link.conf","op":"write","content":"x"}]}`)
	if err := spec.Validate(target); err == nil {
		t.Fatal("write 到软链应被拒绝")
	}
}

// Reject when repoint's final component is a regular file: replacing a file with a link is a different change.
func TestSpec_RejectsRepointToRegularFile(t *testing.T) {
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "a.conf"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := mustParse(t, `{"entries":[{"path":"a.conf","op":"repoint","symlink_target":"../r1"}]}`)
	if err := spec.Validate(target); err == nil {
		t.Fatal("repoint 到普通文件应被拒绝")
	}
}

// Reject when the parent directory is missing: creating directories is separate; implicit creation would let a "write file" alter the tree.
func TestSpec_RequiresExistingParent(t *testing.T) {
	target := t.TempDir()
	spec := mustParse(t, `{"entries":[{"path":"nope/a.conf","op":"write","content":"x"}]}`)
	if err := spec.Validate(target); err == nil {
		t.Fatal("父目录不存在应被拒绝")
	}
}

// target must be an existing directory: a directory-form target means the directory root.
func TestSpec_RejectsNonDirTarget(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "app.conf")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := mustParse(t, `{"entries":[{"path":"a.conf","op":"write","content":"x"}]}`)
	if err := spec.Validate(file); err == nil {
		t.Fatal("target 是普通文件时应被拒绝")
	}
}

func TestSpec_RejectsRelativeTarget(t *testing.T) {
	spec := mustParse(t, `{"entries":[{"path":"a.conf","op":"write","content":"x"}]}`)
	if err := spec.Validate("etc"); err == nil {
		t.Fatal("相对 target 应被拒绝")
	}
}

// Any invalid entry rejects the whole batch: a partial snapshot is more dangerous than none.
func TestSpec_RejectsWholeBatchOnAnyInvalidEntry(t *testing.T) {
	target := t.TempDir()
	spec := mustParse(t, `{"entries":[`+
		`{"path":"good.conf","op":"write","content":"x"},`+
		`{"path":"/etc/passwd","op":"write","content":"x"}`+
		`]}`)
	if err := spec.Validate(target); err == nil {
		t.Fatal("整批应被拒绝")
	}
}

// Legacy specs skip directory validation: target is a file, and validation belongs to the single-file path.
func TestSpec_ValidateLegacyIsNoop(t *testing.T) {
	spec := mustParse(t, `{"content":"x"}`)
	if err := spec.Validate("/nonexistent/path.conf"); err != nil {
		t.Fatalf("旧 spec 的 Validate 应为空操作: %v", err)
	}
}

// SnapshotPaths returns the absolute paths that need copies before writing.
func TestSpec_SnapshotPaths(t *testing.T) {
	target := t.TempDir()
	spec := mustParse(t, `{"entries":[`+
		`{"path":"conf.d/a.conf","op":"write","content":"x"},`+
		`{"path":"current","op":"repoint","symlink_target":"../r1"}`+
		`]}`)
	got := spec.SnapshotPaths(target)
	want := []string{
		filepath.Join(target, "conf.d/a.conf"),
		filepath.Join(target, "current"),
	}
	if len(got) != len(want) {
		t.Fatalf("SnapshotPaths = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("SnapshotPaths[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// A legacy spec's snapshot path is target itself, matching tx's default.
func TestSpec_SnapshotPathsLegacyIsTarget(t *testing.T) {
	spec := mustParse(t, `{"content":"x"}`)
	got := spec.SnapshotPaths("/etc/app.conf")
	if len(got) != 1 || got[0] != "/etc/app.conf" {
		t.Errorf("SnapshotPaths = %v, want [/etc/app.conf]", got)
	}
}

// When two entries in a batch lie on the same ancestor chain (e.g. one
// repoints a directory symlink while the other writes a file under it),
// whether the file lands in the old directory or the new target depends on
// entry order -- one request, two outcomes. Must reject the whole batch before
// snapshotting, and the error must identify both entries.
//
// The check only looks at normalized entry relative paths, with no filesystem
// queries.
func TestSpec_RejectsAncestorPathAmbiguity(t *testing.T) {
	linkToRelease := func(t *testing.T, target string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(target, "releases", "1"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(target, "releases", "1"), filepath.Join(target, "current")); err != nil {
			t.Fatal(err)
		}
	}
	mkdir := func(rel string) func(t *testing.T, target string) {
		return func(t *testing.T, target string) {
			t.Helper()
			if err := os.MkdirAll(filepath.Join(target, rel), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeFile := func(t *testing.T, target string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(target, "a.conf"), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		name    string
		setup   func(t *testing.T, target string)
		entries string
		wantErr bool
		// Two indices and two original paths the error must name on rejection.
		wantRefs  [2]string
		wantPaths [2]string
	}{
		{
			name:  "repoint 目录在前、write 其子路径在后",
			setup: linkToRelease,
			entries: `{"path":"current","op":"repoint","symlink_target":"releases/2"},` +
				`{"path":"current/x.conf","op":"write","content":"x"}`,
			wantErr:   true,
			wantRefs:  [2]string{"entries[0]", "entries[1]"},
			wantPaths: [2]string{"current", "current/x.conf"},
		},
		{
			name:  "write 子路径在前、repoint 目录在后",
			setup: linkToRelease,
			entries: `{"path":"current/x.conf","op":"write","content":"x"},` +
				`{"path":"current","op":"repoint","symlink_target":"releases/2"}`,
			wantErr:   true,
			wantRefs:  [2]string{"entries[0]", "entries[1]"},
			wantPaths: [2]string{"current/x.conf", "current"},
		},
		{
			name:  "write 普通文件、又 write 它下面的路径",
			setup: writeFile,
			entries: `{"path":"a.conf","op":"write","content":"x"},` +
				`{"path":"a.conf/sub","op":"write","content":"y"}`,
			wantErr:   true,
			wantRefs:  [2]string{"entries[0]", "entries[1]"},
			wantPaths: [2]string{"a.conf", "a.conf/sub"},
		},
		{
			// The check uses normalized paths: current/./x.conf and current/x.conf are the same.
			name:  "归一化后才是祖先关系也要拒绝",
			setup: linkToRelease,
			entries: `{"path":"current","op":"repoint","symlink_target":"releases/2"},` +
				`{"path":"current/./x.conf","op":"write","content":"x"}`,
			wantErr:   true,
			wantRefs:  [2]string{"entries[0]", "entries[1]"},
			wantPaths: [2]string{"current", "current/./x.conf"},
		},
		{
			name:  "同目录下的兄弟路径不误伤",
			setup: mkdir("conf.d"),
			entries: `{"path":"conf.d/a.conf","op":"write","content":"x"},` +
				`{"path":"conf.d/b.conf","op":"write","content":"y"}`,
		},
		{
			name:  "同目录下不同子目录不误伤",
			setup: mkdir("conf.d/sub"),
			entries: `{"path":"conf.d/a.conf","op":"write","content":"x"},` +
				`{"path":"conf.d/sub/b.conf","op":"write","content":"y"}`,
		},
		{
			name:  "repoint 目录与另一目录下的文件无关",
			setup: func(t *testing.T, target string) { linkToRelease(t, target); mkdir("other")(t, target) },
			entries: `{"path":"current","op":"repoint","symlink_target":"releases/2"},` +
				`{"path":"other/x.conf","op":"write","content":"x"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := t.TempDir()
			tc.setup(t, target)
			spec := mustParse(t, `{"entries":[`+tc.entries+`]}`)
			err := spec.Validate(target)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("应接受,却被拒绝: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("祖先路径歧义应被拒绝")
			}
			msg := err.Error()
			for _, ref := range tc.wantRefs {
				if !strings.Contains(msg, ref) {
					t.Errorf("报错未指认 %s: %s", ref, msg)
				}
			}
			// Both original paths must appear in the error, or users cannot match their input.
			for _, p := range tc.wantPaths {
				if !strings.Contains(msg, fmt.Sprintf("%q", p)) {
					t.Errorf("报错未包含路径 %q: %s", p, msg)
				}
			}
		})
	}
}

func mustParse(t *testing.T, raw string) Spec {
	t.Helper()
	spec, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse(%s): %v", raw, err)
	}
	return spec
}
