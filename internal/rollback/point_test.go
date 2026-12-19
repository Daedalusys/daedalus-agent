package rollback

import (
	"testing"

	"github.com/Daedalusys/daedalus-sdk/objectmodel"
	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

func TestPointFor(t *testing.T) {
	cases := []struct {
		kind string
		want Point
	}{
		{"file", PointFile},
		{"package", PointNone},
		{"service", PointNone},
		{"container", PointNone},
		{"policy", PointNone},
		{"", PointNone},
		{"totally-unknown", PointNone},
	}
	for _, c := range cases {
		if got := PointFor(c.kind); got != c.want {
			t.Errorf("PointFor(%q) = %v, want %v", c.kind, got, c.want)
		}
	}
}

// TestPointFor_DelegatesToObjectmodel pins that there is only one rollback-point table: this package's PointFor
// must match the SDK's objectmodel.HasRollbackPoint for every kind, not disagree.
func TestPointFor_DelegatesToObjectmodel(t *testing.T) {
	for _, kind := range objectmodel.AllKinds() {
		want := PointNone
		if objectmodel.HasRollbackPoint(kind) {
			want = PointFile
		}
		if got := PointFor(string(kind)); got != want {
			t.Errorf("PointFor(%q) = %v, want %v(必须与 SDK 表一致)", kind, got, want)
		}
	}
}

// A legacy file spec (content only) is still a single-file rollback point; the directory backend cannot handle it.
func TestPointForIntent_FileLegacyIsPointFile(t *testing.T) {
	got := PointForIntent(&agentv1.ApplyIntentRequest{
		Kind: "file", Target: "/etc/app.conf", SpecJson: `{"content":"x"}`,
	})
	if got != PointFile {
		t.Errorf("PointForIntent(legacy file) = %v, want PointFile", got)
	}
}

// A file spec with entries is a directory root: the rollback point must upgrade to PointTree.
func TestPointForIntent_FileEntriesIsPointTree(t *testing.T) {
	got := PointForIntent(&agentv1.ApplyIntentRequest{
		Kind: "file", Target: "/etc/nginx",
		SpecJson: `{"entries":[{"path":"a.conf","op":"write","content":"x"}]}`,
	})
	if got != PointTree {
		t.Errorf("PointForIntent(entries) = %v, want PointTree", got)
	}
}

// Non-file kinds are unaffected by spec contents.
func TestPointForIntent_NonFileKindsUnchanged(t *testing.T) {
	cases := []struct {
		kind string
		want Point
	}{
		{"package", PointNone},
		{"service", PointNone},
		{"container", PointNone},
	}
	for _, c := range cases {
		if got := PointForIntent(&agentv1.ApplyIntentRequest{Kind: c.kind, SpecJson: `{"entries":[]}`}); got != c.want {
			t.Errorf("PointForIntent(%q) = %v, want %v", c.kind, got, c.want)
		}
	}
}

// An unparseable spec falls back to the single-file rollback point: when the version shape is unknown, use the
// conservative "snapshot before write" behavior, never "no rollback point" followed by a bare write.
func TestPointForIntent_InvalidSpecFallsBackToFilePoint(t *testing.T) {
	if got := PointForIntent(&agentv1.ApplyIntentRequest{Kind: "file", SpecJson: `{"contents":"typo"}`}); got != PointFile {
		t.Errorf("PointForIntent(invalid spec) = %v, want PointFile", got)
	}
}
