package main

import "testing"

// TestVersionString pins the three shapes of the version string.
//
// Why pin them table-driven: release builds rely on -ldflags injecting
// version/commit/buildDate. If injection does not take effect (or the variable
// names mismatch the workflow's -X), an installed machine reports "0.1.0-dev"
// and users think they installed a release. The three shapes are:
//   - dev build (no ldflags): print only version, with no empty commit=/built= tail;
//   - release build: version + commit + built all present;
//   - half-filled (commit but no buildDate): must not print an empty "built=" field.
func TestVersionString(t *testing.T) {
	cases := []struct{ name, ver, sha, date, want string }{
		{"dev 构建", "0.1.0-dev", "", "", "0.1.0-dev"},
		{"发布构建", "0.1.0", "abc1234", "2026-11-15T04:00:00Z", "0.1.0 commit=abc1234 built=2026-11-15T04:00:00Z"},
		{"缺 buildDate 时不打印空字段", "0.1.0", "abc1234", "", "0.1.0 commit=abc1234"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Each case temporarily rewrites the three package-level vars and restores them, avoiding cross-case leakage.
			origVersion, origCommit, origBuildDate := version, commit, buildDate
			defer func() {
				version, commit, buildDate = origVersion, origCommit, origBuildDate
			}()
			version, commit, buildDate = tc.ver, tc.sha, tc.date

			if got := versionString(); got != tc.want {
				t.Errorf("versionString() = %q, want %q", got, tc.want)
			}
		})
	}
}
