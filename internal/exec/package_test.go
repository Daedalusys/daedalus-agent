package exec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

// fakeHost simulates a host with apt-get or dnf installed. It replaces the runCmd seam:
// query commands (dpkg-query / rpm) report the state in installed, change commands
// (apt-get / dnf) record argv and flip state on success.
//
// verbOut / verbErr let tests inject manager output and exit errors to drive error classification;
// replies matches exact argv for historical queries that need multiple distinct replies
// (dnf history list / info have different shapes).
type fakeHost struct {
	manager   string // "apt" | "dnf"
	installed map[string]bool
	calls     [][]string
	verbOut   string
	verbErr   error
	// historyOut / historyErr are the generic replies for dnf history queries that no replies
	// entry matches (e.g. "dnf history list" without its own sample).
	historyOut string
	historyErr error
	// replies matches by "name arg1 arg2...", taking precedence over the generic replies above.
	// Match order: exact full argv -> "name arg1" prefix match (for commands whose working directory
	// contains a random temp path, e.g. dpkg-deb -c /tmp/xxx/a.deb) -> generic reply.
	replies map[string]fakeReply
	// dirCalls records commands sent via runCmdInDir (with working directory): landing-check downloads
	// must happen in a temp dir, and assertions rely on this.
	dirCalls []dirCall
	// lastDownloadPkg is the package name of the most recent simulated download, used by dpkg-deb -c / rpm -qlp
	// default replies to build a harmless listing.
	lastDownloadPkg string
	// aptLog / aptLogErr are the contents of /var/log/apt/history.log (the only anchor source for apt handles).
	aptLog    string
	aptLogErr error
	// versions holds installed packages' actual versions (replies for dpkg-query / rpm version queries).
	// Unregistered installed packages get a default version so old "no declared version" cases need not be rewritten.
	versions map[string]string
	// versionOut / versionErr let tests inject "version query itself failed".
	versionOut string
	versionErr error
}

type fakeReply struct {
	out string
	err error
}

type dirCall struct {
	dir  string
	name string
	args []string
}

// reply finds a reply by argv: exact full argv first, then "command name + first argument"
// (download/install commands may carry a random temp path, so tests cannot build full argv in advance).
func (h *fakeHost) reply(name string, args []string) (fakeReply, bool) {
	if r, ok := h.replies[strings.TrimSpace(name+" "+strings.Join(args, " "))]; ok {
		return r, true
	}
	if len(args) > 0 {
		if r, ok := h.replies[name+" "+args[0]]; ok {
			return r, true
		}
	}
	return fakeReply{}, false
}

func (h *fakeHost) run(_ context.Context, name string, args ...string) (string, error) {
	h.calls = append(h.calls, append([]string{name}, args...))
	if r, ok := h.reply(name, args); ok {
		return r.out, r.err
	}
	last := ""
	if len(args) > 0 {
		last = args[len(args)-1]
	}
	// Listing queries from the landing check: default to a harmless listing (/usr/sbin/<name>), so
	// every existing test need not add a replies entry. Critical-path cases override via replies.
	switch {
	case name == "dpkg-query" && len(args) == 2 && args[0] == "-L":
		return "./\n/usr/sbin/" + last + "\n", nil
	case name == "rpm" && len(args) == 2 && args[0] == "-ql":
		return "/usr/sbin/" + last + "\n", nil
	case name == "dpkg-deb" && len(args) == 2 && args[0] == "-c":
		return "drwxr-xr-x root/root 0 2024-01-01 00:00 ./\n" +
			"-rwxr-xr-x root/root 0 2024-01-01 00:00 ./usr/sbin/" + h.downloadedPkg() + "\n", nil
	case name == "rpm" && len(args) == 2 && args[0] == "-qlp":
		return "/usr/sbin/" + h.downloadedPkg() + "\n", nil
	}
	// Version queries (dpkg-query -f=${Version} / rpm --qf) and "is it installed" queries
	// use different argv and must get separate replies; otherwise the actual version would be returned as a status string.
	if isVersionArgv(name, args) {
		if h.versionErr != nil {
			return h.versionOut, h.versionErr
		}
		if !h.installed[last] {
			return "package " + last + " is not installed", errors.New("exit status 1")
		}
		if v, ok := h.versions[last]; ok {
			return v, nil
		}
		return "1.24.0-1", nil
	}
	switch name {
	case "dpkg-query":
		if h.installed[last] {
			return "install ok installed", nil
		}
		return "dpkg-query: no packages found matching " + last, errors.New("exit status 1")
	case "rpm":
		if h.installed[last] {
			return last + "-1.24.0-1", nil
		}
		return "package " + last + " is not installed", errors.New("exit status 1")
	case "dnf", "apt":
		// History queries (dnf history list / info): read-only, do not change state.
		return h.historyOut, h.historyErr
	case "/usr/bin/apt-get", "/usr/bin/dnf":
		verb := ""
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				verb = a
				break
			}
		}
		// verbOut / verbErr describe failures of the **change** verb (install/upgrade/remove). download
		// is the landing check's own read-only action and must not be affected by the "install failed" injection — otherwise
		// existing tests would no longer test a change failure but a landing-check failure.
		if verb == "download" {
			return "", nil
		}
		if h.verbErr != nil {
			return h.verbOut, h.verbErr
		}
		switch verb {
		case "install", "upgrade":
			h.installed[last] = true
		case "remove":
			h.installed[last] = false
		}
		return "", nil
	}
	return "", errors.New("fakeHost: unexpected command " + name)
}

func (h *fakeHost) managerBin() string {
	if h.manager == "apt" {
		return "/usr/bin/apt-get"
	}
	return "/usr/bin/dnf"
}

// downloadedPkg returns the package name of the most recent simulated download; if no download happened, return a fixed
// harmless name (the test decides whether the listing hits critical paths; this only needs to avoid them).
func (h *fakeHost) downloadedPkg() string {
	if h.lastDownloadPkg != "" {
		return h.lastDownloadPkg
	}
	return "placeholder"
}

// isVersionArgv decides whether an external command is an "actual version" query.
//
// Shapes correspond one-to-one with production: apt uses dpkg-query -W -f=${Version},
// dnf uses rpm -q --qf %{VERSION}-%{RELEASE}.
func isVersionArgv(name string, args []string) bool {
	switch name {
	case "dpkg-query":
		return len(args) == 3 && args[0] == "-W" && args[1] == "-f=${Version}"
	case "rpm":
		return len(args) == 4 && args[0] == "-q" && args[1] == "--qf" && args[2] == "%{VERSION}-%{RELEASE}"
	}
	return false
}

func (h *fakeHost) versionQueryCount() int {
	n := 0
	for _, c := range h.calls {
		if isVersionArgv(c[0], c[1:]) {
			n++
		}
	}
	return n
}

// lastManagerCall returns the argv of the last package-manager **change verb** call.
//
// Cannot use "the last call": handle capture appends a history query after the change, which is not a change.
func (h *fakeHost) lastManagerCall() []string {
	for i := len(h.calls) - 1; i >= 0; i-- {
		if h.calls[i][0] == h.managerBin() {
			return h.calls[i]
		}
	}
	return nil
}

// withFakeHost swaps the four seams runCmd / runCmdInDir / fileExists / readFile to h,
// and restores them at test end. No t.Parallel: they are package-level variables.
func withFakeHost(t *testing.T, h *fakeHost) {
	t.Helper()
	prevRun, prevRunInDir, prevExists, prevRead := runCmd, runCmdInDir, fileExists, readFile
	t.Cleanup(func() { runCmd, runCmdInDir, fileExists, readFile = prevRun, prevRunInDir, prevExists, prevRead })
	runCmd = h.run
	runCmdInDir = func(ctx context.Context, dir, name string, args ...string) (string, error) {
		h.dirCalls = append(h.dirCalls, dirCall{dir: dir, name: name, args: append([]string{}, args...)})
		out, err := h.run(ctx, name, args...)
		if err != nil {
			return out, err
		}
		// Simulate the host downloading a package into the working directory: on success place a placeholder package file for a later
		// dpkg-deb -c / rpm -qlp to list. On failure place no file — that is the
		// "tool present, but no result this time" shape.
		if len(args) > 0 && args[0] == "download" {
			pkg := args[len(args)-1]
			h.lastDownloadPkg = pkg
			ext := ".deb"
			if strings.HasSuffix(name, "dnf") {
				ext = ".rpm"
			}
			if werr := os.WriteFile(filepath.Join(dir, pkg+ext), []byte("fake-package"), 0o644); werr != nil {
				return "", werr
			}
		}
		return out, nil
	}
	fileExists = func(p string) bool { return p == h.managerBin() }
	readFile = func(string) ([]byte, error) {
		if h.aptLogErr != nil {
			return nil, h.aptLogErr
		}
		return []byte(h.aptLog), nil
	}
}

// pkgIntent builds a package intent. RiskClass is explicitly LOW: the landing check applies only to
// intents **not classified high**; omitting it gives UNSPECIFIED — ambiguous semantics, and
// it would remove the control for the "high-risk skips check" case.
func pkgIntent(spec, name string) *agentv1.ApplyIntentRequest {
	return &agentv1.ApplyIntentRequest{
		IntentId:  "i-1",
		Kind:      kindPackage,
		Target:    name,
		SpecJson:  spec,
		RiskClass: agentv1.RiskClass_RISK_CLASS_LOW,
	}
}

// Installing must call the host package manager; argv must be that manager's native install shape.
func TestPackage_PresentCallsHostManager(t *testing.T) {
	cases := []struct {
		manager string
		want    []string
	}{
		{"apt", []string{"/usr/bin/apt-get", "install", "-y", "nginx"}},
		{"dnf", []string{"/usr/bin/dnf", "install", "-y", "nginx"}},
	}
	for _, tc := range cases {
		t.Run(tc.manager, func(t *testing.T) {
			h := &fakeHost{manager: tc.manager, installed: map[string]bool{}}
			withFakeHost(t, h)

			if err := Apply(context.Background(), pkgIntent(`{"desired_state":"present"}`, "nginx")); err != nil {
				t.Fatalf("Apply: unexpected err: %v", err)
			}
			got := h.lastManagerCall()
			if strings.Join(got, " ") != strings.Join(tc.want, " ") {
				t.Errorf("argv = %v, got %v, want %v", got, got, tc.want)
			}
		})
	}
}

// absent + installed -> call manager to remove.
func TestPackage_AbsentCallsRemove(t *testing.T) {
	cases := []struct {
		manager string
		want    []string
	}{
		{"apt", []string{"/usr/bin/apt-get", "remove", "-y", "nginx"}},
		{"dnf", []string{"/usr/bin/dnf", "remove", "-y", "nginx"}},
	}
	for _, tc := range cases {
		t.Run(tc.manager, func(t *testing.T) {
			h := &fakeHost{manager: tc.manager, installed: map[string]bool{"nginx": true}}
			withFakeHost(t, h)

			if err := Apply(context.Background(), pkgIntent(`{"desired_state":"absent"}`, "nginx")); err != nil {
				t.Fatalf("Apply: unexpected err: %v", err)
			}
			got := h.lastManagerCall()
			if strings.Join(got, " ") != strings.Join(tc.want, " ") {
				t.Errorf("argv = %v, got %v, want %v", got, got, tc.want)
			}
		})
	}
}

// Values outside the three (present | absent | latest) must be rejected and are non-retryable.
func TestPackage_UnknownDesiredStateIsPersistent(t *testing.T) {
	h := &fakeHost{manager: "apt", installed: map[string]bool{}}
	withFakeHost(t, h)

	err := Apply(context.Background(), pkgIntent(`{"desired_state":"totally-bogus"}`, "nginx"))
	if !errors.Is(err, ErrPersistent) {
		t.Fatalf("got %v, want ErrPersistent", err)
	}
}

// Manager replies "no such package" -> non-retryable (retrying 100 times will not make the package appear).
func TestPackage_MissingPackageIsPersistent(t *testing.T) {
	cases := []struct {
		manager string
		out     string
	}{
		{"apt", "E: Unable to locate package nope\n"},
		{"dnf", "Error: Unable to find a match: nope\n"},
	}
	for _, tc := range cases {
		t.Run(tc.manager, func(t *testing.T) {
			h := &fakeHost{manager: tc.manager, installed: map[string]bool{}, verbOut: tc.out, verbErr: errors.New("exit status 100")}
			withFakeHost(t, h)

			err := Apply(context.Background(), pkgIntent(`{"desired_state":"present"}`, "nope"))
			if !errors.Is(err, ErrPersistent) {
				t.Fatalf("got %v, want ErrPersistent", err)
			}
		})
	}
}

// Package manager lock held -> retryable.
func TestPackage_LockHeldIsTransient(t *testing.T) {
	cases := []struct {
		manager string
		out     string
	}{
		{"apt", "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1234 (apt-get)\n"},
		{"dnf", "Error: Failed to obtain the transaction lock (logged in as: root).\n"},
	}
	for _, tc := range cases {
		t.Run(tc.manager, func(t *testing.T) {
			h := &fakeHost{manager: tc.manager, installed: map[string]bool{}, verbOut: tc.out, verbErr: errors.New("exit status 100")}
			withFakeHost(t, h)

			err := Apply(context.Background(), pkgIntent(`{"desired_state":"present"}`, "nginx"))
			if !errors.Is(err, ErrTransient) {
				t.Fatalf("got %v, want ErrTransient", err)
			}
		})
	}
}

// Idempotent: same intent sent twice, the second observes already in desired state and no-ops (no more manager change verbs).
func TestPackage_IsIdempotent(t *testing.T) {
	h := &fakeHost{manager: "apt", installed: map[string]bool{}}
	withFakeHost(t, h)

	intent := pkgIntent(`{"desired_state":"present"}`, "nginx")
	if err := Apply(context.Background(), intent); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	if err := Apply(context.Background(), intent); err != nil {
		t.Fatalf("second Apply: unexpected err: %v", err)
	}

	// Count only **change** calls: landing-check download is not a change, and a second apply should not download again
	// (installed -> local listing).
	var changes int
	for _, c := range h.calls {
		if c[0] == "/usr/bin/apt-get" && mutatingCall(c) {
			changes++
		}
	}
	if changes != 1 {
		t.Errorf("apt-get 变更调用 = %d, want 1 (second apply must be a no-op)", changes)
	}
}

// Missing desired_state defaults to present (install): Plan-layer package intent
// means "install this package", and among v1's frozen three values present is its natural default.
func TestPackage_MissingDesiredStateDefaultsToPresent(t *testing.T) {
	h := &fakeHost{manager: "dnf", installed: map[string]bool{}}
	withFakeHost(t, h)

	if err := Apply(context.Background(), pkgIntent(`{"version":"1.24.0"}`, "nginx")); err != nil {
		t.Fatalf("Apply: unexpected err: %v", err)
	}
	got := h.lastManagerCall()
	want := []string{"/usr/bin/dnf", "install", "-y", "nginx"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("argv = %v, got %v, want %v", got, got, want)
	}
}

// Misspelled key (e.g. desired_stat) must not silently fail open to install: unknown keys are rejected.
func TestPackage_TypoKeyIsPersistent(t *testing.T) {
	h := &fakeHost{manager: "apt", installed: map[string]bool{}}
	withFakeHost(t, h)

	err := Apply(context.Background(), pkgIntent(`{"desired_stat":"absent"}`, "nginx"))
	if !errors.Is(err, ErrPersistent) {
		t.Fatalf("got %v, want ErrPersistent", err)
	}
	for _, c := range h.calls {
		if c[0] == "/usr/bin/apt-get" {
			t.Errorf("mutating call %v must not happen for an unparseable spec", c)
		}
	}
}

// absent is also idempotent: re-delivering when already removed must not call remove again.
func TestPackage_AbsentIsIdempotent(t *testing.T) {
	h := &fakeHost{manager: "dnf", installed: map[string]bool{}}
	withFakeHost(t, h)

	intent := pkgIntent(`{"desired_state":"absent"}`, "nginx")
	for i := 0; i < 2; i++ {
		if err := Apply(context.Background(), intent); err != nil {
			t.Fatalf("Apply #%d: unexpected err: %v", i+1, err)
		}
	}
	for _, c := range h.calls {
		if c[0] == "/usr/bin/dnf" {
			t.Errorf("mutating call %v must not happen: already absent", c)
		}
	}
}

// Network failures are retryable (DNS / connection layer).
func TestPackage_NetworkFailureIsTransient(t *testing.T) {
	h := &fakeHost{
		manager:   "apt",
		installed: map[string]bool{},
		verbOut:   "Err:1 http://archive.example.test/... Temporary failure resolving 'archive.example.test'\n",
		verbErr:   errors.New("exit status 100"),
	}
	withFakeHost(t, h)

	err := Apply(context.Background(), pkgIntent(`{"desired_state":"present"}`, "nginx"))
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("got %v, want ErrTransient", err)
	}
}

// Cancelled ctx: must abort before sending a change command.
func TestPackage_CancelledContextAborts(t *testing.T) {
	h := &fakeHost{manager: "apt", installed: map[string]bool{}}
	withFakeHost(t, h)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Apply(ctx, pkgIntent(`{"desired_state":"present"}`, "nginx"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	for _, c := range h.calls {
		if c[0] == "/usr/bin/apt-get" {
			t.Errorf("mutating call %v must not happen after cancellation", c)
		}
	}
}

// Policy C: actual version trunk matches declared version -> apply succeeds.
// Distro suffix (-2ubuntu7.19 / -1.el9) must be trimmed before exact comparison.
func TestPackage_DeclaredVersionMatchesTrunk(t *testing.T) {
	cases := []struct {
		manager string
		actual  string
	}{
		{"apt", "1.24.0-2ubuntu7.19"},
		{"dnf", "1.24.0-1.el9"},
	}
	for _, tc := range cases {
		t.Run(tc.manager, func(t *testing.T) {
			h := &fakeHost{
				manager:   tc.manager,
				installed: map[string]bool{},
				versions:  map[string]string{"nginx": tc.actual},
			}
			withFakeHost(t, h)

			if err := Apply(context.Background(), pkgIntent(`{"desired_state":"present","version":"1.24.0"}`, "nginx")); err != nil {
				t.Fatalf("Apply: unexpected err: %v", err)
			}
			if n := h.versionQueryCount(); n != 1 {
				t.Errorf("version queries = %d, want 1 (apply 之后必须核对实际版本)", n)
			}
		})
	}
}

// Policy C: trunk mismatch -> ErrPersistent, and error text includes both declared and actual values.
// Never report "wrong version installed" as success, and never automatically downgrade/roll back.
func TestPackage_DeclaredVersionMismatchIsPersistent(t *testing.T) {
	h := &fakeHost{
		manager:   "apt",
		installed: map[string]bool{},
		versions:  map[string]string{"nginx": "1.22.1-9+deb12u10"},
	}
	withFakeHost(t, h)

	err := Apply(context.Background(), pkgIntent(`{"desired_state":"present","version":"1.24.0"}`, "nginx"))
	if !errors.Is(err, ErrPersistent) {
		t.Fatalf("got %v, want ErrPersistent", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "declared=1.24.0") {
		t.Errorf("err = %q, want it to contain declared=1.24.0", msg)
	}
	if !strings.Contains(msg, "actual=1.22.1-9+deb12u10") {
		t.Errorf("err = %q, want it to contain actual=1.22.1-9+deb12u10", msg)
	}
}

// Missing version -> no check: behavior identical to before, not even a version query is sent.
func TestPackage_MissingVersionSkipsCheck(t *testing.T) {
	h := &fakeHost{
		manager:   "apt",
		installed: map[string]bool{},
		versions:  map[string]string{"nginx": "1.22.1-9+deb12u10"},
	}
	withFakeHost(t, h)

	if err := Apply(context.Background(), pkgIntent(`{"desired_state":"present"}`, "nginx")); err != nil {
		t.Fatalf("Apply: unexpected err: %v", err)
	}
	if n := h.versionQueryCount(); n != 0 {
		t.Errorf("version queries = %d, want 0 (未声明版本不得校验)", n)
	}
}

// desired_state=absent -> skip version check (the package should not remain on the host).
func TestPackage_AbsentSkipsVersionCheck(t *testing.T) {
	h := &fakeHost{
		manager:   "apt",
		installed: map[string]bool{"nginx": true},
		versions:  map[string]string{"nginx": "1.22.1-9+deb12u10"},
	}
	withFakeHost(t, h)

	if err := Apply(context.Background(), pkgIntent(`{"desired_state":"absent","version":"1.24.0"}`, "nginx")); err != nil {
		t.Fatalf("Apply: unexpected err: %v", err)
	}
	if n := h.versionQueryCount(); n != 0 {
		t.Errorf("version queries = %d, want 0 (absent 不校验版本)", n)
	}
}

// Version query itself fails (not "not installed") -> ErrPersistent, honestly reporting that the actual version cannot be read;
// never treat as match nor as mismatch.
func TestPackage_VersionQueryFailureIsPersistent(t *testing.T) {
	h := &fakeHost{
		manager:    "apt",
		installed:  map[string]bool{},
		versionOut: "dpkg-query: error: unable to read status info\n",
		versionErr: errors.New("exit status 2"),
	}
	withFakeHost(t, h)

	err := Apply(context.Background(), pkgIntent(`{"desired_state":"present","version":"1.24.0"}`, "nginx"))
	if !errors.Is(err, ErrPersistent) {
		t.Fatalf("got %v, want ErrPersistent", err)
	}
	if !strings.Contains(err.Error(), "version check") {
		t.Errorf("err = %q, want it to say the version lookup failed", err.Error())
	}
}

// Idempotent: repeated delivery of the same mismatching intent must give the same result —
// even though the second sees "installed" and no-ops, it must not flip failure to success.
func TestPackage_VersionMismatchIsStableAcrossRetries(t *testing.T) {
	h := &fakeHost{
		manager:   "dnf",
		installed: map[string]bool{},
		versions:  map[string]string{"nginx": "1.20.1-1.el9"},
	}
	withFakeHost(t, h)

	intent := pkgIntent(`{"desired_state":"present","version":"1.24.0"}`, "nginx")
	for i := 0; i < 2; i++ {
		err := Apply(context.Background(), intent)
		if !errors.Is(err, ErrPersistent) {
			t.Fatalf("Apply #%d: got %v, want ErrPersistent", i+1, err)
		}
		if !strings.Contains(err.Error(), "version mismatch") {
			t.Errorf("Apply #%d: err = %q, want version mismatch", i+1, err.Error())
		}
	}
}

// Trunk trimming rule itself: strip epoch, then truncate at the first '-' / '+' / '~'.
// These are the basis for Policy C comparison; if wrong, "same upstream version" is misjudged on another distro.
func TestVersionTrunk(t *testing.T) {
	cases := []struct {
		actual string
		want   string
	}{
		{"1.24.0", "1.24.0"},
		{"1.24.0-2ubuntu7.19", "1.24.0"},
		{"1.22.1-9+deb12u10", "1.22.1"},
		{"1:2.4.0-1.el9", "2.4.0"},
		{"2.4.0~rc1-1", "2.4.0"},
	}
	for _, tc := range cases {
		if got := versionTrunk(tc.actual); got != tc.want {
			t.Errorf("versionTrunk(%q) = %q, want %q", tc.actual, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Landing check (authoritative fallback for high-risk classification): reject low-risk packages that would land on critical paths before installing.
// ---------------------------------------------------------------------------

// mutatingCall reports whether a command is a package manager **change** verb.
//
// Cannot assert by "called package manager": landing check also calls it (download), which is not a change.
func mutatingCall(c []string) bool {
	for _, a := range c[1:] {
		switch a {
		case "install", "upgrade", "remove":
			return true
		}
	}
	return false
}

// Low-risk package lands on /boot -> reject (ErrPersistent), and **must not** send any change command.
//
// The rejection must be non-retryable: automatically retrying a failed high-risk change is exactly what this fallback prevents.
func TestPackage_LowRiskCriticalLandingRefused(t *testing.T) {
	h := &fakeHost{manager: "apt", installed: map[string]bool{"grub2-efi-x64": true}}
	h.replies = map[string]fakeReply{
		"dpkg-query -L grub2-efi-x64": {out: "/boot/efi/EFI/redhat/grubx64.efi\n/usr/sbin/grub2-mkimage\n"},
	}
	withFakeHost(t, h)

	err := Apply(context.Background(), pkgIntent(`{"desired_state":"latest"}`, "grub2-efi-x64"))
	if !errors.Is(err, ErrPersistent) {
		t.Fatalf("got %v, want ErrPersistent", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "critical path") {
		t.Errorf("err = %q, want 它点名 critical path", msg)
	}
	if !strings.Contains(msg, "/boot/efi/EFI/redhat/grubx64.efi") {
		t.Errorf("err = %q, want 它点名命中的路径", msg)
	}
	for _, c := range h.calls {
		if mutatingCall(c) {
			t.Errorf("变更命令 %v 不该发生(高危包必须装不下去)", c)
		}
	}
}

// Installed + present = already in desired state (no-op): no landing check and no change command.
//
// Apply's existing invariant is "already in desired state is a no-op". The landing check stops **changes that write files to disk**
// (install / upgrade); a no-op writes nothing, and treating it as failure would break idempotency:
// declarative convergence ("all 200 machines must have X") on machines already with X would all report persistent_failure,
// dirtying the whole batch — while none of those machines needed to change at all.
func TestPackage_PresentAlreadyInstalledSkipsLandingCheck(t *testing.T) {
	h := &fakeHost{manager: "apt", installed: map[string]bool{"grub2-efi-x64": true}}
	h.replies = map[string]fakeReply{
		"dpkg-query -L grub2-efi-x64": {out: "/boot/efi/EFI/redhat/grubx64.efi\n"},
	}
	withFakeHost(t, h)

	if err := Apply(context.Background(), pkgIntent(`{"desired_state":"present"}`, "grub2-efi-x64")); err != nil {
		t.Fatalf("已到位不该报错: %v", err)
	}
	for _, c := range h.calls {
		if len(c) > 1 && (c[1] == "-L" || c[1] == "-ql" || c[1] == "download") {
			t.Errorf("no-op 不该查落点: %v", c)
		}
		if mutatingCall(c) {
			t.Errorf("no-op 不该发变更命令: %v", c)
		}
	}
}

// Already-high intent -> no landing check (install directly).
//
// Reason: on an atomic node, a high-risk change with a rollback point and human approval is legitimate; rejecting again here
// would conflict with control-plane admission.
func TestPackage_HighRiskSkipsLandingCheck(t *testing.T) {
	h := &fakeHost{manager: "apt", installed: map[string]bool{}}
	withFakeHost(t, h)

	intent := pkgIntent(`{"desired_state":"present"}`, "grub2-efi-x64")
	intent.RiskClass = agentv1.RiskClass_RISK_CLASS_HIGH
	if err := Apply(context.Background(), intent); err != nil {
		t.Fatalf("Apply: unexpected err: %v", err)
	}
	for _, c := range h.calls {
		if len(c) > 1 && (c[1] == "download" || c[1] == "-L" || c[1] == "-ql") {
			t.Errorf("高危 intent 不该查落点: %v", c)
		}
	}
	if len(h.dirCalls) != 0 {
		t.Errorf("高危 intent 不该下载: %+v", h.dirCalls)
	}
	if got := h.lastManagerCall(); strings.Join(got, " ") != "/usr/bin/apt-get install -y grub2-efi-x64" {
		t.Errorf("argv = %v, want 正常安装", got)
	}
}

// Tool present but no landing paths this time -> reject (fail closed): undecidable != safe.
func TestPackage_UnknownLandingRefused(t *testing.T) {
	h := &fakeHost{manager: "apt", installed: map[string]bool{}}
	h.replies = map[string]fakeReply{
		"/usr/bin/apt-get download": {out: "E: Unable to locate package grub2-efi-x64\n", err: errors.New("exit status 100")},
	}
	withFakeHost(t, h)

	err := Apply(context.Background(), pkgIntent(`{"desired_state":"present"}`, "grub2-efi-x64"))
	if !errors.Is(err, ErrPersistent) {
		t.Fatalf("got %v, want ErrPersistent", err)
	}
	if !strings.Contains(err.Error(), "cannot determine landing paths") {
		t.Errorf("err = %q, want 它说清是判不出落点", err.Error())
	}
	for _, c := range h.calls {
		if mutatingCall(c) {
			t.Errorf("变更命令 %v 不该发生(判不出落点就不许装)", c)
		}
	}
}

// Tool missing (dnf download not installed) -> **do not reject**: skip check, continue install.
//
// This is a host environment issue, not a change issue; conflating them gives "either the whole distro cannot install
// packages, or dangerous packages install anyway".
func TestPackage_ToolMissingProceeds(t *testing.T) {
	h := &fakeHost{manager: "dnf", installed: map[string]bool{}}
	h.replies = map[string]fakeReply{
		"/usr/bin/dnf download": {out: "Error: No such command: download\n", err: errors.New("exit status 1")},
	}
	withFakeHost(t, h)

	if err := Apply(context.Background(), pkgIntent(`{"desired_state":"present"}`, "nginx")); err != nil {
		t.Fatalf("工具缺失不该拒绝: %v", err)
	}
	if got := h.lastManagerCall(); strings.Join(got, " ") != "/usr/bin/dnf install -y nginx" {
		t.Errorf("argv = %v, want 正常安装", got)
	}
}

// desired_state=absent -> no landing check: remove adds no files, so checking landing paths is meaningless.
func TestPackage_AbsentSkipsLandingCheck(t *testing.T) {
	h := &fakeHost{manager: "dnf", installed: map[string]bool{"nginx": true}}
	withFakeHost(t, h)

	if err := Apply(context.Background(), pkgIntent(`{"desired_state":"absent"}`, "nginx")); err != nil {
		t.Fatalf("Apply: unexpected err: %v", err)
	}
	for _, c := range h.calls {
		if len(c) > 1 && (c[1] == "download" || c[1] == "-L" || c[1] == "-ql") {
			t.Errorf("absent 不该查落点: %v", c)
		}
	}
	if got := h.lastManagerCall(); strings.Join(got, " ") != "/usr/bin/dnf remove -y nginx" {
		t.Errorf("argv = %v, want 卸载", got)
	}
}

// Upgrade path (installed + latest) -> local listing only, **never network**.
//
// Repository unreachability is common during upgrades; downloading would judge a legitimate upgrade as "cannot determine landing paths"
// and reject it.
func TestPackage_UpgradeUsesLocalListOnly(t *testing.T) {
	h := &fakeHost{manager: "dnf", installed: map[string]bool{"nginx": true}}
	h.replies = map[string]fakeReply{
		"rpm -ql nginx": {out: "/usr/sbin/nginx\n"},
	}
	withFakeHost(t, h)

	if err := Apply(context.Background(), pkgIntent(`{"desired_state":"latest"}`, "nginx")); err != nil {
		t.Fatalf("Apply: unexpected err: %v", err)
	}
	var sawQl bool
	for _, c := range h.calls {
		if c[0] == "rpm" && len(c) > 1 && c[1] == "-ql" {
			sawQl = true
		}
		if len(c) > 1 && c[1] == "download" {
			t.Errorf("已装包不许走网络: %v", c)
		}
	}
	if !sawQl {
		t.Errorf("没有查本地清单(rpm -ql)")
	}
	if len(h.dirCalls) != 0 {
		t.Errorf("已装包不该下载: %+v", h.dirCalls)
	}
	if got := h.lastManagerCall(); strings.Join(got, " ") != "/usr/bin/dnf upgrade -y nginx" {
		t.Errorf("argv = %v, want 升级", got)
	}
}
