package rollback

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

// fakeRunner replaces the runCommand seam: records argv and injects failures by command.
type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	fail  map[string]error

	// When block is non-nil, each call waits on it first; started tells the test that the first call has entered.
	block   chan struct{}
	started chan struct{}
	once    sync.Once
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{fail: map[string]error{}}
}

func (f *fakeRunner) run(name string, args ...string) error {
	key := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.mu.Lock()
	f.calls = append(f.calls, key)
	f.mu.Unlock()
	if f.started != nil {
		f.once.Do(func() { close(f.started) })
	}
	if f.block != nil {
		<-f.block
	}
	return f.fail[key]
}

func (f *fakeRunner) recorded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func withFakeRun(t *testing.T, f *fakeRunner) {
	t.Helper()
	prev := runCommand
	t.Cleanup(func() { runCommand = prev })
	runCommand = f.run
}

// Native undo is a valid whitelisted shape and must actually execute.
func TestApply_AllowsNativeUndo(t *testing.T) {
	fr := newFakeRunner()
	withFakeRun(t, fr)

	r := NewStepRunner()
	err := r.Run(context.Background(), []Step{{
		Kind:    StepNativeUndo,
		Command: "dnf history undo 42",
		Handle:  "dnf-history:42",
	}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := fr.recorded(); len(got) != 1 || got[0] != "dnf history undo 42" {
		t.Fatalf("calls = %v, want [dnf history undo 42]", got)
	}
}

// A destructive step without review is rejected immediately and no command is executed.
func TestApply_RejectsUnmarkedDestructiveStep(t *testing.T) {
	fr := newFakeRunner()
	withFakeRun(t, fr)

	r := NewStepRunner()
	err := r.Run(context.Background(), []Step{{
		Kind:    StepFileDelete,
		Command: "rm -rf /var/lib/nginx",
		Handle:  "dnf-history:42",
		// HumanReview intentionally omitted
	}})
	if !errors.Is(err, ErrDestructiveNeedsReview) {
		t.Fatalf("got %v, want ErrDestructiveNeedsReview", err)
	}
	if got := fr.recorded(); len(got) != 0 {
		t.Fatalf("calls = %v, want none: 未标人审的销毁步骤不得执行", got)
	}
}

// aptOwnedFake fakes a host with nginx installed: runtime ownership checks for rm paths re-query
// apt history logs (for package names), dpkg conffile records, and file listings.
//
// -L includes directories (real-host shape), so ownership must match the conffile exactly — allowing a directory
// prefix would make every file under /etc "package-owned".
func aptOwnedFake() *fakeCommands {
	fc := newFakeCommands()
	fc.out["dpkg-query -L nginx"] = strings.Join([]string{
		"/.",
		"/etc",
		"/etc/nginx",
		"/etc/nginx/nginx.conf",
		"/usr",
		"/usr/sbin",
		"/usr/sbin/nginx",
	}, "\n") + "\n"
	fc.out["dpkg-query -W -f=${Conffiles}\\n nginx"] =
		" /etc/nginx/nginx.conf " + conffileMD5Nginx + "\n"
	return fc
}

// withAptOwnedHost installs apt command replies and history logs (package names can only be re-queried from the log).
func withAptOwnedHost(t *testing.T) *fakeCommands {
	t.Helper()
	fc := aptOwnedFake()
	withFakeCommands(t, fc)
	withAptLog(t, aptLogNginx)
	return fc
}

// Re-queried conffile + human-review marker permits execution.
func TestApply_AllowsPackageOwnedRmAfterReview(t *testing.T) {
	fr := newFakeRunner()
	withFakeRun(t, fr)
	withAptOwnedHost(t)

	r := NewStepRunner()
	err := r.Run(context.Background(), []Step{{
		Kind:        StepFileDelete,
		Command:     "rm -rf /etc/nginx/nginx.conf",
		HumanReview: true,
		Handle:      aptNginxHandle,
	}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := fr.recorded(); len(got) != 1 || got[0] != "rm -rf /etc/nginx/nginx.conf" {
		t.Fatalf("calls = %v, want [rm -rf /etc/nginx/nginx.conf]", got)
	}
}

// Path not found in the re-queried records is rejected: the handle comes from the package manager, so it must not delete files outside the package.
func TestApply_RejectsNonPackageOwnedRm(t *testing.T) {
	fr := newFakeRunner()
	withFakeRun(t, fr)
	withAptOwnedHost(t)

	r := NewStepRunner()
	err := r.Run(context.Background(), []Step{{
		Kind:        StepFileDelete,
		Command:     "rm -rf /etc/shadow",
		HumanReview: true,
		Handle:      aptNginxHandle,
	}})
	if !errors.Is(err, ErrPathNotOwned) {
		t.Fatalf("got %v, want ErrPathNotOwned", err)
	}
	if got := fr.recorded(); len(got) != 0 {
		t.Fatalf("calls = %v, want none", got)
	}
}

// A file owned by the package (present in the file listing) but not a conffile must not be deleted either: apt-get remove already
// handles non-config files, so a delete step going beyond that is overreach.
func TestApply_RejectsOwnedButNonConffile(t *testing.T) {
	fr := newFakeRunner()
	withFakeRun(t, fr)
	withAptOwnedHost(t)

	r := NewStepRunner()
	err := r.Run(context.Background(), []Step{{
		Kind:        StepFileDelete,
		Command:     "rm -rf /usr/sbin/nginx", // in -L, but not a conffile
		HumanReview: true,
		Handle:      aptNginxHandle,
	}})
	if !errors.Is(err, ErrPathNotOwned) {
		t.Fatalf("got %v, want ErrPathNotOwned", err)
	}
	if got := fr.recorded(); len(got) != 0 {
		t.Fatalf("calls = %v, want none", got)
	}
}

// -L lists directories like /etc. Ownership must not allow a directory prefix, or /etc/passwd would
// count as "package-owned" and the whole gate would be meaningless.
func TestApply_RejectsRmUnderOwnedDirectory(t *testing.T) {
	fr := newFakeRunner()
	withFakeRun(t, fr)
	withAptOwnedHost(t)

	r := NewStepRunner()
	err := r.Run(context.Background(), []Step{{
		Kind:        StepFileDelete,
		Command:     "rm -rf /etc/passwd", // /etc is in -L, but /etc/passwd is not
		HumanReview: true,
		Handle:      aptNginxHandle,
	}})
	if !errors.Is(err, ErrPathNotOwned) {
		t.Fatalf("got %v, want ErrPathNotOwned", err)
	}
	if got := fr.recorded(); len(got) != 0 {
		t.Fatalf("calls = %v, want none", got)
	}
}

// Step-declared OwnedPaths does not participate in the check: there is only one source of truth (re-query by handle).
// Otherwise a requester could declare "these paths are mine" and delete anything.
func TestApply_IgnoresStepDeclaredOwnedPaths(t *testing.T) {
	fr := newFakeRunner()
	withFakeRun(t, fr)
	withAptOwnedHost(t)

	r := NewStepRunner()
	err := r.Run(context.Background(), []Step{{
		Kind:        StepFileDelete,
		Command:     "rm -rf /etc/shadow",
		HumanReview: true,
		Handle:      aptNginxHandle,
		OwnedPaths:  []string{"/etc/shadow"}, // requester-supplied list, ignored
	}})
	if !errors.Is(err, ErrPathNotOwned) {
		t.Fatalf("got %v, want ErrPathNotOwned", err)
	}
	if got := fr.recorded(); len(got) != 0 {
		t.Fatalf("calls = %v, want none", got)
	}
}

// Lookup fails -> fail closed: without proof do not execute, do not guess, do not allow.
func TestApply_RejectsFileDeleteWhenOwnershipLookupFails(t *testing.T) {
	for _, key := range []string{
		"dpkg-query -L nginx",
		"dpkg-query -W -f=${Conffiles}\\n nginx",
	} {
		t.Run(key, func(t *testing.T) {
			fr := newFakeRunner()
			withFakeRun(t, fr)
			fc := withAptOwnedHost(t)
			fc.err[key] = errors.New("exit status 1")

			r := NewStepRunner()
			err := r.Run(context.Background(), []Step{{
				Kind:        StepFileDelete,
				Command:     "rm -rf /etc/nginx/nginx.conf",
				HumanReview: true,
				Handle:      aptNginxHandle,
			}})
			if !errors.Is(err, ErrOwnershipUnverifiable) {
				t.Fatalf("got %v, want ErrOwnershipUnverifiable", err)
			}
			if got := fr.recorded(); len(got) != 0 {
				t.Fatalf("calls = %v, want none", got)
			}
		})
	}

	// History log unreadable -> package name not found -> rejected as well.
	t.Run("apt history log unreadable", func(t *testing.T) {
		fr := newFakeRunner()
		withFakeRun(t, fr)
		withFakeCommands(t, aptOwnedFake())
		withAptLogError(t, errors.New("no such file"))

		r := NewStepRunner()
		err := r.Run(context.Background(), []Step{{
			Kind:        StepFileDelete,
			Command:     "rm -rf /etc/nginx/nginx.conf",
			HumanReview: true,
			Handle:      aptNginxHandle,
		}})
		if !errors.Is(err, ErrOwnershipUnverifiable) {
			t.Fatalf("got %v, want ErrOwnershipUnverifiable", err)
		}
		if got := fr.recorded(); len(got) != 0 {
			t.Fatalf("calls = %v, want none", got)
		}
	})
}

// Non-apt handle -> no provable file manifest, so reject the delete step (fail closed).
// Step-supplied OwnedPaths does not help: that would let the caller declare what it can delete.
func TestApply_RejectsFileDeleteForNonAptHandle(t *testing.T) {
	fr := newFakeRunner()
	withFakeRun(t, fr)

	r := NewStepRunner()
	err := r.Run(context.Background(), []Step{{
		Kind:        StepFileDelete,
		Command:     "rm -rf /var/lib/nginx",
		HumanReview: true,
		Handle:      "dnf-history:42",
		OwnedPaths:  []string{"/var/lib/nginx"},
	}})
	if !errors.Is(err, ErrOwnershipUnverifiable) {
		t.Fatalf("got %v, want ErrOwnershipUnverifiable", err)
	}
	if got := fr.recorded(); len(got) != 0 {
		t.Fatalf("calls = %v, want none", got)
	}
}

// First step fails -> stop immediately; no later step runs (no auto-retry, no skipping ahead).
func TestApply_StopsOnFirstFailure(t *testing.T) {
	fr := newFakeRunner()
	fr.fail["systemctl start b.service"] = errors.New("exit status 1")
	withFakeRun(t, fr)

	r := NewStepRunner()
	err := r.Run(context.Background(), []Step{
		{Kind: StepNativeUndo, Command: "systemctl start a.service", Handle: "service-state:x"},
		{Kind: StepNativeUndo, Command: "systemctl start b.service", Handle: "service-state:x"},
		{Kind: StepNativeUndo, Command: "systemctl start c.service", Handle: "service-state:x"},
	})
	if !errors.Is(err, ErrStepFailed) {
		t.Fatalf("got %v, want ErrStepFailed", err)
	}
	want := []string{"systemctl start a.service", "systemctl start b.service"}
	if got := fr.recorded(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %v, want %v (第三步不得执行)", got, want)
	}
}

// Only one APPLY is allowed per handle at a time: the second must be rejected, not queued.
func TestApply_ConcurrentSameHandleRejected(t *testing.T) {
	fr := newFakeRunner()
	fr.block = make(chan struct{})
	fr.started = make(chan struct{})
	withFakeRun(t, fr)

	r := NewStepRunner()
	steps := []Step{{
		Kind:    StepNativeUndo,
		Command: "systemctl start nginx.service",
		Handle:  "service-state:nginx",
	}}

	done := make(chan error, 1)
	go func() { done <- r.Run(context.Background(), steps) }()
	<-fr.started

	if err := r.Run(context.Background(), steps); !errors.Is(err, ErrRollbackInFlight) {
		t.Fatalf("got %v, want ErrRollbackInFlight", err)
	}

	close(fr.block)
	if err := <-done; err != nil {
		t.Fatalf("first Run: %v", err)
	}

	// The lock must be released after the first run, so the same handle can run again.
	if err := r.Run(context.Background(), steps); err != nil {
		t.Fatalf("Run after completion: %v", err)
	}
}

// A command shape outside the whitelist is rejected.
func TestApply_RejectsCommandOutsideWhitelist(t *testing.T) {
	fr := newFakeRunner()
	withFakeRun(t, fr)

	r := NewStepRunner()
	err := r.Run(context.Background(), []Step{{
		Kind:    StepNativeUndo,
		Command: "sh -c 'rm -rf /'",
		Handle:  "dnf-history:42",
	}})
	if !errors.Is(err, ErrCommandNotAllowed) {
		t.Fatalf("got %v, want ErrCommandNotAllowed", err)
	}
	if got := fr.recorded(); len(got) != 0 {
		t.Fatalf("calls = %v, want none", got)
	}
}

// MANUAL steps are not executed (human checklist only), but the plan still applies.
func TestApply_SkipsManualSteps(t *testing.T) {
	fr := newFakeRunner()
	withFakeRun(t, fr)

	r := NewStepRunner()
	err := r.Run(context.Background(), []Step{
		{Kind: StepPackageRemove, Command: "apt-get remove -y nginx", HumanReview: true, Handle: aptNginxHandle},
		{Kind: StepManual, Rationale: "人工核对 nginx 的残留配置", HumanReview: true, Handle: aptNginxHandle},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := fr.recorded(); len(got) != 1 || got[0] != "apt-get remove -y nginx" {
		t.Fatalf("calls = %v, want 只执行 remove", got)
	}
}
