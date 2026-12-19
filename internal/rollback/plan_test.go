package rollback

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-agent/internal/exec"
)

// fakeCommands replays stdout/errors for commands so plan generation need not run host commands.
type fakeCommands struct {
	out   map[string]string
	err   map[string]error
	calls []string
}

func newFakeCommands() *fakeCommands {
	return &fakeCommands{out: map[string]string{}, err: map[string]error{}}
}

func (f *fakeCommands) run(name string, args ...string) ([]byte, error) {
	key := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.calls = append(f.calls, key)
	if err, ok := f.err[key]; ok {
		return []byte(f.out[key]), err
	}
	return []byte(f.out[key]), nil
}

func withFakeCommands(t *testing.T, f *fakeCommands) {
	t.Helper()
	prev := runCommandOutput
	t.Cleanup(func() { runCommandOutput = prev })
	runCommandOutput = f.run
}

type allowAll struct{}

func (allowAll) Allow(string) bool { return true }

type denyAll struct{}

func (denyAll) Allow(string) bool { return false }

// dnf handle -> single-step native undo, automatically executable.
func TestPlan_DnfHistoryUndo(t *testing.T) {
	withFakeCommands(t, newFakeCommands())

	p, err := BuildPlan(context.Background(), "dnf-history:42", allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if p.Handle != "dnf-history:42" {
		t.Errorf("Handle = %q, want dnf-history:42", p.Handle)
	}
	if len(p.Steps) != 1 {
		t.Fatalf("steps = %d, want 1", len(p.Steps))
	}
	step := p.Steps[0]
	if step.Kind != StepNativeUndo {
		t.Errorf("Kind = %v, want StepNativeUndo", step.Kind)
	}
	if step.Command != "dnf history undo 42" {
		t.Errorf("Command = %q, want %q", step.Command, "dnf history undo 42")
	}
	if step.HumanReview {
		t.Error("dnf 原生撤销不该要人审")
	}
	if !p.AutoOK {
		t.Error("dnf 原生撤销应当可自动执行")
	}
}

// Real-machine dpkg 1.21 conffile record shape (checked with cat -A):
// leading space + "<path> <md5>[ obsolete| remove-on-upgrade]". md5 is the checksum in the .deb;
// when the file is not in the .deb it is the literal newconffile.
const (
	conffileMD5Nginx   = "89269e1298235f1b12b4c16e4065ad0d"
	conffileMD5Default = "ee35a240758f374832e809ae0ea4883a"
)

// Real-machine sample: Debian 13 / apt 3.0.4 installing nginx, shape of /var/log/apt/history.log
// (same shape as the hello entry in debian13-historylog.txt). apt 3.0.4's
// `apt history-list` exits 100, so the log is the only usable anchor.
const aptLogNginx = `
Start-Date: 2026-11-14  11:28:45
Commandline: apt-get install -y nginx
Install: nginx:amd64 (1.24.0-1)
End-Date: 2026-11-14  11:28:45
`

func aptLogHandle(logText, pkg string) string {
	for _, e := range exec.ParseAptHistoryLog(logText) {
		for _, p := range e.Packages {
			if p == pkg {
				return "apt-log:" + strconv.FormatInt(e.StartDate.Unix(), 10) + ":" + pkg
			}
		}
	}
	panic("sample log has no entry for " + pkg)
}

var aptNginxHandle = aptLogHandle(aptLogNginx, "nginx")

func withAptLog(t *testing.T, text string) {
	t.Helper()
	entries := exec.ParseAptHistoryLog(text)
	prev := readAptHistoryLog
	t.Cleanup(func() { readAptHistoryLog = prev })
	readAptHistoryLog = func() ([]exec.AptLogEntry, error) { return entries, nil }
}

func withAptLogError(t *testing.T, err error) {
	t.Helper()
	prev := readAptHistoryLog
	t.Cleanup(func() { readAptHistoryLog = prev })
	readAptHistoryLog = func() ([]exec.AptLogEntry, error) { return nil, err }
}

// aptFallbackFake fakes an old apt host (no native undo) with nginx installed.
//
// dpkg-query -L output **includes directories** (/. , /etc, /usr...), the real-machine shape, which is why
// ownership checks must not allow directory prefixes.
func aptFallbackFake() *fakeCommands {
	fc := newFakeCommands()
	fc.out["apt-get --version"] = "apt 3.0.4 (amd64)\n"
	fc.out["dpkg-query -L nginx"] = strings.Join([]string{
		"/.",
		"/etc",
		"/etc/nginx",
		"/etc/nginx/nginx.conf",
		"/etc/nginx/sites-available",
		"/etc/nginx/sites-available/default",
		"/usr",
		"/usr/sbin",
		"/usr/sbin/nginx",
	}, "\n") + "\n"
	fc.out["dpkg-query -W -f=${Conffiles}\\n nginx"] = strings.Join([]string{
		" /etc/nginx/nginx.conf " + conffileMD5Nginx,
		" /etc/nginx/sites-available/default " + conffileMD5Default + " obsolete",
	}, "\n") + "\n"
	return fc
}

// apt is too old (no native undo) -> degraded plan: remove -> delete residual conffiles -> manual check.
//
// The delete step is not "delete whatever": its paths come from dpkg conffile records and must appear in the
// listing declared by dpkg-query -L — the plan itself documents "why these paths are deletable".
func TestPlan_AptFallbackNeedsReview(t *testing.T) {
	fc := aptFallbackFake()
	withFakeCommands(t, fc)
	withAptLog(t, aptLogNginx)

	p, err := BuildPlan(context.Background(), aptNginxHandle, allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	// apt < 3.2 has no history subcommand: the degraded path must not call it (calling it would fail).
	for _, c := range fc.calls {
		if strings.Contains(c, "history-info") {
			t.Errorf("apt<3.2 的退化路径不该调 %q", c)
		}
	}
	if p.AutoOK {
		t.Error("apt 退化路径不该自动执行")
	}
	wantKinds := []StepKind{StepPackageRemove, StepFileDelete, StepManual}
	if len(p.Steps) != len(wantKinds) {
		t.Fatalf("steps = %d, want %d(卸载 → 删 conffiles → 人工核对):%+v",
			len(p.Steps), len(wantKinds), p.Steps)
	}
	for i, want := range wantKinds {
		if p.Steps[i].Kind != want {
			t.Fatalf("step %d Kind = %v, want %v", i, p.Steps[i].Kind, want)
		}
	}

	remove := p.Steps[0]
	if remove.Command != "apt-get remove -y nginx" {
		t.Errorf("remove.Command = %q, want %q", remove.Command, "apt-get remove -y nginx")
	}
	if !remove.HumanReview {
		t.Error("apt 退化路径必须人审")
	}

	// Only delete conffiles: apt-get remove already removed non-config files, leaving exactly these.
	del := p.Steps[1]
	wantPaths := []string{"/etc/nginx/nginx.conf", "/etc/nginx/sites-available/default"}
	if !slices.Equal(del.Paths, wantPaths) {
		t.Errorf("delete.Paths = %v, want %v", del.Paths, wantPaths)
	}
	if want := "rm -rf /etc/nginx/nginx.conf /etc/nginx/sites-available/default"; del.Command != want {
		t.Errorf("delete.Command = %q, want %q", del.Command, want)
	}
	if !del.HumanReview {
		t.Error("rm -rf 永远人审,没有例外")
	}
	// The plan must inline the full dpkg-declared listing, not just the deletion targets.
	for _, want := range []string{"/etc/nginx/nginx.conf", "/usr/sbin/nginx"} {
		if !slices.Contains(del.OwnedPaths, want) {
			t.Errorf("delete.OwnedPaths 缺 %q: %v", want, del.OwnedPaths)
		}
	}

	// postinst/preinst side effects are not in the dpkg listing and can only be shown to a human.
	manual := p.Steps[2]
	if manual.Command != "" {
		t.Errorf("MANUAL 步不该带命令, got %q", manual.Command)
	}
	if !manual.HumanReview {
		t.Error("MANUAL 步必须人审")
	}
	if !strings.Contains(manual.Rationale, "postinst") || !strings.Contains(manual.Rationale, "无法证明") {
		t.Errorf("MANUAL 说明 = %q, want 点明 postinst 副作用无法证明", manual.Rationale)
	}
}

// Every step in the plan must pass execution-time validation: both sides use the same dpkg listing.
func TestPlan_AptFallbackStepsPassValidation(t *testing.T) {
	withFakeCommands(t, aptFallbackFake())
	withAptLog(t, aptLogNginx)

	p, err := BuildPlan(context.Background(), aptNginxHandle, allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	for i, s := range p.Steps {
		if err := ValidateStep(s); err != nil {
			t.Fatalf("ValidateStep(step %d %v) = %v, want nil", i, s.Kind, err)
		}
	}
}

// dpkg writes special characters in listings as \ddd (octal): parsing must decode them, otherwise deletion paths
// and ownership lists disagree.
func TestPlan_AptFallbackUnescapesConffiles(t *testing.T) {
	fc := aptFallbackFake()
	// \134 is backslash; it has no whitespace, so the rm argv shape can express it.
	fc.out["dpkg-query -W -f=${Conffiles}\\n nginx"] = " /etc/nginx/a\\134b.conf " + conffileMD5Nginx + "\n"
	fc.out["dpkg-query -L nginx"] = "/etc/nginx/a\\134b.conf\n"
	withFakeCommands(t, fc)
	withAptLog(t, aptLogNginx)

	p, err := BuildPlan(context.Background(), aptNginxHandle, allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(p.Steps) != 3 {
		t.Fatalf("steps = %d, want 3:%+v", len(p.Steps), p.Steps)
	}
	del := p.Steps[1]
	want := "/etc/nginx/a\\b.conf"
	if !slices.Equal(del.Paths, []string{want}) {
		t.Errorf("delete.Paths = %v, want [%q]", del.Paths, want)
	}
	if del.Command != "rm -rf "+want {
		t.Errorf("delete.Command = %q, want %q", del.Command, "rm -rf "+want)
	}
	if !slices.Contains(del.OwnedPaths, want) {
		t.Errorf("delete.OwnedPaths = %v, want 含还原后的 %q", del.OwnedPaths, want)
	}
}

// \040 is space: the path parses, but rm's argv shape cannot express whitespace
// (the whitelist requires no whitespace in paths). Leave this case to a human instead of forcing it into the delete step.
func TestPlan_AptFallbackSkipsUnsafeConffilePath(t *testing.T) {
	fc := aptFallbackFake()
	fc.out["dpkg-query -W -f=${Conffiles}\\n nginx"] = " /etc/nginx/a\\040b.conf " + conffileMD5Nginx + "\n"
	fc.out["dpkg-query -L nginx"] = "/etc/nginx/a\\040b.conf\n"
	withFakeCommands(t, fc)
	withAptLog(t, aptLogNginx)

	p, err := BuildPlan(context.Background(), aptNginxHandle, allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	wantKinds := []StepKind{StepPackageRemove, StepManual}
	if len(p.Steps) != len(wantKinds) {
		t.Fatalf("steps = %d, want %d(没有可安全删除的 conffile):%+v", len(p.Steps), len(wantKinds), p.Steps)
	}
	for i, want := range wantKinds {
		if p.Steps[i].Kind != want {
			t.Fatalf("step %d Kind = %v, want %v", i, p.Steps[i].Kind, want)
		}
	}
	if !strings.Contains(p.Steps[1].Rationale, "/etc/nginx/a b.conf") {
		t.Errorf("MANUAL 说明 = %q, want 点名没能自动删除的路径", p.Steps[1].Rationale)
	}
}

// Empty conffiles is normal (a package with no config files): remove only, no delete step.
func TestPlan_AptFallbackEmptyConffiles(t *testing.T) {
	fc := aptFallbackFake()
	fc.out["dpkg-query -W -f=${Conffiles}\\n nginx"] = "\n"
	withFakeCommands(t, fc)
	withAptLog(t, aptLogNginx)

	p, err := BuildPlan(context.Background(), aptNginxHandle, allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(p.Steps) != 2 {
		t.Fatalf("steps = %d, want 2(卸载 + 人工核对):%+v", len(p.Steps), p.Steps)
	}
	for _, s := range p.Steps {
		if s.Kind == StepFileDelete {
			t.Fatalf("没有 conffiles 时不该生成删除步: %+v", s)
		}
	}
}

// conffile record not in dpkg-query -L listing -> do not delete, name it for a human.
func TestPlan_AptFallbackSkipsConffileMissingFromFileList(t *testing.T) {
	fc := aptFallbackFake()
	fc.out["dpkg-query -W -f=${Conffiles}\\n nginx"] =
		" /etc/nginx/ghost.conf " + conffileMD5Nginx + "\n"
	fc.out["dpkg-query -L nginx"] = "/etc/nginx\n/usr/sbin/nginx\n"
	withFakeCommands(t, fc)
	withAptLog(t, aptLogNginx)

	p, err := BuildPlan(context.Background(), aptNginxHandle, allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(p.Steps) != 2 {
		t.Fatalf("steps = %d, want 2(两份 dpkg 记录对不上时不出删除步):%+v", len(p.Steps), p.Steps)
	}
	if !strings.Contains(p.Steps[1].Rationale, "/etc/nginx/ghost.conf") {
		t.Errorf("MANUAL 说明 = %q, want 点名没被证明的路径", p.Steps[1].Rationale)
	}
}

// Missing package-manager facts -> plan-generation failure, no partial plan.
func TestPlan_AptFallbackFailsWhenDpkgQueryFails(t *testing.T) {
	for _, key := range []string{
		"dpkg-query -L nginx",
		"dpkg-query -W -f=${Conffiles}\\n nginx",
	} {
		t.Run(key, func(t *testing.T) {
			fc := aptFallbackFake()
			fc.err[key] = errors.New("exit status 1")
			withFakeCommands(t, fc)
			withAptLog(t, aptLogNginx)

			p, err := BuildPlan(context.Background(), aptNginxHandle, allowAll{})
			if err == nil {
				t.Fatalf("BuildPlan(%q 失败) = nil error, want fail-closed", key)
			}
			if len(p.Steps) != 0 {
				t.Fatalf("失败时返回了半截计划: %+v", p.Steps)
			}
		})
	}
}

// A conffile record not matching dpkg's shape must not be handled by guessing: a wrong guess would put
// someone else's file into the deletion targets.
func TestPlan_AptFallbackRejectsMalformedConffiles(t *testing.T) {
	for _, line := range []string{
		" /etc/nginx/a.conf\n",                                     // path only, missing md5
		" /etc/nginx/a.conf " + conffileMD5Nginx + " bogus\n",      // unknown status word
		" /etc/nginx/a.conf " + conffileMD5Nginx + " obsolete x\n", // four fields
	} {
		t.Run(strings.TrimSpace(line), func(t *testing.T) {
			fc := aptFallbackFake()
			fc.out["dpkg-query -W -f=${Conffiles}\\n nginx"] = line
			withFakeCommands(t, fc)
			withAptLog(t, aptLogNginx)

			if _, err := BuildPlan(context.Background(), aptNginxHandle, allowAll{}); err == nil {
				t.Fatalf("BuildPlan 对无法解析的 conffile 行 %q 返回 nil error, want fail-closed", line)
			}
		})
	}
}

// Sample copied verbatim from ubuntu2604.txt (Ubuntu 26.04 / apt 3.2.1)
// /var/log/apt/history.log and `apt history-info 87`: both Start times match,
// which is what permits native undo by log sequence number.
const ubuntuAptLog = `
Start-Date: 2026-11-06  10:28:29
Commandline: apt-get --yes -oDebug::pkgDepCache::AutoInstall=yes --no-install-recommends --force-yes upgrade
Upgrade: apt:amd64 (3.2.0 -> 3.2.1ubuntu0.1)
Upgrade: base-files:amd64 (14ubuntu6 -> 14ubuntu6.3)
End-Date: 2026-11-06  10:28:36
`

const ubuntuAptHistoryInfo = `Transaction ID: 0
Start time: 2026-11-06  10:28:29
End time: 2026-11-06  10:28:36
Command line: apt-get --yes -oDebug::pkgDepCache::AutoInstall=yes --no-install-recommends --force-yes upgrade
Packages changed:
    Upgrade apt:amd64 (3.2.0 -> 3.2.1ubuntu0.1)
    Upgrade base-files:amd64 (14ubuntu6 -> 14ubuntu6.3)
`

// apt >= 3.2 and history-info Start time matches the log -> single-step native undo, automatic
// execution. The sequence number is the 0-based position in the log.
func TestPlan_AptNativeUndoCrossChecked(t *testing.T) {
	fc := newFakeCommands()
	fc.out["apt-get --version"] = "apt 3.2.1 (amd64)\n"
	fc.out["apt history-info 0"] = ubuntuAptHistoryInfo
	withFakeCommands(t, fc)
	withAptLog(t, ubuntuAptLog)

	p, err := BuildPlan(context.Background(), aptLogHandle(ubuntuAptLog, "apt"), allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if !p.AutoOK {
		t.Error("apt≥3.2 且交叉核对通过时应可自动执行")
	}
	if len(p.Steps) != 1 || p.Steps[0].Kind != StepNativeUndo {
		t.Fatalf("steps = %+v, want 单步 NATIVE_UNDO", p.Steps)
	}
	if want := "apt history-undo 0"; p.Steps[0].Command != want {
		t.Errorf("Command = %q, want %q", p.Steps[0].Command, want)
	}
	if p.Steps[0].HumanReview {
		t.Error("原生撤销不该要人审")
	}
}

// The sequence number must be the position in the log, not blindly 0: target entry is third -> history-undo 2.
func TestPlan_AptNativeUndoUsesLogPosition(t *testing.T) {
	log := `
Start-Date: 2026-11-06  10:20:00
Commandline: apt-get install -y aaa
Install: aaa:amd64 (1.0)
End-Date: 2026-11-06  10:20:01

Start-Date: 2026-11-06  10:22:00
Commandline: apt-get install -y bbb
Install: bbb:amd64 (1.0)
End-Date: 2026-11-06  10:22:01
` + ubuntuAptLog

	fc := newFakeCommands()
	fc.out["apt-get --version"] = "apt 3.2.1 (amd64)\n"
	fc.out["apt history-info 2"] = ubuntuAptHistoryInfo
	withFakeCommands(t, fc)
	withAptLog(t, log)

	p, err := BuildPlan(context.Background(), aptLogHandle(log, "apt"), allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(p.Steps) != 1 || p.Steps[0].Command != "apt history-undo 2" {
		t.Fatalf("steps = %+v, want [apt history-undo 2]", p.Steps)
	}
}

// Cross-check mismatch (history-info describes another transaction) -> never gamble on the sequence number; fall back to degraded plan.
func TestPlan_AptNativeUndoCrossCheckMismatchFallsBack(t *testing.T) {
	fc := newFakeCommands()
	fc.out["apt-get --version"] = "apt 3.2.1 (amd64)\n"
	fc.out["apt history-info 0"] = strings.Replace(ubuntuAptHistoryInfo,
		"Start time: 2026-11-06  10:28:29", "Start time: 2026-11-06  10:27:29", 1)
	fc.out["dpkg-query -L apt"] = "/.\n/usr/bin\n"
	fc.out["dpkg-query -W -f=${Conffiles}\\n apt"] = "\n"
	withFakeCommands(t, fc)
	withAptLog(t, ubuntuAptLog)

	p, err := BuildPlan(context.Background(), aptLogHandle(ubuntuAptLog, "apt"), allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if p.AutoOK {
		t.Error("核对不一致时必须退回退化计划(人审)")
	}
	if len(p.Steps) == 0 || p.Steps[0].Command != "apt-get remove -y apt" {
		t.Fatalf("steps = %+v, want 以 apt-get remove -y apt 开头", p.Steps)
	}
	for _, s := range p.Steps {
		if s.Kind == StepNativeUndo {
			t.Fatalf("核对不一致时不该出现原生撤销步: %+v", s)
		}
	}
}

// history-info failure is also "cannot verify" -> fall back to degraded plan, no guessing.
func TestPlan_AptNativeUndoHistoryInfoErrorFallsBack(t *testing.T) {
	fc := newFakeCommands()
	fc.out["apt-get --version"] = "apt 3.2.1 (amd64)\n"
	fc.err["apt history-info 0"] = errors.New("exit status 100")
	fc.out["dpkg-query -L apt"] = "/.\n/usr/bin\n"
	fc.out["dpkg-query -W -f=${Conffiles}\\n apt"] = "\n"
	withFakeCommands(t, fc)
	withAptLog(t, ubuntuAptLog)

	p, err := BuildPlan(context.Background(), aptLogHandle(ubuntuAptLog, "apt"), allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if p.AutoOK {
		t.Error("history-info 失败时必须退回退化计划(人审)")
	}
}

// Start-Date referenced by the handle is no longer in the log (rotation / different machine) -> plan fails, no guessing.
func TestPlan_AptLogEntryMissing(t *testing.T) {
	fc := aptFallbackFake()
	withFakeCommands(t, fc)
	withAptLog(t, aptLogNginx)

	start := exec.ParseAptHistoryLog(aptLogNginx)[0].StartDate.Unix() + 1
	_, err := BuildPlan(context.Background(), "apt-log:"+strconv.FormatInt(start, 10)+":nginx", allowAll{})
	if !errors.Is(err, ErrPlanUnsupported) {
		t.Fatalf("got %v, want ErrPlanUnsupported", err)
	}
}

// Handle's package name is not in that entry's change set -> plan fails: when handle and log disagree,
// removing by the handle's name would delete the wrong thing.
func TestPlan_AptLogPackageNotInEntry(t *testing.T) {
	fc := aptFallbackFake()
	withFakeCommands(t, fc)
	withAptLog(t, aptLogNginx)

	start := exec.ParseAptHistoryLog(aptLogNginx)[0].StartDate.Unix()
	_, err := BuildPlan(context.Background(), "apt-log:"+strconv.FormatInt(start, 10)+":hello", allowAll{})
	if !errors.Is(err, ErrPlanUnsupported) {
		t.Fatalf("got %v, want ErrPlanUnsupported", err)
	}
	for _, c := range fc.calls {
		if strings.Contains(c, "dpkg-query") {
			t.Errorf("句柄与日志对不上时不该查 dpkg: %q", c)
		}
	}
}

// Log unreadable -> fail closed (without a log nothing can be proven).
func TestPlan_AptLogUnreadable(t *testing.T) {
	withFakeCommands(t, newFakeCommands())
	withAptLogError(t, errors.New("no such file"))

	_, err := BuildPlan(context.Background(), "apt-log:1763119725:nginx", allowAll{})
	if !errors.Is(err, ErrPlanUnsupported) {
		t.Fatalf("got %v, want ErrPlanUnsupported", err)
	}
}

// Malformed handle -> plan fails and no partial plan is produced.
func TestPlan_AptLogMalformedHandle(t *testing.T) {
	for _, id := range []string{
		"apt-log:notanumber:nginx",
		"apt-log:1763119725",
		"apt-log:1763119725:",
		"apt-log:1763119725:../nginx",
		"apt-log:1763119725:-evil",
	} {
		t.Run(id, func(t *testing.T) {
			withFakeCommands(t, newFakeCommands())
			withAptLog(t, aptLogNginx)

			p, err := BuildPlan(context.Background(), id, allowAll{})
			if !errors.Is(err, ErrPlanUnsupported) {
				t.Fatalf("got %v, want ErrPlanUnsupported", err)
			}
			if len(p.Steps) != 0 {
				t.Fatalf("失败时返回了半截计划: %+v", p.Steps)
			}
		})
	}
}

// Each dpkg Conffiles line is " <path> <md5|newconffile> [obsolete|remove-on-upgrade]":
// neither leading whitespace nor md5 is part of the path.
func TestParseConffiles_RealDpkgShape(t *testing.T) {
	out := strings.Join([]string{
		" /etc/a.conf " + conffileMD5Nginx,
		" /etc/b.conf " + conffileMD5Nginx + " obsolete",
		" /etc/c.conf " + conffileMD5Nginx + " remove-on-upgrade",
		" /etc/d.conf newconffile",
	}, "\n") + "\n"

	got, err := parseConffiles(out)
	if err != nil {
		t.Fatalf("parseConffiles: %v", err)
	}
	want := []string{"/etc/a.conf", "/etc/b.conf", "/etc/c.conf", "/etc/d.conf"}
	if !slices.Equal(got, want) {
		t.Errorf("parseConffiles = %v, want %v", got, want)
	}
}

// The second field must be 32 lowercase hex digits or newconffile; the third can only be one of the two status words.
func TestParseConffiles_RejectsMalformedLines(t *testing.T) {
	for name, line := range map[string]string{
		"只有路径":     " /etc/a.conf",
		"第二段不是校验和": " /etc/a.conf notamd5",
		"大写 md5":   " /etc/a.conf 89269E1298235F1B12B4C16E4065AD0D",
		"短 md5":    " /etc/a.conf 89269e12",
		"未知状态词":    " /etc/a.conf " + conffileMD5Nginx + " bogus",
		"四段":       " /etc/a.conf " + conffileMD5Nginx + " obsolete extra",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseConffiles(line + "\n"); err == nil {
				t.Fatalf("parseConffiles(%q) = nil error, want fail-closed", line)
			}
		})
	}
}

// service handle -> reverse verbs (restore to pre-apply state).
func TestPlan_ServiceReverseVerb(t *testing.T) {
	withFakeCommands(t, newFakeCommands())

	handle := "service-state:" + base64.RawURLEncoding.EncodeToString([]byte(
		`{"unit":"nginx.service","active_state":"inactive","unit_file_state":"disabled","sub_state":"dead"}`))
	p, err := BuildPlan(context.Background(), handle, allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	var cmds []string
	for _, s := range p.Steps {
		cmds = append(cmds, s.Command)
	}
	joined := strings.Join(cmds, " | ")
	if !strings.Contains(joined, "systemctl stop nginx.service") {
		t.Errorf("steps = %v, want 含 systemctl stop nginx.service", cmds)
	}
	if !strings.Contains(joined, "systemctl disable nginx.service") {
		t.Errorf("steps = %v, want 含 systemctl disable nginx.service", cmds)
	}
	for _, s := range p.Steps {
		if s.Kind != StepManual && s.HumanReview {
			t.Errorf("step %q 不该要人审:反向动词不销毁数据", s.Command)
		}
	}
}

// Prior state active/enabled -> reverse verbs start/enable.
func TestPlan_ServiceReverseVerbActive(t *testing.T) {
	withFakeCommands(t, newFakeCommands())

	handle := "service-state:" + base64.RawURLEncoding.EncodeToString([]byte(
		`{"unit":"nginx.service","active_state":"active","unit_file_state":"enabled","sub_state":"running"}`))
	p, err := BuildPlan(context.Background(), handle, allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	var cmds []string
	for _, s := range p.Steps {
		cmds = append(cmds, s.Command)
	}
	joined := strings.Join(cmds, " | ")
	if !strings.Contains(joined, "systemctl start nginx.service") {
		t.Errorf("steps = %v, want 含 systemctl start nginx.service", cmds)
	}
	if !strings.Contains(joined, "systemctl enable nginx.service") {
		t.Errorf("steps = %v, want 含 systemctl enable nginx.service", cmds)
	}
}

// Unrecognized handle -> reject (fail closed, no guessing).
func TestPlan_RejectsUnknownHandle(t *testing.T) {
	withFakeCommands(t, newFakeCommands())

	for _, h := range []string{"", "bogus:1", "dnf-history:abc"} {
		if _, err := BuildPlan(context.Background(), h, allowAll{}); err == nil {
			t.Errorf("BuildPlan(%q) = nil error, want error", h)
		}
	}
}

// Command outside whitelist -> plan generation fails (fail closed).
func TestPlan_RejectsDisallowedCommand(t *testing.T) {
	withFakeCommands(t, newFakeCommands())

	if _, err := BuildPlan(context.Background(), "dnf-history:42", denyAll{}); err == nil {
		t.Fatal("BuildPlan with a denying allowlist = nil error, want error")
	}
}

// Plan hash must be stable and depend only on plan contents.
func TestPlan_HashIsStable(t *testing.T) {
	withFakeCommands(t, newFakeCommands())

	p1, err := BuildPlan(context.Background(), "dnf-history:42", allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	p2, err := BuildPlan(context.Background(), "dnf-history:42", allowAll{})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if p1.Hash() != p2.Hash() {
		t.Errorf("hash 不稳定: %q vs %q", p1.Hash(), p2.Hash())
	}
	if p1.Hash() == "" {
		t.Error("hash 不能为空")
	}

	p2.Steps[0].Command = "dnf history undo 43"
	if p1.Hash() == p2.Hash() {
		t.Error("命令变了哈希必须跟着变")
	}
}
