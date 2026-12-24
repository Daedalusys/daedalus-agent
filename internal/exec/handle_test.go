package exec

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

// dnf install must leave a persistently referenceable rollback handle: the control plane only stores this string and starts
// rollback from it later. The id in the handle must be **this** transaction, not another transaction for the same package.
//
// The fake answers the text UI (`history list` + `history info`), the only anchor source: every dnf
// version rejects `history --json` (dnf4 4.14 / 4.20, dnf5 5.2.17 / 5.2.18 / 5.4.6 — measured
// 2026-12-21). Begin time is stamped with the test start so it falls inside the apply window.
func TestPackage_HandleAfterDnfInstall(t *testing.T) {
	begin := time.Now().Truncate(time.Second)
	h := &fakeHost{
		manager:   "dnf",
		installed: map[string]bool{},
		replies: map[string]fakeReply{
			"dnf history list": {out: "ID Command line                            Date and time       Action(s) Altered\n" +
				" 42 dnf install -y nginx                    " + begin.Format("2006-01-02 15:04:05") + "                 1\n"},
			"dnf history info 42": {out: "Transaction ID : 42\n" +
				"Begin time     : " + begin.Format("Mon Jan _2 15:04:05 2006") + "\n" +
				"Command Line   : install -y nginx\n" +
				"Packages Altered:\n" +
				"    Install nginx-1.24.0-1.el9.x86_64                                  @appstream\n"},
		},
	}
	withFakeHost(t, h)

	handle, err := ApplyWithHandle(context.Background(), pkgIntent(`{"desired_state":"present"}`, "nginx"))
	if err != nil {
		t.Fatalf("ApplyWithHandle: unexpected err: %v", err)
	}
	if want := handleDnfHistory + "42"; handle != want {
		t.Fatalf("handle = %q, want %q", handle, want)
	}
}

// apt likewise: the handle anchors the Start-Date of this transaction in /var/log/apt/history.log.
//
// Do not anchor a history sequence number: before apt 3.2 there is no history subcommand (so no sequence number), and log
// sequence numbers shift under logrotate, so a stored old handle would point to another transaction.
func TestPackage_HandleAfterAptInstall(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	h := &fakeHost{
		manager:   "apt",
		installed: map[string]bool{},
		aptLog: aptLogBlock(start,
			"apt-get install -y nginx",
			"Install: nginx:amd64 (1.24.0-1)"),
	}
	withFakeHost(t, h)

	handle, err := ApplyWithHandle(context.Background(), pkgIntent(`{"desired_state":"present"}`, "nginx"))
	if err != nil {
		t.Fatalf("ApplyWithHandle: unexpected err: %v", err)
	}
	want := handleAptLog + strconv.FormatInt(start.Unix(), 10) + ":nginx"
	if handle != want {
		t.Fatalf("handle = %q, want %q", handle, want)
	}
}

// The apt log exists but this apply's package is outside the window (typical: an old transaction of the same package):
// prefer an empty handle over treating another transaction as this rollback anchor.
func TestPackage_HandleAfterAptInstallSkipsOldTransaction(t *testing.T) {
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	h := &fakeHost{
		manager:   "apt",
		installed: map[string]bool{},
		aptLog: aptLogBlock(old,
			"apt-get install -y nginx",
			"Install: nginx:amd64 (1.24.0-1)"),
	}
	withFakeHost(t, h)

	handle, err := ApplyWithHandle(context.Background(), pkgIntent(`{"desired_state":"present"}`, "nginx"))
	if err != nil {
		t.Fatalf("ApplyWithHandle: unexpected err: %v", err)
	}
	if handle != "" {
		t.Fatalf("handle = %q, want empty: 旧事务不是本次 apply 的锚点", handle)
	}
}

// aptLogBlock builds one history.log entry. Date and time are separated by two spaces, matching
// apt's real format.
func aptLogBlock(start time.Time, cmdline, action string) string {
	ts := start.Format("2006-01-02  15:04:05")
	return "\nStart-Date: " + ts + "\n" +
		"Commandline: " + cmdline + "\n" +
		action + "\n" +
		"End-Date: " + ts + "\n"
}

// A no-op apply must not give a handle: a handle would make the control plane later "roll back" a change that never happened
// (for example, stopping nginx that was already running).
func TestPackage_HandleEmptyWhenNoChange(t *testing.T) {
	h := &fakeHost{manager: "dnf", installed: map[string]bool{"nginx": true}}
	withFakeHost(t, h)

	handle, err := ApplyWithHandle(context.Background(), pkgIntent(`{"desired_state":"present"}`, "nginx"))
	if err != nil {
		t.Fatalf("ApplyWithHandle: unexpected err: %v", err)
	}
	if handle != "" {
		t.Fatalf("handle = %q, want empty: 本次 apply 没有改动宿主", handle)
	}
}

// Handle capture failure may only leave the handle empty; it must never report an already-landed apply as failed
// (otherwise the control plane retries an already-effective change).
func TestPackage_HandleCaptureFailureStillSucceeds(t *testing.T) {
	h := &fakeHost{manager: "dnf", installed: map[string]bool{}}
	h.historyOut = "error: cannot read history"
	h.historyErr = errors.New("exit status 1")
	withFakeHost(t, h)

	handle, err := ApplyWithHandle(context.Background(), pkgIntent(`{"desired_state":"present"}`, "nginx"))
	if err != nil {
		t.Fatalf("apply 结局被句柄捕获失败改写了: %v", err)
	}
	if handle != "" {
		t.Fatalf("handle = %q, want empty", handle)
	}
}

// The service handle must carry the state **before** apply: state read after apply is the changed
// result, and computing reverse verbs from it would just spin in place.
func TestService_HandleCapturesPreState(t *testing.T) {
	const unit = "nginx.service"
	h := newFakeSystemd(unit) // ActiveState=inactive / UnitFileState=disabled
	withFakeSystemd(t, h)

	handle, err := ApplyWithHandle(context.Background(), svcIntent("started", unit))
	if err != nil {
		t.Fatalf("ApplyWithHandle: unexpected err: %v", err)
	}
	if !strings.HasPrefix(handle, handleService) {
		t.Fatalf("handle = %q, want prefix %q", handle, handleService)
	}
	st, err := DecodeServiceState(strings.TrimPrefix(handle, handleService))
	if err != nil {
		t.Fatalf("DecodeServiceState: %v", err)
	}
	if st.Unit != unit {
		t.Errorf("Unit = %q, want %q", st.Unit, unit)
	}
	if st.ActiveState != "inactive" {
		t.Errorf("ActiveState = %q, want inactive (apply 前的状态)", st.ActiveState)
	}
	if st.UnitFileState != "disabled" {
		t.Errorf("UnitFileState = %q, want disabled", st.UnitFileState)
	}
}

// A no-op service must not give a handle (same reason as package: rollback would stop a service we did not start).
func TestService_HandleEmptyWhenNoChange(t *testing.T) {
	const unit = "nginx.service"
	h := newFakeSystemd(unit)
	h.active[unit] = "active"
	withFakeSystemd(t, h)

	handle, err := ApplyWithHandle(context.Background(), svcIntent("started", unit))
	if err != nil {
		t.Fatalf("ApplyWithHandle: unexpected err: %v", err)
	}
	if handle != "" {
		t.Fatalf("handle = %q, want empty", handle)
	}
}

// file rollback still uses the built-in copy backend and emits no handle.
func TestHandle_FileKindHasNoHandle(t *testing.T) {
	target := filepath.Join(t.TempDir(), "app.conf")
	intent := &agentv1.ApplyIntentRequest{
		IntentId: "i-file",
		Kind:     kindFile,
		Target:   target,
		SpecJson: `{"content":"hello"}`,
	}
	handle, err := ApplyWithHandle(context.Background(), intent)
	if err != nil {
		t.Fatalf("ApplyWithHandle: unexpected err: %v", err)
	}
	if handle != "" {
		t.Fatalf("handle = %q, want empty for kind=file", handle)
	}
}

// Handle prefixes are a contract between the control plane and the agent: known prefixes must split out an id, and unknown ones
// always error (fail closed, no guessing).
func TestHandle_DecodeKnownAndUnknown(t *testing.T) {
	kind, id, err := decodeHandle(handleDnfHistory + "42")
	if err != nil {
		t.Fatalf("decodeHandle: %v", err)
	}
	if kind != "dnf-history" || id != "42" {
		t.Fatalf("decodeHandle = (%q,%q), want (dnf-history,42)", kind, id)
	}
	kind, id, err = decodeHandle(handleAptLog + "1763119725:hello")
	if err != nil {
		t.Fatalf("decodeHandle: %v", err)
	}
	if kind != "apt-log" || id != "1763119725:hello" {
		t.Fatalf("decodeHandle = (%q,%q), want (apt-log,1763119725:hello)", kind, id)
	}
	if _, _, err := decodeHandle("bogus:1"); err == nil {
		t.Fatal("decodeHandle(bogus) = nil error, want error")
	}
}

// Sample copied verbatim from Debian 13 / apt 3.0.4 after a real hello install,
// /var/log/apt/history.log (`apt history-list` exits 100 on that version, so the log is
// the only usable anchor).
const debian13HelloLog = `
Start-Date: 2026-11-14  11:28:45
Commandline: apt-get install -y -qq --no-install-recommends hello
Install: hello:amd64 (2.10-5)
End-Date: 2026-11-14  11:28:45
`

func mustAptTime(t *testing.T, v string) time.Time {
	t.Helper()
	tm, err := ParseAptLogTime(v)
	if err != nil {
		t.Fatalf("ParseAptLogTime(%q): %v", v, err)
	}
	return tm
}

// apt log entry shape: Start-Date / Commandline / action line / End-Date. Package names must strip
// :arch; trailing (version, automatic) is a comma inside parentheses and must not split packages.
func TestParseAptHistoryLog_Debian13Shape(t *testing.T) {
	entries := ParseAptHistoryLog(debian13HelloLog)
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	e := entries[0]
	if want := mustAptTime(t, "2026-11-14  11:28:45"); !e.StartDate.Equal(want) {
		t.Errorf("StartDate = %v, want %v", e.StartDate, want)
	}
	if e.CommandLine != "apt-get install -y -qq --no-install-recommends hello" {
		t.Errorf("CommandLine = %q", e.CommandLine)
	}
	if len(e.Packages) != 1 || e.Packages[0] != "hello" {
		t.Errorf("Packages = %v, want [hello]", e.Packages)
	}
}

// Multiple packages on one line, long-line continuation (continuation starts with whitespace), and the in-parentheses ", automatic" are not package
// separators.
func TestParseAptHistoryLog_MultiPackageAndContinuation(t *testing.T) {
	const log = `
Start-Date: 2026-11-14  11:28:45
Commandline: apt-get install -y aaa bbb ccc ddd
Install: aaa:amd64 (1.0), bbb:amd64 (2.0), ccc:amd64
 (3.0), ddd:amd64 (4.0, automatic)
End-Date: 2026-11-14  11:28:46

Start-Date: 2026-11-14  11:30:00
Commandline: apt-get remove -y bbb
Remove: bbb:amd64 (2.0)
End-Date: 2026-11-14  11:30:01
`
	entries := ParseAptHistoryLog(log)
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	want := []string{"aaa", "bbb", "ccc", "ddd"}
	if strings.Join(entries[0].Packages, ",") != strings.Join(want, ",") {
		t.Errorf("Packages = %v, want %v", entries[0].Packages, want)
	}
	if len(entries[1].Packages) != 1 || entries[1].Packages[0] != "bbb" {
		t.Errorf("second entry Packages = %v, want [bbb]", entries[1].Packages)
	}
}

// Unparsable tokens / lines are skipped, no guessing: empty package names and action lines missing versions must not become package names.
func TestParseAptHistoryLog_SkipsUnparseablePieces(t *testing.T) {
	const log = `
Start-Date: 2026-11-14  11:28:45
Commandline: apt-get install -y good other
Install: good:amd64 (1.0), :amd64 (2.0), -bad:amd64 (3.0)
Upgrade: other:amd64 (1.0 -> 1.1)
Requested-By: root (1000)
End-Date: 2026-11-14  11:28:45
`
	entries := ParseAptHistoryLog(log)
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	want := []string{"good", "other"}
	if strings.Join(entries[0].Packages, ",") != strings.Join(want, ",") {
		t.Errorf("Packages = %v, want %v", entries[0].Packages, want)
	}
}

// A block without a parseable Start-Date is not an anchor: better no entry than a garbage time as anchor.
func TestParseAptHistoryLog_SkipsEntriesWithoutStartDate(t *testing.T) {
	const log = `
Start-Date: not-a-time
Commandline: apt-get install -y nginx
Install: nginx:amd64 (1.0)
End-Date: also-not-a-time
`
	if entries := ParseAptHistoryLog(log); len(entries) != 0 {
		t.Fatalf("entries = %v, want none", entries)
	}
}

// Capture window semantics: Start-Date no earlier than since-5s (5s slack for second rounding); when both match,
// take the last one in the log (the most recent is last).
func TestCaptureAptHandle_TimeWindowAndLatest(t *testing.T) {
	const log = `
Start-Date: 2026-11-14  11:20:00
Commandline: apt-get install -y hello
Install: hello:amd64 (2.10-5)
End-Date: 2026-11-14  11:20:01

Start-Date: 2026-11-14  11:28:45
Commandline: apt-get install -y hello
Install: hello:amd64 (2.10-5)
End-Date: 2026-11-14  11:28:46
`
	early := mustAptTime(t, "2026-11-14  11:20:00")
	late := mustAptTime(t, "2026-11-14  11:28:45")

	cases := []struct {
		name  string
		since time.Time
		want  string
	}{
		{"窗口内取最后一条", early.Add(-time.Second), handleAptLog + strconv.FormatInt(late.Unix(), 10) + ":hello"},
		{"边界 since-5s 仍算命中", late.Add(5 * time.Second), handleAptLog + strconv.FormatInt(late.Unix(), 10) + ":hello"},
		{"两条都太早", late.Add(6 * time.Second), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withFakeHost(t, &fakeHost{manager: "apt", aptLog: log})
			got, err := captureAptHandle(context.Background(), "hello", tc.since)
			if err != nil {
				t.Fatalf("captureAptHandle: %v", err)
			}
			if got != tc.want {
				t.Fatalf("handle = %q, want %q", got, tc.want)
			}
		})
	}
}

// Missing / unreadable log is not an error (same semantics as dnf): empty handle, and the control plane treats it as
// "no rollback anchor".
func TestCaptureAptHandle_MissingLogIsNotAnError(t *testing.T) {
	withFakeHost(t, &fakeHost{manager: "apt", aptLogErr: errors.New("no such file")})

	got, err := captureAptHandle(context.Background(), "hello", time.Unix(0, 0))
	if err != nil {
		t.Fatalf("captureAptHandle: %v", err)
	}
	if got != "" {
		t.Fatalf("handle = %q, want empty", got)
	}
}

// Samples copied verbatim from AlmaLinux 9 / dnf 4.14's `dnf history list` and
// `dnf history info 1` (`dnf history --json` exits 2 on that version).
const (
	alma9HistoryList = `ID     | Command line             | Date and time    | Action(s)      | Altered
-------------------------------------------------------------------------------
     2 | reinstall -y --installro | 2026-10-27 10:52 | R              |    2   
     1 | install -y --installroot | 2026-10-27 10:52 | Install        |  158 EE
`
	alma9HistoryInfo1 = `Transaction ID : 1
Begin time     : Tue Oct 27 10:52:29 2026
Begin rpmdb    : a868cd6381e65568d08c840aaffe0f8e59e7274c937345831503caf8a4ec388a
End time       : Tue Oct 27 10:52:44 2026 (15 seconds)
Command Line   : install -y --installroot /mnt/sys-root --releasever 9 --setopt install_weak_deps=false --nodocs almalinux-release bash binutils
Persistence    : Persist
Packages Altered:
    Install acl-2.4.0-1.el9_8.x86_64                                   @baseos
    Install bash-5.1.8-6.el9_1.x86_64                                  @baseos
`
	alma9HistoryInfo2 = `Transaction ID : 2
Begin time     : Tue Oct 27 10:52:35 2026
Command Line   : reinstall -y --installroot /mnt/sys-root almalinux-release
Packages Altered:
    Reinstall almalinux-release-9.8-1.el9.x86_64                       @baseos
`
)

// Samples copied from fedora:latest / dnf5 5.4.6.0 (2026-12-21): the list table has no pipe
// separators, the command line moved to the "Description" key, the timestamp is
// "2006-01-02 15:04:05", the package section header is "Packages altered:" and it carries a
// column-header row. The transaction-1 sample is trimmed (the real one lists 149 packages).
const (
	dnf5HistoryList = `ID Command line                            Date and time       Action(s) Altered
 2 dnf5 --config /kiwi_dnf5.config -y --di 2026-11-01 06:47:42                 1
 1 dnf5 --config /builddir/result/image/bu 2026-11-01 06:47:33               149
`
	dnf5HistoryInfo1 = `Transaction ID : 1
Begin time     : 2026-11-01 06:47:33
Begin rpmdb    : e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
End time       : 2026-11-01 06:47:42
End rpmdb      : 5096f4857c60e08631e6afd4ff8cfaca3b9bc683a1255449d18a907c130dff37
User           : 0 Super User <root>
Status         : Ok
Releasever     : 45
Description    : dnf5 --config /builddir/result/image/build/image-root/kiwi_dnf5.config -y --disable-plugin=priorities,versionlock --installroot /builddir/result/image/build/image-root --releasever=45 install bash bzip2 coreutils dnf5 dnf5-plugins fedora-release-container filesystem gawk glibc-minimal-langpack gzip rootfiles rpm shadow-utils sudo systemd-standalone-sysusers systemd-standalone-tmpfiles tar tzdata util-linux-core vim-minimal xz zstd
Comment        : 
Packages altered:
  Action  Package                                             Reason     Repository
  Install bash-0:5.3.15-2.fc45.x86_64                         User       f18332a422324da9b45596b39ceaf28a
  Install bzip2-0:1.0.8-24.fc45.x86_64                        User       f18332a422324da9b45596b39ceaf28a
`
	dnf5HistoryInfo2 = `Transaction ID : 2
Begin time     : 2026-11-01 06:47:42
Begin rpmdb    : f9135062cf3548cf045c6e8c0dd61362771be35a5597d65e0f8a8285637a86ba
End time       : 2026-11-01 06:47:42
End rpmdb      : 52ec5286770397773430494a1c357089d5166bb8789ef6ea06b2d8537418089c
User           : 0 Super User <root>
Status         : Ok
Releasever     : 45
Description    : dnf5 --config /kiwi_dnf5.config -y --disable-plugin=priorities,versionlock --releasever=45 --setopt=clean_requirements_on_remove=true remove systemd-standalone-tmpfiles
Comment        : 
Packages altered:
  Action Package                                           Reason Repository
  Remove systemd-standalone-tmpfiles-0:262.1-1.fc45.x86_64 User   @System
`
)

func dnfTextFake() *fakeHost {
	return &fakeHost{
		manager:   "dnf",
		installed: map[string]bool{"bash": true},
		replies: map[string]fakeReply{
			"dnf history list":   {out: alma9HistoryList},
			"dnf history info 2": {out: alma9HistoryInfo2},
			"dnf history info 1": {out: alma9HistoryInfo1},
		},
	}
}

// The text UI is the only anchor source: `dnf history --json` is rejected by dnf4 (4.14 / 4.20)
// and by dnf5 (5.2.17 / 5.2.18 / 5.4.6 — fedora:41 / fedora:42 / fedora:latest, 2026-12-21), so
// the capture reads `history list` for candidate ids and `history info` for Begin time and package list.
func TestCaptureDnfHandle_TextPath(t *testing.T) {
	h := dnfTextFake()
	withFakeHost(t, h)

	got, err := captureDnfHandle(context.Background(), "bash", time.Unix(0, 0))
	if err != nil {
		t.Fatalf("captureDnfHandle: %v", err)
	}
	if want := handleDnfHistory + "1"; got != want {
		t.Fatalf("handle = %q, want %q", got, want)
	}
	// Start from the candidate with the largest id: the most recent change is last.
	var infoOrder []string
	for _, c := range h.calls {
		if len(c) >= 2 && c[0] == "dnf" && c[1] == "history" && len(c) >= 3 && c[2] == "info" {
			infoOrder = append(infoOrder, strings.Join(c, " "))
		}
	}
	if want := "dnf history info 2|dnf history info 1"; strings.Join(infoOrder, "|") != want {
		t.Fatalf("info 调用顺序 = %v, want %q", infoOrder, want)
	}
	// Asking for --json fails on every dnf version: it must never be issued.
	for _, c := range h.calls {
		if len(c) > 1 && c[1] == "--json" {
			t.Fatalf("capture issued %v, want no --json call", c)
		}
	}
}

// dnf5 (fedora:latest, 2026-12-21) prints the same transaction in a different shape: the id column
// is still the first field, but the command line lives under "Description", the timestamp is
// "2006-01-02 15:04:05" and the package section header is "Packages altered:".
func TestCaptureDnfHandle_Dnf5Shape(t *testing.T) {
	h := &fakeHost{
		manager:   "dnf",
		installed: map[string]bool{},
		replies: map[string]fakeReply{
			"dnf history list":   {out: dnf5HistoryList},
			"dnf history info 2": {out: dnf5HistoryInfo2},
			"dnf history info 1": {out: dnf5HistoryInfo1},
		},
	}
	withFakeHost(t, h)

	got, err := captureDnfHandle(context.Background(), "systemd-standalone-tmpfiles", time.Unix(0, 0))
	if err != nil {
		t.Fatalf("captureDnfHandle: %v", err)
	}
	if want := handleDnfHistory + "2"; got != want {
		t.Fatalf("handle = %q, want %q", got, want)
	}
}

// The dnf5 fields must be read from their own keys: Begin time from the "2006-01-02 15:04:05"
// layout, the command line from "Description", the package name from the nevra line — and the
// column-header row must not become a package named "Package".
func TestParseDnfHistoryInfo_Dnf5Shape(t *testing.T) {
	e, ok := parseDnfHistoryInfo(dnf5HistoryInfo2)
	if !ok {
		t.Fatal("parseDnfHistoryInfo: Begin time not parsed")
	}
	if want := time.Date(2026, 11, 1, 6, 47, 42, 0, time.Local); !e.Begin.Equal(want) {
		t.Errorf("Begin = %v, want %v", e.Begin, want)
	}
	if !strings.Contains(e.CommandLine, "remove systemd-standalone-tmpfiles") {
		t.Errorf("CommandLine = %q, want the dnf5 Description value", e.CommandLine)
	}
	if len(e.Packages) != 1 || e.Packages[0] != "systemd-standalone-tmpfiles" {
		t.Errorf("Packages = %v, want [systemd-standalone-tmpfiles]", e.Packages)
	}
}

// Begin time earlier than since-5s -> not this apply's transaction; when both candidates mismatch,
// fail closed with an error (do not return an empty handle pretending "no anchor").
func TestCaptureDnfHandle_TextBeginTimeTooOld(t *testing.T) {
	h := dnfTextFake()
	withFakeHost(t, h)

	begin := mustDnfTime(t, "Tue Oct 27 10:52:29 2026")
	if _, err := captureDnfHandle(context.Background(), "bash", begin.Add(6*time.Second)); err == nil {
		t.Fatal("captureDnfHandle = nil error, want fail-closed")
	}
}

// Package name absent from both command line and package list -> no match, error (do not use another transaction).
func TestCaptureDnfHandle_TextPackageMissing(t *testing.T) {
	h := dnfTextFake()
	withFakeHost(t, h)

	if _, err := captureDnfHandle(context.Background(), "nginx", time.Unix(0, 0)); err == nil {
		t.Fatal("captureDnfHandle = nil error, want fail-closed")
	}
}

func mustDnfTime(t *testing.T, v string) time.Time {
	t.Helper()
	tm, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", v, time.Local)
	if err != nil {
		t.Fatalf("parse dnf time %q: %v", v, err)
	}
	return tm
}

// Packages Altered lists NEVRA: the package name itself may contain '-', so strip arch /
// release / version from the right.
func TestDnfNevraName(t *testing.T) {
	cases := map[string]string{
		"acl-2.4.0-1.el9_8.x86_64":                    "acl",
		"python3-dnf-plugins-core-4.0.1-1.el9.noarch": "python3-dnf-plugins-core",
		"bash-5.1.8-6.el9_1.x86_64":                   "bash",
		"1:foo-1.0-1.el9.x86_64":                      "foo",
		"foo-1:1.0-1.el9.x86_64":                      "foo",
		"notanevra":                                   "",
		"too-short":                                   "",
		"-bad-1.0-1.x86_64":                           "",
	}
	for in, want := range cases {
		if got := dnfNevraName(in); got != want {
			t.Errorf("dnfNevraName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Host locale translates dnf/apt keys (measured on a local host: "Begin time" became a localized string),
// while handle parsing matches English literals — without fixing the C locale, the text fallback fails entirely on a non-English host.
// This pins the production runner's environment construction (inherited LC_ALL must be replaced: getenv
// returns the first match, and a duplicate would let the inherited value win).
func TestRunCmdProductionForcesCLocale(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")

	out, err := runCmdProduction(context.Background(), "sh", "-c", `printf %s "$LC_ALL"`)
	if err != nil {
		t.Fatalf("runCmdProduction: %v", err)
	}
	if out != "C" {
		t.Fatalf("LC_ALL = %q, want C", out)
	}
}
