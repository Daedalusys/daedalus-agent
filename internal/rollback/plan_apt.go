package rollback

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-agent/internal/exec"
)

// apt half of the rollback plan builder: turn an apt history id into the
// steps that undo it.
//
// Invariant: the delete step only ever names paths dpkg records as that
// package's conffiles; anything no dpkg file list can prove stays in the
// human_review_required MANUAL step instead of an executable step.

// readAptHistoryLog is the injection seam for reading the apt history log (production: exec.ReadAptHistoryLog).
var readAptHistoryLog = exec.ReadAptHistoryLog

// buildAptPlan builds a plan from an apt-log handle.
//
// The handle carries only Start-Date and the target package; plan time re-reads the log to locate the entry precisely: if it cannot be found, or the
// package is not in that entry's change set, fail closed — when unsure which change it was, do nothing.
func buildAptPlan(ctx context.Context, handle, id string, allower CommandAllower) (Plan, error) {
	startUnix, pkg, err := parseAptLogHandleID(id)
	if err != nil {
		return Plan{}, err
	}
	entries, err := readAptHistoryLog()
	if err != nil {
		return Plan{}, fmt.Errorf("%w: %v", ErrPlanUnsupported, err)
	}
	idx, entry, ok := findAptLogEntry(entries, startUnix)
	if !ok {
		return Plan{}, fmt.Errorf("%w: apt history log has no entry starting at %d", ErrPlanUnsupported, startUnix)
	}
	if !aptLogEntryHasPackage(entry, pkg) {
		return Plan{}, fmt.Errorf("%w: apt history entry at %d does not touch package %q", ErrPlanUnsupported, startUnix, pkg)
	}
	native, err := aptSupportsUndo()
	if err != nil {
		return Plan{}, err
	}
	// The sequence number is valid only when "log position == apt history number" (not always after logrotate),
	// so it must be cross-checked against history-info's Start time; on mismatch, fall back to the degraded
	// plan — using the wrong number would undo another transaction.
	if native && aptEntryMatchesHistoryInfo(entry, idx) {
		undoID := strconv.Itoa(idx)
		cmd := aptUndoCommand(undoID)
		if err := allowCommand(allower, cmd); err != nil {
			return Plan{}, err
		}
		return Plan{
			Handle: handle,
			Steps: []Step{{
				Kind:      StepNativeUndo,
				Command:   cmd,
				Rationale: "apt 原生撤销历史条目 " + undoID + ";失败即冲突,不重试",
				Handle:    handle,
			}},
			AutoOK: true,
		}, nil
	}

	return buildAptDegradedPlan(handle, pkg, allower)
}

// buildAptDegradedPlan is the degraded plan for old apt: remove -> delete residual conffiles -> manual check.
//
// Why two steps instead of purge directly: purge is one destructive action inside the package manager, and human review cannot see
// which paths it would delete. After splitting into remove + rm conffiles, deletion targets are listed one by one in the plan,
// and every one is provable by dpkg's file manifest.
func buildAptDegradedPlan(handle, pkg string, allower CommandAllower) (Plan, error) {
	// The two read-only queries are all the evidence for "why delete": the package's declared file listing + the paths dpkg records as
	// config files. If either query fails, the whole plan fails — a plan with half the evidence
	// would make a human approve steps that "look complete".
	owned, err := dpkgOwnedPaths(pkg)
	if err != nil {
		return Plan{}, fmt.Errorf("%w: %v", ErrPlanUnsupported, err)
	}
	conffiles, err := dpkgConffiles(pkg)
	if err != nil {
		return Plan{}, fmt.Errorf("%w: %v", ErrPlanUnsupported, err)
	}

	removeCmd := "apt-get remove -y " + pkg
	if err := allowCommand(allower, removeCmd); err != nil {
		return Plan{}, err
	}
	steps := []Step{{
		Kind:        StepPackageRemove,
		Command:     removeCmd,
		Rationale:   "宿主 apt 不支持原生 undo:卸载 " + pkg + " 以撤销本次安装。注意:不会还原被它替换的旧版本",
		HumanReview: true,
		Handle:      handle,
	}}

	// Only delete conffiles: apt-get remove already removes non-config files, leaving exactly these;
	// deleting anything else would delete things dpkg never declared it owns.
	deletable, unprovable := provableDeletePaths(conffiles, owned)
	if len(deletable) > 0 {
		rmCmd := "rm -rf " + strings.Join(deletable, " ")
		if err := allowCommand(allower, rmCmd); err != nil {
			return Plan{}, err
		}
		steps = append(steps, Step{
			Kind:        StepFileDelete,
			Command:     rmCmd,
			Rationale:   "删除 " + pkg + " 的残留配置文件:apt-get remove 保留 dpkg 记为 conffile 的路径,回滚要把它们一起删干净",
			HumanReview: true,
			Handle:      handle,
			Paths:       deletable,
			OwnedPaths:  owned,
		})
	}

	manual := "人工核对 " + pkg + " 的残留副作用:postinst/preinst 可能建过用户、组、服务或生成过文件,这些不在 dpkg 的文件清单里,无法证明,仍需人工核对"
	if len(unprovable) > 0 {
		manual += ";另有 " + strconv.Itoa(len(unprovable)) + " 个配置文件路径无法证明归属或无法用 argv 安全表达,未自动删除: " + strings.Join(unprovable, ", ")
	}
	steps = append(steps, Step{
		Kind:        StepManual,
		Rationale:   manual,
		HumanReview: true,
		Handle:      handle,
	})

	return Plan{Handle: handle, Steps: steps}, nil
}

// dpkgOwnedPaths queries dpkg for the full path listing the package **declares it owns**.
//
// This is the only source of proof for "why delete": -L lists the package's own file manifest, not "paths that
// happen to exist on disk". Error if unavailable; never use an empty list to pretend "the package has no files".
func dpkgOwnedPaths(pkg string) ([]string, error) {
	out, err := runCommandOutput("dpkg-query", "-L", pkg)
	if err != nil {
		return nil, fmt.Errorf("dpkg-query -L %s: %w", pkg, err)
	}
	return parsePathList(string(out)), nil
}

// dpkgConffiles queries paths dpkg records as config files (conffiles).
func dpkgConffiles(pkg string) ([]string, error) {
	out, err := runCommandOutput("dpkg-query", "-W", "-f=${Conffiles}\\n", pkg)
	if err != nil {
		return nil, fmt.Errorf("dpkg-query -W conffiles %s: %w", pkg, err)
	}
	return parseConffiles(string(out))
}

func parsePathList(out string) []string {
	var paths []string
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		paths = append(paths, unescapeDpkgPath(t))
	}
	return paths
}

// parseConffiles parses dpkg's ${Conffiles} output.
//
// The real-machine shape (dpkg 1.21, checked with cat -A) is:
//
//	<path> <md5|newconffile> [obsolete|remove-on-upgrade]
//
// Leading whitespace is the control-file continuation format; the second field is the md5 in the .deb (the literal
// newconffile when the file is not in the .deb), and the third field is dpkg's bookkeeping status. Treating the md5 as a status word,
// or recognizing only the two old status words, would make the whole plan fail on real hosts (that is what the first version did).
//
// dpkg already escapes whitespace and other special characters in paths as \ddd, so splitting on whitespace is safe.
// Any line that does not match this shape is an error: taking a prefix as a path for rm could delete another package's file.
func parseConffiles(out string) ([]string, error) {
	var paths []string
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) < 2 || len(fields) > 3 {
			return nil, fmt.Errorf("%w: conffile line %q is not <path> <md5> [flag]", ErrPlanUnsupported, t)
		}
		if !isConffileChecksum(fields[1]) {
			return nil, fmt.Errorf("%w: conffile line %q has no md5sum", ErrPlanUnsupported, t)
		}
		if len(fields) == 3 && !isConffileStatus(fields[2]) {
			return nil, fmt.Errorf("%w: conffile line %q has an unknown flag", ErrPlanUnsupported, t)
		}
		if p := unescapeDpkgPath(fields[0]); p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// isConffileChecksum reports whether the second field is dpkg's recorded checksum: 32 lowercase hex digits,
// or "newconffile" (the file is not in the .deb, generated by maintainer scripts).
func isConffileChecksum(s string) bool {
	if s == "newconffile" {
		return true
	}
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isConffileStatus(s string) bool {
	return s == "obsolete" || s == "remove-on-upgrade"
}

// unescapeDpkgPath decodes \ddd (three octal digits) escapes in dpkg listings.
//
// dpkg uses this encoding for whitespace, backslashes, etc. in line listings (\040 is space, \134 is backslash);
// without decoding, delete paths and ownership lists each carry escapes and never match, so the whitelist and ownership
// check both misjudge.
func unescapeDpkgPath(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+3 < len(s) &&
			isOctDigit(s[i+1]) && isOctDigit(s[i+2]) && isOctDigit(s[i+3]) {
			v := int(s[i+1]-'0')*64 + int(s[i+2]-'0')*8 + int(s[i+3]-'0')
			if v <= 0xFF {
				b.WriteByte(byte(v))
				i += 4
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func isOctDigit(c byte) bool { return c >= '0' && c <= '7' }

// provableDeletePaths selects paths from conffiles whose ownership is provable and that can be safely written into rm argv.
//
// There is only one ownership criterion: the path must be **exactly equal** to a dpkg-recorded conffile entry and appear exactly
// in the dpkg-query -L listing — two dpkg records cross-checking each other. No prefix matching, and no directories: dpkg-query -L
// already lists directories like /etc and /usr, and allowing a directory prefix would turn "clean up by package" into "clean up by arbitrary directory".
//
// Rejected paths go into the second return value: they cannot be deleted automatically, but humans must see them rather than
// leaving them silently on disk pretending they were deleted.
func provableDeletePaths(conffiles, owned []string) (deletable, skipped []string) {
	ownedSet := make(map[string]struct{}, len(owned))
	for _, o := range owned {
		ownedSet[o] = struct{}{}
	}
	seen := make(map[string]struct{}, len(conffiles))
	for _, p := range conffiles {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		if _, ok := ownedSet[p]; !ok {
			skipped = append(skipped, p)
			continue
		}
		// The rm whitelist accepts only absolute paths with no whitespace: paths it cannot express must not be forced in,
		// or the whole delete step would be rejected by the whitelist.
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\n") {
			skipped = append(skipped, p)
			continue
		}
		deletable = append(deletable, p)
	}
	return deletable, skipped
}

// aptUndoCommand is the native undo command shape for apt >= 3.2.
//
// Collected in one function: apt subcommand names vary by version; after real-machine verification only this changes, and
// plan generation and the command whitelist need not change.
func aptUndoCommand(id string) string {
	return "apt history-undo " + id
}

// aptSupportsUndo reports whether the host's apt includes history undo (>= 3.2).
//
// If undetectable, error rather than "treat as old version and take the degraded path": the degraded path removes packages, and guessing the wrong
// direction costs more than rejecting one rollback.
func aptSupportsUndo() (bool, error) {
	out, err := runCommandOutput("apt-get", "--version")
	if err != nil {
		return false, fmt.Errorf("rollback: apt-get --version: %w", err)
	}
	major, minor, ok := parseAptVersion(string(out))
	if !ok {
		return false, fmt.Errorf("%w: cannot parse apt version from %q", ErrPlanUnsupported, firstNonEmptyLine(string(out)))
	}
	return major > 3 || (major == 3 && minor >= 2), nil
}

// parseAptLogHandleID splits an apt-log handle id: <start-unix>:<pkg>.
func parseAptLogHandleID(id string) (int64, string, error) {
	rawStart, pkg, ok := strings.Cut(id, ":")
	if !ok {
		return 0, "", fmt.Errorf("%w: apt log handle %q is not <start-unix>:<pkg>", ErrPlanUnsupported, id)
	}
	start, err := strconv.ParseInt(rawStart, 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("%w: apt log start %q is not a unix time", ErrPlanUnsupported, rawStart)
	}
	if err := validatePackageName(pkg); err != nil {
		return 0, "", err
	}
	return start, pkg, nil
}

// findAptLogEntry locates the log entry by exact Start-Date and returns its 0-based position
// in the log (apt >= 3.2's history-info number is that position).
//
// Use Start-Date rather than sequence number: logrotate shifts sequence numbers, Start-Date does not.
func findAptLogEntry(entries []exec.AptLogEntry, startUnix int64) (int, exec.AptLogEntry, bool) {
	for i, e := range entries {
		if e.StartDate.Unix() == startUnix {
			return i, e, true
		}
	}
	return 0, exec.AptLogEntry{}, false
}

func aptLogEntryHasPackage(e exec.AptLogEntry, pkg string) bool {
	for _, p := range e.Packages {
		if p == pkg {
			return true
		}
	}
	return false
}

// aptEntryMatchesHistoryInfo cross-checks the log index against apt's own history-info.
//
// The second return value comes from history-info's "Start time": only when it exactly matches the log entry's
// Start-Date can we confirm "log position idx" is "transaction idx".
func aptEntryMatchesHistoryInfo(entry exec.AptLogEntry, idx int) bool {
	out, err := runCommandOutput("apt", "history-info", strconv.Itoa(idx))
	if err != nil {
		return false
	}
	start, ok := aptHistoryInfoStart(string(out))
	return ok && start.Equal(entry.StartDate)
}

func aptHistoryInfoStart(out string) (time.Time, bool) {
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Start time:")
		if !ok {
			continue
		}
		t, err := exec.ParseAptLogTime(rest)
		if err != nil {
			return time.Time{}, false
		}
		return t, true
	}
	return time.Time{}, false
}

// aptHistoryPackage gets which package this change touched from the handle.
//
// Re-verify the package name from the log entry: the handle's pkg must actually appear in that entry's change set, otherwise
// the handle and log disagree (old machine / renumbered after rotation), and it must not be used for removal — "guessing a package"
// would delete the wrong thing.
func aptHistoryPackage(id string) (string, error) {
	startUnix, pkg, err := parseAptLogHandleID(id)
	if err != nil {
		return "", err
	}
	entries, err := readAptHistoryLog()
	if err != nil {
		return "", fmt.Errorf("rollback: read apt history log: %w", err)
	}
	_, entry, ok := findAptLogEntry(entries, startUnix)
	if !ok {
		return "", fmt.Errorf("%w: apt history log has no entry starting at %d", ErrPlanUnsupported, startUnix)
	}
	if !aptLogEntryHasPackage(entry, pkg) {
		return "", fmt.Errorf("%w: apt history entry at %d does not touch package %q", ErrPlanUnsupported, startUnix, pkg)
	}
	return pkg, nil
}

func parseAptVersion(out string) (major, minor int, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		for _, f := range strings.Fields(line) {
			parts := strings.SplitN(f, ".", 3)
			if len(parts) < 2 {
				continue
			}
			maj, err1 := strconv.Atoi(parts[0])
			min, err2 := strconv.Atoi(parts[1])
			if err1 == nil && err2 == nil {
				return maj, min, true
			}
		}
	}
	return 0, 0, false
}
