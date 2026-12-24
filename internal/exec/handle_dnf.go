package exec

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-sdk/pkgquery"
)

// dnf half of the handle capture: read the dnf history and turn the
// transaction that changed the package into a rollback handle.
//
// Invariant: the captured id must belong to a transaction that mentions the
// package and started after the apply began; an id from any other
// transaction is a wrong rollback anchor.

// dnfTextCandidates is the maximum number of `dnf history info` lookups: this apply's transaction must be
// among the most recent entries, and looking further back only risks "rolling back the wrong transaction".
const dnfTextCandidates = 5

// captureDnfHandle finds the dnf transaction id corresponding to this apply.
//
// The anchor comes from the text UI (`history list` + `history info`) on every dnf version:
// `dnf history --json` is rejected by dnf4 (4.14 / 4.20, exit 2 usage error) and by dnf5
// (5.2.17 / 5.2.18 / 5.4.6 — fedora:41 / fedora:42 / fedora:latest, 2026-12-21:
// `Unknown argument "--json" for command "history"`), so a JSON-first stage would never fire
// anywhere. dnf5's per-command history JSON (`history list --json`) exists only on newer dnf5
// (between 5.2.18 and 5.4.6 — not on Fedora 41/42) and carries a different schema
// (start_time / description / packages as objects), so one text parser for both versions is the
// only shape that can stay correct.
//
// If no match, return an empty handle + nil: no anchor is not an error, but never "pick one at random"
// — rolling back the wrong transaction is worse than no rollback.
func captureDnfHandle(ctx context.Context, pkg string, since time.Time) (string, error) {
	out, err := runCmd(ctx, "dnf", "history", "list")
	if err != nil {
		return "", fmt.Errorf("exec: dnf history list failed: %v", err)
	}
	ids := dnfHistoryIDs(out)
	if len(ids) == 0 {
		return "", fmt.Errorf("exec: dnf history list has no transaction id")
	}
	if len(ids) > dnfTextCandidates {
		ids = ids[:dnfTextCandidates]
	}
	for _, id := range ids {
		text, err := runCmd(ctx, "dnf", "history", "info", strconv.FormatInt(id, 10))
		if err != nil {
			continue
		}
		e, ok := parseDnfHistoryInfo(text)
		if !ok || !e.mentions(pkg) {
			continue
		}
		// Time window: 5s slack for second-granularity timestamps.
		if !e.Begin.IsZero() && !since.IsZero() && e.Begin.Unix() < since.Unix()-5 {
			continue
		}
		return handleDnfHistory + strconv.FormatInt(id, 10), nil
	}
	return "", fmt.Errorf("exec: dnf history has no transaction for package %q", pkg)
}

// dnfHistoryIDs extracts transaction ids from the `dnf history list` table, sorted descending.
//
// The first column is id; remaining columns are command line/time/action; headers and separators are non-numeric in the first column and skipped naturally.
func dnfHistoryIDs(out string) []int64 {
	seen := make(map[int64]struct{})
	var ids []int64
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		id, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || id < 0 {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] > ids[j] })
	return ids
}

// dnfTextEntry holds the fields rollback needs from `dnf history info` (text).
type dnfTextEntry struct {
	Begin       time.Time
	CommandLine string
	Packages    []string
}

// dnf history info has multiple spaces between keys and colons, and values may contain spaces: match loosely.
//
// The command line lives under "Command Line" on dnf4 and under "Description" on dnf5
// (5.4.6.0, fedora:latest, 2026-12-21); "Command Line" wins when both keys appear.
var (
	reDnfBeginTime   = regexp.MustCompile(`^\s*Begin time\s*:\s*(.+?)\s*$`)
	reDnfCommandLine = regexp.MustCompile(`^\s*Command Line\s*:\s*(.*)$`)
	reDnfDescription = regexp.MustCompile(`^\s*Description\s*:\s*(.*)$`)
)

// dnfTimeLayouts are the Begin time layouts: dnf4 prints "Tue Oct 27 10:52:29 2026",
// dnf5 prints "2026-11-01 06:47:42".
var dnfTimeLayouts = []string{
	"Mon Jan _2 15:04:05 2006",
	"2006-01-02 15:04:05",
}

// parseDnfTime parses a dnf Begin time in the host's local zone.
//
// dnf prints local time; parsing as UTC would shift the time window by the zone offset.
func parseDnfTime(v string) (time.Time, error) {
	var err error
	for _, layout := range dnfTimeLayouts {
		var t time.Time
		t, err = time.ParseInLocation(layout, v, time.Local)
		if err == nil {
			return t, nil
		}
	}
	return time.Time{}, err
}

// parseDnfHistoryInfo parses `dnf history info <id>` text output.
//
// The second return value reports whether Begin time parsed: an unparseable time cannot be an anchor.
// Each line in the Packages Altered section is "<action> <nevra> <repo>"; package names are stripped from nevra.
func parseDnfHistoryInfo(out string) (dnfTextEntry, bool) {
	var e dnfTextEntry
	haveBegin := false
	inPackages := false
	for _, line := range strings.Split(out, "\n") {
		if m := reDnfBeginTime.FindStringSubmatch(line); m != nil {
			t, err := parseDnfTime(m[1])
			if err != nil {
				return dnfTextEntry{}, false
			}
			e.Begin, haveBegin = t, true
			continue
		}
		if m := reDnfCommandLine.FindStringSubmatch(line); m != nil {
			if v := strings.TrimSpace(m[1]); v != "" {
				e.CommandLine = v
			}
			continue
		}
		// dnf5 has no "Command Line" key: the same value is printed under "Description".
		if e.CommandLine == "" {
			if m := reDnfDescription.FindStringSubmatch(line); m != nil {
				e.CommandLine = strings.TrimSpace(m[1])
				continue
			}
		}
		trimmed := strings.TrimSpace(line)
		// dnf4 prints "Packages Altered:", dnf5 prints "Packages altered:".
		if strings.EqualFold(trimmed, "Packages Altered:") {
			inPackages = true
			continue
		}
		if !inPackages {
			continue
		}
		// End of section: a non-indented key (e.g. Scriptlet output).
		if trimmed != "" && line[0] != ' ' && line[0] != '\t' {
			inPackages = false
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		// dnf5 prints a column-header row inside the section ("Action Package ... Reason Repository");
		// "Package" is a column name, not a package name.
		if fields[0] == "Action" {
			continue
		}
		if name := dnfNevraName(fields[1]); name != "" {
			e.Packages = append(e.Packages, name)
		}
	}
	return e, haveBegin
}

// mentions reports whether this transaction touched pkg: either the command line or package list mentioning it counts.
func (e dnfTextEntry) mentions(pkg string) bool {
	if pkg == "" {
		return true
	}
	if e.CommandLine != "" && strings.Contains(e.CommandLine, pkg) {
		return true
	}
	for _, n := range e.Packages {
		if n == pkg {
			return true
		}
	}
	return false
}

// dnfNevraName extracts the package name from NEVRA ("acl-2.4.0-1.el9_8.x86_64").
//
// The package name itself can contain '-' ("python3-dnf-plugins-core"), so strip from the right: remove
// .arch, then release and version, leaving the name. Epoch has two positions
// ("1:foo-..." and "foo-1:..."), both must be stripped so it does not enter the package name. If no valid
// name remains, return empty (skip this line, no guessing).
func dnfNevraName(nevra string) string {
	s := strings.TrimSpace(nevra)
	if i := strings.LastIndex(s, "."); i >= 0 {
		s = s[:i] // .arch
	}
	// "foo-1:1.0-1.el40": epoch is between name and version, and the name is already before it.
	if i := strings.Index(s, ":"); i > 0 && !isDigits(s[:i]) {
		dash := strings.LastIndex(s[:i], "-")
		if dash > 0 && isDigits(s[dash+1:i]) {
			return validDnfName(s[:dash])
		}
	}
	if i := strings.Index(s, ":"); i > 0 && isDigits(s[:i]) {
		s = s[i+1:] // "1:foo-1.0-1.el9"
	}
	for range 2 {
		i := strings.LastIndex(s, "-")
		if i < 0 {
			return ""
		}
		s = s[:i]
	}
	return validDnfName(s)
}

// validDnfName only allows names the package manager recognizes; if stripping went wrong, treat the line as unparsable.
func validDnfName(s string) string {
	if s == "" || !pkgquery.IsValidPackageName(s) {
		return ""
	}
	return s
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
