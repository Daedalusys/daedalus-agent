package exec

import (
	"context"
	"encoding/json"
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

// dnfHistoryEntry is one transaction in dnf history --json.
//
// Packages uses RawMessage: dnf's packages field varies by version as a string array or
// an object array, and fixing one shape would make the whole history parse fail.
type dnfHistoryEntry struct {
	ID             int64           `json:"id"`
	CommandLine    string          `json:"command_line"`
	Packages       json.RawMessage `json:"packages"`
	TransBeginTime int64           `json:"trans_begin_time"`
}

// captureDnfHandle finds the dnf transaction id corresponding to this apply.
//
// If no match, return an empty handle + nil: no anchor is not an error, but never "pick one at random"
// — rolling back the wrong transaction is worse than no rollback.
//
// dnf4 (Alma 9/10's 4.14 / 4.20) does not accept `--json`: that is dnf5, and on dnf4 it is an exit 2 usage
// error. So when JSON fails, fall back to the text UI instead of failing the whole path.
func captureDnfHandle(ctx context.Context, pkg string, since time.Time) (string, error) {
	out, err := runCmd(ctx, "dnf", "history", "--json")
	if err == nil {
		if entries, perr := parseDnfHistory(out); perr == nil {
			id, ok := matchDnfTransaction(entries, pkg, since)
			if !ok {
				return "", nil
			}
			return handleDnfHistory + strconv.FormatInt(id, 10), nil
		}
	}
	return captureDnfHandleText(ctx, pkg, since)
}

// dnfTextCandidates is the maximum number of `dnf history info` lookups: this apply's transaction must be
// among the most recent entries, and looking further back only risks "rolling back the wrong transaction".
const dnfTextCandidates = 5

// captureDnfHandleText gets the transaction id through dnf4's text UI.
//
// `dnf history list` gives only id and truncated command line; package lists require asking `history info`;
// skip any candidate whose time cannot be parsed (no guessing), and only error when none match — being unable to get
// an anchor from either path makes APPLY record the error and return an empty handle.
func captureDnfHandleText(ctx context.Context, pkg string, since time.Time) (string, error) {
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
		// Same time-window semantics as the JSON path: 5s slack for second-granularity timestamps.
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
var (
	reDnfBeginTime   = regexp.MustCompile(`^\s*Begin time\s*:\s*(.+?)\s*$`)
	reDnfCommandLine = regexp.MustCompile(`^\s*Command Line\s*:\s*(.*)$`)
)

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
			// dnf prints host local time; parsing as UTC would shift the time window by seconds.
			t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", m[1], time.Local)
			if err != nil {
				return dnfTextEntry{}, false
			}
			e.Begin, haveBegin = t, true
			continue
		}
		if m := reDnfCommandLine.FindStringSubmatch(line); m != nil {
			e.CommandLine = strings.TrimSpace(m[1])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "Packages Altered:" {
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

// parseDnfHistory parses dnf history --json.
//
// There are two outer shapes: a top-level array, or an object with a history field. Both are accepted.
func parseDnfHistory(out string) ([]dnfHistoryEntry, error) {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return nil, fmt.Errorf("exec: dnf history returned empty output")
	}
	var arr []dnfHistoryEntry
	if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
		return arr, nil
	}
	var doc struct {
		History []dnfHistoryEntry `json:"history"`
	}
	if err := json.Unmarshal([]byte(trimmed), &doc); err == nil {
		return doc.History, nil
	}
	return nil, fmt.Errorf("exec: cannot parse dnf history output")
}

// matchDnfTransaction selects the transaction for this apply: package name matches and not older than
// the apply start time window. Take the one with the largest id — a just-happened change is last in history.
func matchDnfTransaction(entries []dnfHistoryEntry, pkg string, since time.Time) (int64, bool) {
	var best int64
	found := false
	for _, e := range entries {
		if e.ID <= 0 {
			continue
		}
		if !entryMentionsPkg(e, pkg) {
			continue
		}
		// Time window: dnf transaction timestamps are second-granularity; leave 5s slack for rounding error.
		if e.TransBeginTime > 0 && !since.IsZero() && e.TransBeginTime < since.Unix()-5 {
			continue
		}
		if e.ID > best {
			best, found = e.ID, true
		}
	}
	return best, found
}

// entryMentionsPkg reports whether this transaction touched the target package.
//
// If a transaction has no package info at all, do **not** exclude it: missing info is not a mismatch, and the time window
// plus "take the newest" is the fallback; excluding incomplete transactions would miss real anchors.
func entryMentionsPkg(e dnfHistoryEntry, pkg string) bool {
	if pkg == "" {
		return true
	}
	if e.CommandLine != "" {
		return strings.Contains(e.CommandLine, pkg)
	}
	names := dnfEntryPackages(e.Packages)
	if len(names) == 0 {
		return true
	}
	for _, n := range names {
		if n == pkg {
			return true
		}
	}
	return false
}

// dnfEntryPackages extracts package names from the transaction (accepts string or object arrays).
func dnfEntryPackages(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var names []string
	if err := json.Unmarshal(raw, &names); err == nil {
		return names
	}
	var objs []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &objs); err == nil {
		for _, o := range objs {
			names = append(names, o.Name)
		}
	}
	return names
}
