package exec

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-sdk/pkgquery"
)

// apt half of the handle capture: read the apt history log and turn the
// transaction that changed the package into a rollback handle.
//
// Invariant: apt's id is its own log position, so it is resolved against the
// log entry's Start-Date and cross-checked before it is trusted as a
// rollback anchor.

// AptLogEntry is one transaction in /var/log/apt/history.log.
//
// Packages collects only package names from Install/Upgrade/Remove/Reinstall lines (with :arch stripped):
// those are the packages rollback must touch, while Start-Date is the invariant locating this transaction.
type AptLogEntry struct {
	StartDate   time.Time
	CommandLine string
	Packages    []string
}

// aptHistoryLogPath is the file where apt records transaction history. Before apt 3.2 there is no history
// subcommand, so this file is the only usable anchor source.
var aptHistoryLogPath = "/var/log/apt/history.log"

var readFile = os.ReadFile

// ReadAptHistoryLog reads and parses the host's apt history log.
func ReadAptHistoryLog() ([]AptLogEntry, error) {
	b, err := readFile(aptHistoryLogPath)
	if err != nil {
		return nil, fmt.Errorf("exec: read %s: %w", aptHistoryLogPath, err)
	}
	return ParseAptHistoryLog(string(b)), nil
}

// aptLogActions are the keys in the log that change packages; other keys (Commandline / Requested-By...) are not
// package lists, and guessing package names from them would delete the wrong thing.
var aptLogActions = []string{"Install:", "Upgrade:", "Remove:", "Reinstall:"}

// ParseAptHistoryLog splits history.log into transaction entries.
//
// The log is plain text blocks separated by blank lines; action lines inside a block can be very long and apt wraps them,
// with continuation lines starting with whitespace (join logical lines before splitting packages). The following are skipped without guessing:
//   - blocks with an unparseable Start-Date (without the invariant there is no anchor);
//   - unrecognized action lines / tokens whose package names are invalid.
func ParseAptHistoryLog(text string) []AptLogEntry {
	var entries []AptLogEntry
	var cur AptLogEntry
	started := false

	flush := func() {
		if started {
			entries = append(entries, cur)
		}
		cur, started = AptLogEntry{}, false
	}

	for _, line := range logicalAptLogLines(text) {
		switch {
		case strings.HasPrefix(line, "Start-Date:"):
			flush()
			t, err := ParseAptLogTime(strings.TrimPrefix(line, "Start-Date:"))
			if err != nil {
				continue // this block has no usable invariant
			}
			cur.StartDate, started = t, true
		case !started:
			continue
		case strings.HasPrefix(line, "Commandline:"):
			cur.CommandLine = strings.TrimSpace(strings.TrimPrefix(line, "Commandline:"))
		case strings.HasPrefix(line, "End-Date:"):
			flush()
		default:
			for _, action := range aptLogActions {
				if strings.HasPrefix(line, action) {
					cur.Packages = append(cur.Packages, aptLogPackages(strings.TrimPrefix(line, action))...)
					break
				}
			}
		}
	}
	flush()
	return entries
}

// logicalAptLogLines joins physical lines into logical lines: continuation lines start with whitespace and belong to the previous line.
func logicalAptLogLines(text string) []string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && len(lines) > 0 {
			lines[len(lines)-1] += " " + strings.TrimSpace(line)
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

// aptLogPackages extracts package names from an action line's value.
//
// The shape is "pkg:arch (version), pkg2:arch (version, automatic)": commas both separate packages
// and appear inside parentheses, so split only outside parentheses. Tokens that do not yield valid names are skipped.
func aptLogPackages(value string) []string {
	var names []string
	depth, start := 0, 0
	appendToken := func(tok string) {
		name := aptLogPackageName(tok)
		if name != "" {
			names = append(names, name)
		}
	}
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				appendToken(value[start:i])
				start = i + 1
			}
		}
	}
	appendToken(value[start:])
	return names
}

func aptLogPackageName(token string) string {
	token = strings.TrimSpace(token)
	if i := strings.IndexAny(token, ": \t("); i >= 0 {
		token = token[:i]
	}
	if token == "" || !pkgquery.IsValidPackageName(token) {
		return ""
	}
	return token
}

// ParseAptLogTime parses apt history time ("2026-11-06  10:28:29").
//
// Date and time are separated by two spaces; history.log and `apt history-info`'s "Start time"
// both use this format. The log records host local time, so parse in Local (otherwise the time window shifts).
func ParseAptLogTime(v string) (time.Time, error) {
	fields := strings.Fields(v)
	if len(fields) != 2 {
		return time.Time{}, fmt.Errorf("exec: cannot parse apt time %q", strings.TrimSpace(v))
	}
	return time.ParseInLocation("2006-01-02 15:04:05", fields[0]+" "+fields[1], time.Local)
}

// captureAptHandle finds the anchor left by this apply in the apt history log.
//
// Take the **last** entry that both satisfies "Start-Date is after this apply (leaving 5s rounding
// slack)" and "change set includes the target package". If the log is missing / no entry is found, return an empty handle +
// nil: no anchor is not an error, but never pick randomly.
func captureAptHandle(ctx context.Context, pkg string, since time.Time) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	entries, err := ReadAptHistoryLog()
	if err != nil {
		return "", nil
	}
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if !aptEntryHasPackage(e, pkg) {
			continue
		}
		if !since.IsZero() && e.StartDate.Before(since.Add(-5*time.Second)) {
			continue
		}
		return handleAptLog + strconv.FormatInt(e.StartDate.Unix(), 10) + ":" + pkg, nil
	}
	return "", nil
}

func aptEntryHasPackage(e AptLogEntry, pkg string) bool {
	for _, p := range e.Packages {
		if p == pkg {
			return true
		}
	}
	return false
}
