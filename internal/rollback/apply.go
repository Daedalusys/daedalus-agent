package rollback

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/Daedalusys/daedalus-sdk/pkgquery"

	"github.com/Daedalusys/daedalus-agent/internal/exec"
)

// Rejection reasons for the execution phase. Separate sentinels let the control plane present "needs human review" and "command itself not allowed"
// separately to reviewers.
var (
	// ErrRollbackInFlight means the same handle already has a rollback running.
	ErrRollbackInFlight = errors.New("rollback: another rollback is already running for this handle")
	// ErrDestructiveNeedsReview means a destructive step was not marked for human review.
	ErrDestructiveNeedsReview = errors.New("rollback: destructive step must be marked human-review")
	// ErrPathNotOwned means the step touches a path not owned by the host package.
	ErrPathNotOwned = errors.New("rollback: step touches a path the package does not own")
	// ErrOwnershipUnverifiable means this delete step cannot prove path ownership (the handle does not point to a
	// queryable package, or the package manager's manifest cannot find it). Without proof, do not delete.
	ErrOwnershipUnverifiable = errors.New("rollback: cannot prove the step's paths are package-owned")
	// ErrStepFailed means a step failed (already executed steps are not rolled back automatically).
	ErrStepFailed = errors.New("rollback: step failed")
)

// commandWhitelist is the production command whitelist: it only accepts command shapes from rollback syntax.
//
// The whitelist checks argv, not string prefixes: prefix matching would let a concatenated string like
// "dnf history undo 42; rm -rf /" through.
type commandWhitelist struct{}

// NewCommandAllower returns the production command whitelist. Plan generation and step execution use the same
// shape check — two separate copies would eventually drift.
func NewCommandAllower() CommandAllower { return commandWhitelist{} }

// defaultCommandAllower is the whitelist used by StepRunner during execution.
var defaultCommandAllower CommandAllower = commandWhitelist{}

func (commandWhitelist) Allow(cmd string) bool {
	argv := strings.Fields(cmd)
	if len(argv) == 0 {
		return false
	}
	switch argv[0] {
	case "dnf":
		// dnf history undo <id>
		return len(argv) == 4 && argv[1] == "history" && argv[2] == "undo" && isDecimal(argv[3])
	case "apt":
		// apt history-undo <id>
		return len(argv) == 3 && argv[1] == "history-undo" && isDecimal(argv[2])
	case "apt-get":
		// apt-get remove|purge -y <pkg>...
		if len(argv) < 3 || (argv[1] != "remove" && argv[1] != "purge") {
			return false
		}
		for _, a := range argv[2:] {
			if a == "-y" || a == "--yes" {
				continue
			}
			if strings.HasPrefix(a, "-") || !pkgquery.IsValidPackageName(a) {
				return false
			}
		}
		return true
	case "systemctl":
		if len(argv) != 3 || !exec.ValidUnitName(argv[2]) {
			return false
		}
		switch argv[1] {
		case "start", "stop", "enable", "disable":
			return true
		}
		return false
	case "rm":
		// Only accepts rm -rf <absolute path>...: relative paths resolve against the agent's CWD and are uncontrolled.
		if len(argv) < 3 || argv[1] != "-rf" {
			return false
		}
		for _, p := range argv[2:] {
			if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t") {
				return false
			}
		}
		return true
	}
	return false
}

func isDecimal(s string) bool {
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

// StepRunner executes a rollback plan.
//
// The zero value is usable; sync.Map must not be copied, so only *StepRunner is exposed.
type StepRunner struct {
	// inflight locks concurrency per handle: only one APPLY is allowed for a handle at a time.
	// A second is rejected directly (not queued) — queueing would make the control plane think both are in progress.
	inflight sync.Map
}

func NewStepRunner() *StepRunner { return &StepRunner{} }

// Run validates and executes steps: validate the whole plan first, then execute one by one; stop on failure.
//
// Why validate first: a plan containing an unmarked "rm -rf" must not run the first two steps and then
// be rejected — that would leave the host in a "half-rolled-back" state.
//
// MANUAL steps are not executed: they are checklist items for humans (residual config, postinst side effects); the agent
// does not do them on a human's behalf, nor pretend it did.
func (r *StepRunner) Run(ctx context.Context, steps []Step) error {
	if len(steps) == 0 {
		return fmt.Errorf("%w: empty plan", ErrPlanUnsupported)
	}
	handle := steps[0].Handle
	if handle == "" {
		return fmt.Errorf("%w: step carries no rollback handle", ErrPlanUnsupported)
	}
	for i, s := range steps {
		// A plan can belong to only one handle: mixing handles would defeat the concurrency lock.
		if s.Handle != handle {
			return fmt.Errorf("%w: step %d belongs to another handle", ErrPlanUnsupported, i)
		}
		if err := ValidateStep(s); err != nil {
			return fmt.Errorf("rollback: step %d: %w", i, err)
		}
	}

	if _, loaded := r.inflight.LoadOrStore(handle, struct{}{}); loaded {
		return fmt.Errorf("%w: %q", ErrRollbackInFlight, handle)
	}
	defer r.inflight.Delete(handle)

	for i, s := range steps {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("rollback: cancelled before step %d: %w", i, err)
		}
		if s.Kind == StepManual {
			continue
		}
		argv := strings.Fields(s.Command)
		if err := runCommand(argv[0], argv[1:]...); err != nil {
			return fmt.Errorf("%w: step %d (%s): %v", ErrStepFailed, i, s.Command, err)
		}
	}
	return nil
}

// ValidateStep checks whether a step can execute.
//
// It is exported because the RPC layer validates admin-edited steps during PLAN: whitelist, human-review
// marker, and path ownership must use the same checks as execution.
//
// Path ownership ignores s.OwnedPaths (it does not travel in APPLY requests): rm steps always re-query the package manager's
// file manifest by handle and reject if not found.
func ValidateStep(s Step) error {
	if s.Kind == StepManual {
		// MANUAL carries text only: a command would be a backdoor around the whitelist.
		if s.Command != "" {
			return fmt.Errorf("%w: manual step carries a command", ErrCommandNotAllowed)
		}
		if !s.HumanReview {
			return fmt.Errorf("%w: manual step must be marked human-review", ErrDestructiveNeedsReview)
		}
		return nil
	}
	if s.Command == "" {
		return fmt.Errorf("%w: executable step has no command", ErrCommandNotAllowed)
	}
	if !defaultCommandAllower.Allow(s.Command) {
		return fmt.Errorf("%w: %q", ErrCommandNotAllowed, s.Command)
	}

	argv := strings.Fields(s.Command)
	destructive := argv[0] == "rm" || (argv[0] == "apt-get" && len(argv) > 1 && argv[1] == "purge")
	if destructive && !s.HumanReview {
		return fmt.Errorf("%w: %q", ErrDestructiveNeedsReview, s.Command)
	}
	if argv[0] == "rm" {
		// rm is only for FILE_DELETE steps, and paths must be a subset of the package ownership list re-queried by handle:
		// the list does not travel on the wire, so the requester cannot declare "these paths are mine".
		if s.Kind != StepFileDelete {
			return fmt.Errorf("%w: rm step must be kind FILE_DELETE", ErrCommandNotAllowed)
		}
		if err := verifyStepOwnership(s); err != nil {
			return err
		}
	}
	return nil
}

// VerifyOwnership re-checks path ownership for all delete steps in the plan.
//
// Exported for the RPC layer to run before consuming a token: when the manifest is unavailable, an otherwise valid
// token should not be burned for nothing. The real execution check remains in ValidateStep (it re-queries every step;
// callers cannot bypass it).
func VerifyOwnership(steps []Step) error {
	for i, s := range steps {
		if err := verifyStepOwnership(s); err != nil {
			return fmt.Errorf("step %d: %w", i, err)
		}
	}
	return nil
}

// verifyStepOwnership re-queries the package's file records by handle to check paths an rm step will delete.
//
// The criterion is exact equality only: the target must be a dpkg-recorded conffile and appear exactly in
// the dpkg-query -L listing. No prefix matching — the listing includes directories like /etc, and prefix matching
// would treat /etc/passwd as package-owned.
//
// Why re-query: APPLY requests carry only kind/command/rationale/human-review marker; the ownership list does not
// travel on the wire (it is not in plan_hash). Proof at execution time must therefore come from the **package manager's own
// database** — the handle is a fact from the package manager, not a field the requester can edit.
func verifyStepOwnership(s Step) error {
	argv := strings.Fields(s.Command)
	if len(argv) < 3 || argv[0] != "rm" {
		// The whitelist rejects non-"rm -rf <path>..." shapes first; this only handles shapes with paths to check.
		return nil
	}
	provable, err := provableConffilesForHandle(s.Handle)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrOwnershipUnverifiable, err)
	}
	for _, p := range argv[2:] {
		if _, ok := provable[p]; !ok {
			return fmt.Errorf("%w: %q", ErrPathNotOwned, p)
		}
	}
	return nil
}

// provableConffilesForHandle re-queries the handle for the set of config-file paths whose ownership is provable.
//
// Only apt handles have this provable path (dpkg conffile records cross-checked with the file listing).
// Other handles know which change to undo but cannot say which config files that package owns —
// without proof, do not delete; fail closed.
func provableConffilesForHandle(handle string) (map[string]struct{}, error) {
	kind, id, err := exec.ParseHandle(handle)
	if err != nil {
		return nil, err
	}
	if kind != exec.HandleAptLog {
		return nil, fmt.Errorf("handle %q has no provable file list", handle)
	}
	pkg, err := aptHistoryPackage(id)
	if err != nil {
		return nil, err
	}
	if err := validatePackageName(pkg); err != nil {
		return nil, err
	}
	owned, err := dpkgOwnedPaths(pkg)
	if err != nil {
		return nil, err
	}
	conffiles, err := dpkgConffiles(pkg)
	if err != nil {
		return nil, err
	}
	deletable, _ := provableDeletePaths(conffiles, owned)
	provable := make(map[string]struct{}, len(deletable))
	for _, p := range deletable {
		provable[p] = struct{}{}
	}
	return provable, nil
}
