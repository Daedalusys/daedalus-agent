package rollback

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Daedalusys/daedalus-sdk/pkgquery"

	"github.com/Daedalusys/daedalus-agent/internal/exec"
)

// Reasons plan generation can fail. Separate sentinels let the control plane present "this handle is dead" and "command not in
// the whitelist" separately — the former needs a reinstall, the latter needs an allowlist change.
var (
	// ErrPlanUnsupported means this handle cannot produce an executable plan (fail closed, no guessing).
	ErrPlanUnsupported = errors.New("rollback: no executable plan for this handle")
	// ErrCommandNotAllowed means a command in the plan is outside the allowlist.
	ErrCommandNotAllowed = errors.New("rollback: command not allowed")
)

// StepKind is the kind of a rollback step.
type StepKind int

const (
	// StepUnspecified is the zero value and must not appear in an executable plan.
	StepUnspecified StepKind = iota
	// StepNativeUndo is a package manager's native undo (reverse the whole transaction).
	StepNativeUndo
	// StepPackageRemove removes a package (leaving config files).
	StepPackageRemove
	// StepFileDelete deletes files owned by the package; always requires human review.
	StepFileDelete
	// StepManual is a human-only explanatory step with no command.
	StepManual
)

// Step is one rollback step.
type Step struct {
	Kind        StepKind
	Command     string
	Rationale   string
	HumanReview bool
	// Handle is the rollback handle this step belongs to. Run locks concurrency by it (only one executor
	// per rollback at a time), so it travels with each step rather than only on Plan.
	Handle string
	// Paths are the paths this step's command will touch (used by StepFileDelete).
	Paths []string
	// OwnedPaths is the package manager's declared file listing at plan-generation time, written into the plan for human review.
	//
	// Execution does **not** read it: APPLY requests omit this field (it is not in plan_hash), so reading it
	// would let the requester declare "these paths are mine". Deletion path ownership is re-queried by Handle;
	// see VerifyOwnership.
	OwnedPaths []string
}

// Plan is the immutable description of one rollback.
type Plan struct {
	Handle string
	Steps  []Step
	// AutoOK means the control plane may APPLY unattended (only package-manager native undo
	// gets this treatment).
	AutoOK bool
}

// Hash is the plan's stable identity (the token binds it; if an admin changes a command, it must PLAN again).
//
// Covers only **fields that travel on the wire** (handle + each step's kind/command/rationale/human-review marker):
// APPLY requests carry only those, and the agent must recompute the same hash from the request itself. Internal
// fields (OwnedPaths, etc.) are excluded — the control plane cannot change them, and without traveling on the wire
// they cannot be recomputed at APPLY time.
//
// Fields are length-prefixed: separators inside a command or rationale cannot make two different plans collide to the same
// hash.
func (p Plan) Hash() string {
	h := sha256.New()
	writeHashField(h, "handle", p.Handle)
	for _, s := range p.Steps {
		writeHashField(h, "kind", strconv.Itoa(int(s.Kind)))
		writeHashField(h, "cmd", s.Command)
		writeHashField(h, "why", s.Rationale)
		writeHashField(h, "review", strconv.FormatBool(s.HumanReview))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// writeHashField writes one field as "key:length:value" to remove concatenation ambiguity.
func writeHashField(w io.Writer, key, val string) {
	fmt.Fprintf(w, "%s:%d:%s\n", key, len(val), val)
}

// CommandAllower decides whether a command is in the allowlist.
type CommandAllower interface {
	Allow(cmd string) bool
}

// BuildPlan builds a rollback plan from a handle.
//
// Three hard boundaries:
//   - Unrecognized handle / missing package-manager facts -> error (fail closed, no guessing);
//   - Every command must pass allower; a nil allowlist is also an error;
//   - Plan generation **runs no commands**, only read-only queries (dnf/apt history, versions).
//
// ctx is not propagated yet: the package's command seam (runCommandOutput) is the existing shape and takes no ctx.
func BuildPlan(ctx context.Context, handle string, allower CommandAllower) (Plan, error) {
	kind, id, err := exec.ParseHandle(handle)
	if err != nil {
		return Plan{}, fmt.Errorf("%w: %v", ErrPlanUnsupported, err)
	}
	switch kind {
	case exec.HandleDnfHistory:
		return buildDnfPlan(handle, id, allower)
	case exec.HandleAptLog:
		return buildAptPlan(ctx, handle, id, allower)
	case exec.HandleService:
		return buildServicePlan(handle, id, allower)
	}
	return Plan{}, fmt.Errorf("%w: unknown handle kind %q", ErrPlanUnsupported, kind)
}

// buildDnfPlan: dnf has native transaction undo, one step, automatically executable.
//
// Known trade-off: it does not re-check whether the transaction is still the "latest relevant transaction". dnf reports
// conflicts itself on undo, and APPLY's exit-code check turns them into FAILED — no silent success.
func buildDnfPlan(handle, id string, allower CommandAllower) (Plan, error) {
	if _, err := strconv.ParseInt(id, 10, 64); err != nil {
		return Plan{}, fmt.Errorf("%w: dnf transaction id %q is not a number", ErrPlanUnsupported, id)
	}
	cmd := "dnf history undo " + id
	if err := allowCommand(allower, cmd); err != nil {
		return Plan{}, err
	}
	return Plan{
		Handle: handle,
		Steps: []Step{{
			Kind:      StepNativeUndo,
			Command:   cmd,
			Rationale: "dnf 原生撤销事务 " + id + ":按事务把本次变更整体反向执行;失败即冲突,不重试",
			Handle:    handle,
		}},
		AutoOK: true,
	}, nil
}

// buildServicePlan: service "rollback" means restoring the unit to its pre-apply state.
//
// Both directions are included: restoring the prior state is idempotent for untouched dimensions (starting an already active unit
// is a no-op), so it will not accidentally change things we never touched.
func buildServicePlan(handle, id string, allower CommandAllower) (Plan, error) {
	st, err := exec.DecodeServiceState(id)
	if err != nil {
		return Plan{}, fmt.Errorf("%w: %v", ErrPlanUnsupported, err)
	}
	if !exec.ValidUnitName(st.Unit) {
		return Plan{}, fmt.Errorf("%w: invalid systemd unit name %q", ErrPlanUnsupported, st.Unit)
	}

	activeCmd := "systemctl stop " + st.Unit
	if st.ActiveState == "active" {
		activeCmd = "systemctl start " + st.Unit
	}
	fileCmd := "systemctl disable " + st.Unit
	if st.UnitFileState == "enabled" {
		fileCmd = "systemctl enable " + st.Unit
	}
	for _, cmd := range []string{activeCmd, fileCmd} {
		if err := allowCommand(allower, cmd); err != nil {
			return Plan{}, err
		}
	}
	return Plan{
		Handle: handle,
		Steps: []Step{
			{
				Kind:      StepNativeUndo,
				Command:   activeCmd,
				Rationale: "把 " + st.Unit + " 的运行状态恢复成 apply 之前的 " + orUnknown(st.ActiveState),
				Handle:    handle,
			},
			{
				Kind:      StepNativeUndo,
				Command:   fileCmd,
				Rationale: "把 " + st.Unit + " 的开机自启状态恢复成 apply 之前的 " + orUnknown(st.UnitFileState),
				Handle:    handle,
			},
		},
	}, nil
}

// allowCommand sends every command through the whitelist. A nil allower is an assembly error: executing commands
// without a whitelist would leave "the command is chosen by the control plane" to luck.
func allowCommand(allower CommandAllower, cmd string) error {
	if allower == nil {
		return fmt.Errorf("%w: no command allowlist configured", ErrCommandNotAllowed)
	}
	if !allower.Allow(cmd) {
		return fmt.Errorf("%w: %q", ErrCommandNotAllowed, cmd)
	}
	return nil
}

// validatePackageName blocks strange names read back from host history: the real defense is
// argv execution (no shell); this additionally rejects a leading '-' and invalid characters so
// command-line options cannot be passed as package names.
func validatePackageName(name string) error {
	if !pkgquery.IsValidPackageName(name) || strings.HasPrefix(name, "-") {
		return fmt.Errorf("%w: invalid package name %q", ErrPlanUnsupported, name)
	}
	return nil
}

// orUnknown supplies a readable placeholder for empty state so the plan does not contain a broken "restore to ".
func orUnknown(s string) string {
	if s == "" {
		return "(未知)"
	}
	return s
}

// firstNonEmptyLine returns the first non-empty line so a whole output block does not go into an error string.
func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}
