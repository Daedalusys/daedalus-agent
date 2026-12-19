package exec

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

// The kind string for service.set. The shipped value is the **resource kind** (objectmodel.Kind's
// "service"), not the adapter name "service.set" used inside core's risk table.
const kindService = "service"

// desired_state freezes to four values for service.set.
const (
	stateStarted  = "started"
	stateStopped  = "stopped"
	stateEnabled  = "enabled"
	stateDisabled = "disabled"
)

// serviceVerbs maps desired_state -> systemctl subcommand (frozen).
var serviceVerbs = map[string]string{
	stateStarted:  "start",
	stateStopped:  "stop",
	stateEnabled:  "enable",
	stateDisabled: "disable",
}

// unitNameRe is the whitelist for systemd unit names. Shape: name part + known unit suffix.
// The name's first character is restricted to alphanumeric and the suffix is narrowed to systemd-known types — so
// "--foo" / "/etc/passwd" / injection strings with whitespace cannot enter.
var unitNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]*\.(service|socket|target|timer|mount|automount|path|slice|scope|swap|device)$`)

// ValidUnitName reports whether name is a valid systemd unit name.
//
// The whitelist regex exists only once, in this package: unit names carried back in handles (used by internal/rollback
// to build reverse verbs) must pass the same gate.
func ValidUnitName(name string) bool {
	return unitNameRe.MatchString(name)
}

// serviceSpec is the SpecJson schema for service.set.
type serviceSpec struct {
	DesiredState string `json:"desired_state"`
}

// parseServiceSpec parses and validates spec. desired_state must explicitly be one of the four values —
// service has no single natural default the way package does (start or enable?),
// so absence is undecidable and rejected. Unknown keys are rejected too (extra hand-edited/injected keys rejected).
func parseServiceSpec(specJSON string) (string, error) {
	raw := strings.TrimSpace(specJSON)
	if raw == "" || raw == "null" {
		return "", fmt.Errorf("%w: service.set requires a spec_json object with \"desired_state\"", ErrPersistent)
	}
	var spec serviceSpec
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return "", fmt.Errorf("%w: invalid service.set spec_json: %v", ErrPersistent, err)
	}
	if _, ok := serviceVerbs[spec.DesiredState]; !ok {
		return "", fmt.Errorf("%w: unknown desired_state %q (v1 supports started|stopped|enabled|disabled)", ErrPersistent, spec.DesiredState)
	}
	return spec.DesiredState, nil
}

// unitState is the unit state from one observation.
type unitState struct {
	LoadState     string
	ActiveState   string
	UnitFileState string
	SubState      string
}

// serviceExecutor implements service.set. Stateless and reusable.
type serviceExecutor struct{}

// Apply applies service.set to host systemd.
//
// One observation reads LoadState / ActiveState / UnitFileState together:
//
//   - **Do not judge existence by exit code**: `systemctl show <missing unit>` still returns
//     rc=0 (only LoadState=not-found), while `systemctl is-enabled` returns rc=1 for a disabled
//     unit — either direction can invert the observation (core#62 recorded the latter).
//   - A missing unit is always rejected: otherwise stop/disable would no-op to SUCCESS because "it is not active/enabled",
//     disguising "wrong unit name" as "already in desired state".
func (serviceExecutor) Apply(ctx context.Context, intent *agentv1.ApplyIntentRequest) error {
	unit := intent.Target
	if !unitNameRe.MatchString(unit) {
		return fmt.Errorf("%w: invalid systemd unit name %q", ErrPersistent, unit)
	}
	state, err := parseServiceSpec(intent.SpecJson)
	if err != nil {
		return err
	}
	st, err := showUnitState(ctx, unit)
	if err != nil {
		return err
	}

	switch state {
	case stateStarted:
		if st.ActiveState == "active" {
			return nil
		}
	case stateStopped:
		if st.ActiveState != "active" {
			// stop is a no-op for inactive / failed / activating.
			return nil
		}
	case stateEnabled:
		if st.UnitFileState == "enabled" {
			return nil
		}
	case stateDisabled:
		if st.UnitFileState == "disabled" {
			return nil
		}
	}
	if err := runSystemctl(ctx, serviceVerbs[state], unit); err != nil {
		return err
	}
	// Only record a handle if the unit was actually changed: a no-op "rollback" would stop a service that was already running.
	// The st used here is the **prior** state observed above, not a post-change result.
	if col := collectorFrom(ctx); col != nil {
		col.setService(encodeServiceState(unit, ServiceState{
			ActiveState:   st.ActiveState,
			UnitFileState: st.UnitFileState,
			SubState:      st.SubState,
		}))
	}
	return nil
}

// RollbackHandle returns the prior-state handle for service.
//
// The prior state is captured during Apply (before the change); this only hands it over: observing again after apply
// would read the changed result and computing reverse verbs from it would just spin in place.
func (serviceExecutor) RollbackHandle(ctx context.Context, _ *agentv1.ApplyIntentRequest) (string, error) {
	col := collectorFrom(ctx)
	if col == nil {
		return "", nil
	}
	return col.serviceHandle(), nil
}

// showUnitState reads three unit properties in one call. Missing LoadState means unobservable
// (fail closed), no guessing.
func showUnitState(ctx context.Context, unit string) (unitState, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return unitState{}, fmt.Errorf("exec: service.set %q cancelled: %w", unit, ctxErr)
	}
	out, err := runCmd(ctx, "systemctl", "show", "--property=LoadState,ActiveState,UnitFileState,SubState", unit)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return unitState{}, fmt.Errorf("exec: service.set %q cancelled: %w", unit, ctxErr)
		}
		return unitState{}, classifySystemctlError(out, err)
	}

	var st unitState
	for _, line := range strings.Split(out, "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "LoadState":
			st.LoadState = val
		case "ActiveState":
			st.ActiveState = val
		case "UnitFileState":
			st.UnitFileState = val
		case "SubState":
			st.SubState = val
		}
	}
	if st.LoadState == "" {
		return unitState{}, fmt.Errorf("%w: systemctl show returned no LoadState for %q: %s", ErrPersistent, unit, firstLine(out))
	}
	if st.LoadState == "not-found" {
		return unitState{}, fmt.Errorf("%w: unit %q does not exist (LoadState=not-found)", ErrPersistent, unit)
	}
	return st, nil
}

// runSystemctl sends one change verb.
func runSystemctl(ctx context.Context, verb, unit string) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("exec: service.set %s %q cancelled: %w", verb, unit, ctxErr)
	}
	out, err := runCmd(ctx, "systemctl", verb, unit)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("exec: service.set %s %q cancelled: %w", verb, unit, ctxErr)
		}
		return classifySystemctlError(out, err)
	}
	return nil
}

// classifySystemctlError classifies systemctl output into retryability. Unclear criterion is treated as
// PERSISTENT (non-retryable), same fail-closed posture as package.
func classifySystemctlError(output string, err error) error {
	low := strings.ToLower(output)

	// dbus / systemd unreachable or not ready -> retry later may work.
	for _, p := range []string{
		"failed to connect to bus",
		"failed to get d-bus connection",
		"failed to connect to socket",
		"system has not been booted with systemd",
		"connection refused",
		"transport endpoint is not connected",
	} {
		if strings.Contains(low, p) {
			return fmt.Errorf("%w: systemctl: %s", ErrTransient, firstLine(output))
		}
	}

	// Unit missing -> retry cannot help.
	for _, p := range []string{
		"could not be found",
		"not found",
		"no such unit",
		"unit file is masked",
	} {
		if strings.Contains(low, p) {
			return fmt.Errorf("%w: systemctl: unit not found: %s", ErrPersistent, firstLine(output))
		}
	}

	return fmt.Errorf("%w: systemctl: unclassified failure: %s (%v)", ErrPersistent, firstLine(output), err)
}
