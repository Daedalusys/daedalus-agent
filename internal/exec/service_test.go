package exec

import (
	"context"
	"errors"
	"strings"
	"testing"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
)

// fakeSystemd simulates host systemctl: show reports observed state, change verbs flip state and record argv.
type fakeSystemd struct {
	exists    map[string]bool
	active    map[string]string // ActiveState
	fileState map[string]string // UnitFileState
	calls     [][]string

	showOut string
	showErr error
	verbOut string
	verbErr error
}

func (h *fakeSystemd) run(_ context.Context, name string, args ...string) (string, error) {
	h.calls = append(h.calls, append([]string{name}, args...))
	if name != "systemctl" {
		return "", errors.New("fakeSystemd: unexpected command " + name)
	}
	if len(args) > 0 && args[0] == "show" {
		unit := args[len(args)-1]
		if h.showErr != nil {
			return h.showOut, h.showErr
		}
		if !h.exists[unit] {
			// Real-machine semantics: for a missing unit `systemctl show` **still returns rc=0**,
			// only LoadState=not-found / ActiveState=inactive.
			// Observation must judge absence by LoadState, not exit code.
			return "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n", nil
		}
		return "LoadState=loaded\nActiveState=" + h.active[unit] + "\nUnitFileState=" + h.fileState[unit] + "\n", nil
	}

	verb, unit := args[0], args[1]
	if h.verbErr != nil {
		return h.verbOut, h.verbErr
	}
	if !h.exists[unit] {
		return "Unit " + unit + " not found.", errors.New("exit status 5")
	}
	switch verb {
	case "start":
		h.active[unit] = "active"
	case "stop":
		h.active[unit] = "inactive"
	case "enable":
		h.fileState[unit] = "enabled"
	case "disable":
		h.fileState[unit] = "disabled"
	}
	return "", nil
}

func withFakeSystemd(t *testing.T, h *fakeSystemd) {
	t.Helper()
	prev := runCmd
	t.Cleanup(func() { runCmd = prev })
	runCmd = h.run
}

func newFakeSystemd(unit string) *fakeSystemd {
	return &fakeSystemd{
		exists:    map[string]bool{unit: true},
		active:    map[string]string{unit: "inactive"},
		fileState: map[string]string{unit: "disabled"},
	}
}

func svcIntent(state, unit string) *agentv1.ApplyIntentRequest {
	return &agentv1.ApplyIntentRequest{
		IntentId: "i-svc",
		Kind:     kindService,
		Target:   unit,
		SpecJson: `{"desired_state":"` + state + `"}`,
	}
}

// Each of the four values must map to the right systemctl argv (and change verbs are sent only when a change is needed).
func TestService_StartStopEnabledDisabled(t *testing.T) {
	const unit = "nginx.service"
	cases := []struct {
		state string
		setup func(*fakeSystemd)
		want  []string
	}{
		{"started", func(h *fakeSystemd) { h.active[unit] = "inactive" }, []string{"systemctl", "start", unit}},
		{"stopped", func(h *fakeSystemd) { h.active[unit] = "active" }, []string{"systemctl", "stop", unit}},
		{"enabled", func(h *fakeSystemd) { h.fileState[unit] = "disabled" }, []string{"systemctl", "enable", unit}},
		{"disabled", func(h *fakeSystemd) { h.fileState[unit] = "enabled" }, []string{"systemctl", "disable", unit}},
	}
	for _, tc := range cases {
		t.Run(tc.state, func(t *testing.T) {
			h := newFakeSystemd(unit)
			tc.setup(h)
			withFakeSystemd(t, h)

			if err := Apply(context.Background(), svcIntent(tc.state, unit)); err != nil {
				t.Fatalf("Apply: unexpected err: %v", err)
			}
			got := h.calls[len(h.calls)-1]
			if strings.Join(got, " ") != strings.Join(tc.want, " ") {
				t.Errorf("argv = %v, got %v, want %v", got, got, tc.want)
			}
		})
	}
}

// desired_state outside the four values is rejected, and is non-retryable.
func TestService_UnknownStateIsPersistent(t *testing.T) {
	const unit = "nginx.service"
	h := newFakeSystemd(unit)
	withFakeSystemd(t, h)

	err := Apply(context.Background(), svcIntent("restarted", unit))
	if !errors.Is(err, ErrPersistent) {
		t.Fatalf("got %v, want ErrPersistent", err)
	}
}

// Missing unit -> non-retryable.
func TestService_MissingUnitIsPersistent(t *testing.T) {
	const unit = "nope.service"
	h := newFakeSystemd(unit)
	h.exists[unit] = false
	withFakeSystemd(t, h)

	err := Apply(context.Background(), svcIntent("started", unit))
	if !errors.Is(err, ErrPersistent) {
		t.Fatalf("got %v, want ErrPersistent", err)
	}
}

// dbus / systemd unreachable -> retryable.
func TestService_DbusUnavailableIsTransient(t *testing.T) {
	const unit = "nginx.service"
	h := newFakeSystemd(unit)
	h.showOut = "Failed to connect to bus: No such file or directory"
	h.showErr = errors.New("exit status 1")
	withFakeSystemd(t, h)

	err := Apply(context.Background(), svcIntent("started", unit))
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("got %v, want ErrTransient", err)
	}
}

// Idempotent: no change verb when already in desired state.
func TestService_IsIdempotent(t *testing.T) {
	const unit = "nginx.service"
	h := newFakeSystemd(unit)
	h.active[unit] = "active"
	h.fileState[unit] = "enabled"
	withFakeSystemd(t, h)

	for _, state := range []string{"started", "enabled"} {
		if err := Apply(context.Background(), svcIntent(state, unit)); err != nil {
			t.Fatalf("Apply(%s): unexpected err: %v", state, err)
		}
	}
	for _, c := range h.calls {
		if c[0] == "systemctl" && c[1] != "show" {
			t.Errorf("unexpected mutating call %v; already-satisfied state must be a no-op", c)
		}
	}
}

// When the unit is missing, **all four values** must be rejected (on a real host systemctl show on a missing
// unit still returns rc=0, and only LoadState=not-found reveals it — judging by exit code would misread
// "unit missing" as "stopped/disabled" and return SUCCESS).
func TestService_MissingUnitRejectedForEveryState(t *testing.T) {
	const unit = "nope.service"
	for _, state := range []string{"started", "stopped", "enabled", "disabled"} {
		t.Run(state, func(t *testing.T) {
			h := newFakeSystemd(unit)
			h.exists[unit] = false
			withFakeSystemd(t, h)

			err := Apply(context.Background(), svcIntent(state, unit))
			if !errors.Is(err, ErrPersistent) {
				t.Fatalf("got %v, want ErrPersistent", err)
			}
			for _, c := range h.calls {
				if c[1] != "show" {
					t.Errorf("mutating call %v must not happen for a missing unit", c)
				}
			}
		})
	}
}

// Cancelled ctx: must abort before sending a change command and must not modify the host.
func TestService_CancelledContextAborts(t *testing.T) {
	const unit = "nginx.service"
	h := newFakeSystemd(unit)
	h.active[unit] = "inactive"
	withFakeSystemd(t, h)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Apply(ctx, svcIntent("started", unit))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	for _, c := range h.calls {
		if c[1] != "show" {
			t.Errorf("mutating call %v must not happen after cancellation", c)
		}
	}
}

// Idempotent: re-delivering the same intent after a change verb must not send another change command.
func TestService_IdempotentAfterMutation(t *testing.T) {
	const unit = "nginx.service"
	h := newFakeSystemd(unit)
	withFakeSystemd(t, h)

	intent := svcIntent("started", unit)
	if err := Apply(context.Background(), intent); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	if err := Apply(context.Background(), intent); err != nil {
		t.Fatalf("second Apply: unexpected err: %v", err)
	}

	var starts int
	for _, c := range h.calls {
		if len(c) > 1 && c[1] == "start" {
			starts++
		}
	}
	if starts != 1 {
		t.Errorf("systemctl start invocations = %d, got %d, want 1", starts, starts)
	}
}
