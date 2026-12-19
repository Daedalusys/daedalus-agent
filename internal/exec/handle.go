package exec

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Rollback handle: a "restorable anchor" left by one change.
//
// A handle is an **opaque string**: the control plane only stores it and sends it back later, without parsing it. This
// package defines the format and is the only implementation of parsing (see ParseHandle), so the format cannot drift silently between two packages:
//
//	dnf-history:<id>            dnf transaction id (decimal)
//	apt-log:<start-unix>:<pkg>  Start-Date + target package of an apt history log entry
//	service-state:<b64>         pre-apply systemd unit state (JSON + base64url)
//
// Why apt anchors the log instead of a history id: before apt 3.2 there is no history subcommand
// (Debian 13 / apt 3.0.4's `apt history-list` is "Invalid operation"), so an id
// cannot be obtained; and log sequence numbers shift under logrotate, so a stored old handle could point to another transaction.
// Start-Date is the log field that does not move with rotation.
//
// Empty handle = this change has no restorable anchor (the control plane rejects high-risk changes on that basis).
const (
	handleDnfHistory = "dnf-history:"
	handleAptLog     = "apt-log:"
	handleService    = "service-state:"
)

// Handle prefixes (without colon). Used by parsers for dispatch: only this package defines what a handle looks like.
const (
	// HandleDnfHistory is the kind segment for dnf transaction handles.
	HandleDnfHistory = "dnf-history"
	// HandleAptLog is the kind segment for apt history log handles.
	HandleAptLog = "apt-log"
	// HandleService is the kind segment for systemd unit-state handles.
	HandleService = "service-state"
)

// ServiceState is the **prior** systemd unit state used for rollback.
//
// Only ActiveState / UnitFileState / SubState: rollback uses them to choose reverse verbs
// (stop -> start / enable -> disable); other properties are unrelated to how to undo this change.
type ServiceState struct {
	Unit          string `json:"unit"`
	ActiveState   string `json:"active_state"`
	UnitFileState string `json:"unit_file_state"`
	SubState      string `json:"sub_state"`
}

// encodeServiceState encodes the prior state into a full handle (prefix + JSON + base64url).
//
// base64url rather than raw: the handle must pass safely through JSON / URLs / shell arguments.
func encodeServiceState(unit string, st ServiceState) string {
	st.Unit = unit
	b, err := json.Marshal(st)
	if err != nil {
		return ""
	}
	return handleService + base64.RawURLEncoding.EncodeToString(b)
}

// DecodeServiceState is the inverse of encodeServiceState.
//
// Exported because internal/rollback computes reverse verbs from the prior state when generating rollback plans —
// the handle encoding format is implemented in one place, this package.
func DecodeServiceState(s string) (ServiceState, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return ServiceState{}, fmt.Errorf("exec: decode service state: %v", err)
	}
	var st ServiceState
	if err := json.Unmarshal(b, &st); err != nil {
		return ServiceState{}, fmt.Errorf("exec: decode service state: %v", err)
	}
	return st, nil
}

// decodeHandle splits a handle: (kind, id). id is the segment after the prefix.
//
// Unknown prefixes always error (fail closed): guessing the wrong kind would use another rollback mechanism on the host.
func decodeHandle(h string) (kind, id string, err error) {
	switch {
	case strings.HasPrefix(h, handleDnfHistory):
		return HandleDnfHistory, strings.TrimPrefix(h, handleDnfHistory), nil
	case strings.HasPrefix(h, handleAptLog):
		return HandleAptLog, strings.TrimPrefix(h, handleAptLog), nil
	case strings.HasPrefix(h, handleService):
		return HandleService, strings.TrimPrefix(h, handleService), nil
	}
	return "", "", fmt.Errorf("exec: unknown rollback handle %q", h)
}

// ParseHandle is the external form of decodeHandle: internal/rollback needs to dispatch
// using the same prefix table when generating plans, and the handle format is implemented only here.
func ParseHandle(h string) (kind, id string, err error) {
	return decodeHandle(h)
}

// handleCollector collects material captured during one apply.
//
// Why pass through ctx instead of having the executor return the handle directly: the HandleProvider signature is pinned to
// "ask again after apply", while service's rollback basis is the state **before** apply —
// it can only be captured inside Apply. ctx is the only channel within the same call to pass this material to
// RollbackHandle.
type handleCollector struct {
	mu        sync.Mutex
	startedAt time.Time
	changed   bool
	service   string
}

func newHandleCollector() *handleCollector {
	return &handleCollector{startedAt: time.Now()}
}

func (c *handleCollector) markChanged() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.changed = true
}

func (c *handleCollector) wasChanged() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changed
}

func (c *handleCollector) setService(h string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.service = h
}

func (c *handleCollector) serviceHandle() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.service
}

// since is the start time of this apply, used to bound the package manager transaction time window.
func (c *handleCollector) since() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.startedAt
}

type handleCtxKey struct{}

func withCollector(ctx context.Context, c *handleCollector) context.Context {
	return context.WithValue(ctx, handleCtxKey{}, c)
}

func collectorFrom(ctx context.Context) *handleCollector {
	c, _ := ctx.Value(handleCtxKey{}).(*handleCollector)
	return c
}
