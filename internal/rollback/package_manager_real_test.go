//go:build realmachine

// Real-machine shape verification. This file compiles only in real-distro containers (CI's
// package-manager-shapes job): unit-test samples were copied from those containers, but "copied
// samples" cannot prove capture and planning still match on real hosts — here we install packages, read
// /var/log/apt/history.log, and run dnf history for real.
//
// Why this lives in internal/rollback instead of internal/exec: capture* is unexported, while
// rollback imports exec in reverse, so an in-package test importing rollback would create an import cycle.
// This uses exec's realmachine build export to call capture, then calls rollback.BuildPlan.
package rollback_test

import (
	"context"
	"os"
	osexec "os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	agentexec "github.com/Daedalusys/daedalus-agent/internal/exec"
	"github.com/Daedalusys/daedalus-agent/internal/rollback"
)

func TestRealPackageManager(t *testing.T) {
	switch {
	case pathExists("/usr/bin/apt-get"):
		testRealApt(t)
	case pathExists("/usr/bin/dnf"):
		testRealDnf(t)
	default:
		t.Skip("no apt-get or dnf on this host")
	}
}

// testRealApt installs hello in the apt image, then captures the handle from the log and builds a plan.
//
// Assertions branch by apt version: >= 3.2 must take native undo (otherwise cross-checking degrades); < 3.2
// (Debian 13's 3.0.4) must get the degraded plan — the only path available when apt lacks the history
// subcommand.
func testRealApt(t *testing.T) {
	runCmd(t, "apt-get", "update", "-qq")
	since := time.Now()
	runCmd(t, "apt-get", "install", "-y", "-qq", "--no-install-recommends", "hello")

	handle, err := agentexec.CaptureAptHandleForRealMachine(context.Background(), "hello", since)
	if err != nil {
		t.Fatalf("captureAptHandle: %v", err)
	}
	if !strings.HasPrefix(handle, "apt-log:") || !strings.HasSuffix(handle, ":hello") {
		t.Fatalf("handle = %q, want apt-log:<start-unix>:hello", handle)
	}

	plan, err := rollback.BuildPlan(context.Background(), handle, rollback.NewCommandAllower())
	if err != nil {
		t.Fatalf("BuildPlan(%q): %v", handle, err)
	}

	if aptHasHistory(t) {
		if !plan.AutoOK {
			t.Fatalf("apt ≥ 3.2 应给出可自动执行的原生 undo 计划, got %+v", plan.Steps)
		}
		if len(plan.Steps) != 1 || plan.Steps[0].Kind != rollback.StepNativeUndo {
			t.Fatalf("steps = %+v, want 单步 NATIVE_UNDO", plan.Steps)
		}
		if !strings.HasPrefix(plan.Steps[0].Command, "apt history-undo ") {
			t.Fatalf("Command = %q, want apt history-undo <idx>", plan.Steps[0].Command)
		}
		return
	}

	if plan.AutoOK {
		t.Fatalf("apt < 3.2 没有原生 undo,计划不该自动执行: %+v", plan.Steps)
	}
	if len(plan.Steps) == 0 || plan.Steps[0].Command != "apt-get remove -y hello" {
		t.Fatalf("steps = %+v, want 以 apt-get remove -y hello 开头", plan.Steps)
	}
	for _, s := range plan.Steps {
		if s.Kind == rollback.StepNativeUndo {
			t.Fatalf("apt < 3.2 不该出现原生撤销步: %+v", s)
		}
	}
}

// testRealDnf anchors the rollback handle on a real dnf transaction.
//
// dnf4 (Alma 9/10) creates no transaction in the container: its image build already left one
// mentioning bash, so the handle is captured from the image's own history with "bash" as the target.
//
// dnf5 (fedora:latest, 5.4.6.0) must create its own transaction: the image build's transactions are
// older and mention other packages, so anchoring on them would point at the wrong transaction. The
// dnf5 leg installs dnf5TestPkg over the network and starts the capture window at the install start.
func testRealDnf(t *testing.T) {
	pkg := "bash"
	since := time.Unix(0, 0)
	dnf5 := dnfIsFive(t)
	var before int64
	if dnf5 {
		pkg = dnf5TestPkg
		before = dnfLatestHistoryID(t)
		since = time.Now()
		// A preinstalled package would make the install a no-op and create no transaction,
		// leaving the capture without an anchor.
		if out, err := osexec.Command("rpm", "-q", pkg).CombinedOutput(); err == nil {
			t.Fatalf("package %s is already installed (%s): pick a package the image does not ship", pkg, out)
		}
		runCmd(t, "dnf", "install", "-y", pkg)
	}
	handle, err := agentexec.CaptureDnfHandleForRealMachine(context.Background(), pkg, since)
	if err != nil {
		t.Fatalf("captureDnfHandle: %v", err)
	}
	if !strings.HasPrefix(handle, "dnf-history:") {
		t.Fatalf("handle = %q, want dnf-history:<id>", handle)
	}
	id := strings.TrimPrefix(handle, "dnf-history:")
	if dnf5 {
		got, cerr := strconv.ParseInt(id, 10, 64)
		if cerr != nil {
			t.Fatalf("handle id %q is not a transaction id: %v", id, cerr)
		}
		// The image build's own transactions are older and mention other packages: anchoring on
		// one of them would roll back the image, not this apply.
		if got <= before {
			t.Fatalf("handle id = %d, want newer than the pre-install transaction %d", got, before)
		}
	}

	plan, err := rollback.BuildPlan(context.Background(), handle, rollback.NewCommandAllower())
	if err != nil {
		t.Fatalf("BuildPlan(%q): %v", handle, err)
	}
	if !plan.AutoOK || len(plan.Steps) != 1 || plan.Steps[0].Kind != rollback.StepNativeUndo {
		t.Fatalf("plan = %+v, want 单步 NATIVE_UNDO", plan)
	}
	if want := "dnf history undo " + id; plan.Steps[0].Command != want {
		t.Fatalf("Command = %q, want %q", plan.Steps[0].Command, want)
	}
}

// dnf5TestPkg is installed by the dnf5 leg to create a real transaction; it is absent from
// fedora:latest (verified 2026-12-21: `rpm -q tree` -> "package tree is not installed").
const dnf5TestPkg = "tree"

// dnfIsFive reports whether the host's dnf is dnf5. Only dnf5 can create a transaction over the
// network in this test; dnf4 legs must keep relying on the image's own history (no network install).
func dnfIsFive(t *testing.T) bool {
	t.Helper()
	out, err := osexec.Command("dnf", "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("dnf --version: %v\n%s", err, out)
	}
	return strings.Contains(string(out), "dnf5 version")
}

// dnfLatestHistoryID returns the newest transaction id in the host's dnf history (0 when there is none).
func dnfLatestHistoryID(t *testing.T) int64 {
	t.Helper()
	out, err := osexec.Command("dnf", "history", "list").CombinedOutput()
	if err != nil {
		t.Fatalf("dnf history list: %v\n%s", err, out)
	}
	var newest int64
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		id, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		if id > newest {
			newest = id
		}
	}
	return newest
}

func aptHasHistory(t *testing.T) bool {
	t.Helper()
	out, err := osexec.Command("apt-get", "--version").Output()
	if err != nil {
		t.Fatalf("apt-get --version: %v", err)
	}
	m := regexp.MustCompile(`(?m)^apt\s+(\d+)\.(\d+)`).FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("cannot parse apt version from %q", out)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major > 3 || (major == 3 && minor >= 2)
}

func runCmd(t *testing.T, name string, args ...string) {
	t.Helper()
	out, err := osexec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
