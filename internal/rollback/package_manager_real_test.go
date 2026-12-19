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

// testRealDnf uses bash already in the image's history (the dnf image does not install packages over the network): dnf4's
// `history --json` exits 2, so the handle must come from the list/info text path.
func testRealDnf(t *testing.T) {
	handle, err := agentexec.CaptureDnfHandleForRealMachine(context.Background(), "bash", time.Unix(0, 0))
	if err != nil {
		t.Fatalf("captureDnfHandle: %v", err)
	}
	if !strings.HasPrefix(handle, "dnf-history:") {
		t.Fatalf("handle = %q, want dnf-history:<id>", handle)
	}
	id := strings.TrimPrefix(handle, "dnf-history:")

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
