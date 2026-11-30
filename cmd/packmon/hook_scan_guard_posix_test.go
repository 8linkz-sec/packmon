//go:build !windows

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const hookGuardRemovedCWDHelperEnv = "PACKMON_TEST_HOOK_GUARD_REMOVED_CWD"

func TestHookGuardHandlesRemovedWorkingDirectory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	childArgs := []string{"-test.run=^TestHookGuardHandlesRemovedWorkingDirectoryHelper$"}
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, "-test.gocoverdir=") {
			childArgs = append(childArgs, arg)
			break
		}
	}
	cmd := exec.CommandContext(ctx, os.Args[0], childArgs...) // #nosec G204,G702 -- reexecutes this test binary with fixed helper arguments.
	cmd.Env = append(os.Environ(), hookGuardRemovedCWDHelperEnv+"=1")
	output, err := cmd.CombinedOutput()
	if err != nil || ctx.Err() != nil {
		t.Fatalf("removed-working-directory helper failed: %v, context: %v; output: %s", err, ctx.Err(), output)
	}
}

func TestHookGuardHandlesRemovedWorkingDirectoryHelper(t *testing.T) {
	if os.Getenv(hookGuardRemovedCWDHelperEnv) != "1" {
		return
	}
	original, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	removed := t.TempDir()
	if err := os.Chdir(removed); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chdir(original); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	}()
	if err := os.Remove(removed); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Getwd(); err == nil {
		t.Fatal("removed working directory still resolves")
	}
	if path, err := hookGuardAbsolutePath("report.json"); err == nil || path != "" {
		t.Fatalf("hookGuardAbsolutePath() = (%q, %v), want cwd error", path, err)
	}
	if path := resolveHookGuardPath("report.json"); path != filepath.Clean("report.json") {
		t.Fatalf("resolveHookGuardPath() = %q, want cleaned relative path", path)
	}
	if roots := hookScanProtectedRoots("report.json"); len(roots) == 0 || roots[0] != "report.json" {
		t.Fatalf("hookScanProtectedRoots() = %q, want conservative relative root", roots)
	}
	if pathInsideAnyRoot([]string{original}, "report.json") {
		t.Fatal("missing relative destination resolved inside an unrelated absolute root")
	}
}
