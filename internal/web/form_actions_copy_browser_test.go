package web

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestAdminAPIKeyCopyBrowserClickContract verifies that the real browser calls
// writeText during a trusted click and preserves all clipboard outcomes.
func TestAdminAPIKeyCopyBrowserClickContract(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is required for the clipboard browser test")
	}
	browser := findCopyTestBrowser(t)
	script, err := filepath.Abs(filepath.Join("static", "form-actions.js"))
	if err != nil {
		t.Fatalf("resolve form-actions.js: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, filepath.Join("testdata", "form_actions_copy_browser.mjs"), browser, script) // #nosec G204 -- executable paths come from the local toolchain and browser discovery.
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("clipboard browser contract: %v\n%s", err, output)
	}
	if got := strings.TrimSpace(string(output)); got != "ok" {
		t.Fatalf("clipboard browser contract output = %q, want ok", got)
	}
}

func findCopyTestBrowser(t *testing.T) string {
	t.Helper()
	for _, env := range []string{"PACKMON_BROWSER_BIN", "CHROME_BIN", "EDGE_BIN"} {
		if path := strings.TrimSpace(os.Getenv(env)); path != "" {
			if _, err := os.Stat(path); err == nil { // #nosec G703 -- browser test checks an explicitly configured local executable path.
				return path
			}
			if found, err := exec.LookPath(path); err == nil {
				return found
			}
			t.Fatalf("%s points to unavailable browser %q", env, path)
		}
	}
	candidates := []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "msedge"}
	if runtime.GOOS == "windows" {
		candidates = append([]string{
			filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		}, candidates...)
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil { // #nosec G703 -- browser test checks only local browser executable candidates.
			return candidate
		}
		if found, err := exec.LookPath(candidate); err == nil {
			return found
		}
	}
	t.Skip("Chrome, Chromium, or Edge is required for the clipboard browser test")
	return ""
}
