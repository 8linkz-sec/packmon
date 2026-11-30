//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHookGuardDetectsRootRelativeReportPathInRepository(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repository")
	if err := os.Mkdir(root, 0o750); err != nil {
		t.Fatalf("create repository: %v", err)
	}
	path := filepath.Join(root, "report.json")
	rootRelative := strings.TrimPrefix(path, filepath.VolumeName(path))
	if !pathInsideAnyRoot([]string{root}, rootRelative) {
		t.Fatalf("root-relative report path %q escaped repository %q", rootRelative, root)
	}
}
