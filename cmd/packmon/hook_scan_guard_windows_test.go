//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAbsoluteDanglingSymlinkTargetWindowsVolumeSemantics(t *testing.T) {
	link := filepath.Join(t.TempDir(), "report-link.json")
	dir := filepath.Dir(link)
	volume := filepath.VolumeName(link)
	if volume == "" {
		t.Fatal("temporary link path has no Windows volume")
	}
	volumeDir, err := filepath.Abs(volume + ".")
	if err != nil {
		t.Fatalf("resolve volume working directory: %v", err)
	}

	tests := []struct {
		name   string
		target string
		want   string
	}{
		{"volume root relative", `\repo\nested\..\report.json`, volume + `\repo\nested\..\report.json`},
		{"drive relative", volume + `repo\nested\..\report.json`, volumeDir + `\repo\nested\..\report.json`},
		{"link directory relative", `alias\nested\..\report.json`, dir + `\alias\nested\..\report.json`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := absoluteDanglingSymlinkTarget(dir, test.target)
			if !ok || got != test.want {
				t.Fatalf("absoluteDanglingSymlinkTarget(%q) = %q, %v; want %q, true", test.target, got, ok, test.want)
			}
		})
	}
	t.Run("cross-volume alias", func(t *testing.T) {
		// The link can be named C:\alias\link while its parent resolves to D:\physical.
		got, ok := absoluteDanglingSymlinkTarget(`D:\physical`, `\repo\report.json`)
		if !ok || got != `D:\repo\report.json` {
			t.Fatalf("root-relative target through cross-volume alias = %q, %v; want D: volume", got, ok)
		}
	})

	root := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(filepath.Join(root, "reports"), 0o750); err != nil {
		t.Fatalf("create report directory: %v", err)
	}
	missingReport := filepath.Join(root, "reports", "new.json")
	rootRelative := strings.TrimPrefix(missingReport, filepath.VolumeName(missingReport))
	got, ok := absoluteDanglingSymlinkTarget(dir, rootRelative)
	if !ok || !pathInsideAnyRoot([]string{root}, got) {
		t.Fatalf("root-relative dangling target = %q, %v; want a path inside the protected repository", got, ok)
	}
}

func TestApplyHookScanWriteGuardRejectsWindowsRootRelativeDanglingTarget(t *testing.T) {
	root := hookGuardRepo(t)
	reports := filepath.Join(root, "reports")
	if err := os.Mkdir(reports, 0o750); err != nil {
		t.Fatalf("create report directory: %v", err)
	}
	link := filepath.Join(t.TempDir(), "report-link.json")
	rootRelative := strings.TrimPrefix(filepath.Join(reports, "new.json"), filepath.VolumeName(root))
	if err := os.Symlink(rootRelative, link); err != nil {
		skipOrFailSymlink(t, err)
	}
	settings, flags := hookGuardResolve(t, scanFlagValues{OutputJSON: link})

	_, _, err := applyHookGuard(t, settings, flags)
	if err == nil || !strings.Contains(err.Error(), "--output-json") {
		t.Fatalf("root-relative dangling report: error = %v, want the repository write rejected", err)
	}
}
