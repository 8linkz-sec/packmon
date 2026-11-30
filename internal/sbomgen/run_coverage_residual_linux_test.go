//go:build linux

package sbomgen

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareOutputDirRejectsLostWorkingDirectory(t *testing.T) {
	cwd := filepath.Join(t.TempDir(), "working-directory")
	if err := os.Mkdir(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)
	if err := os.Remove(cwd); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := prepareOutputDir("kept-sboms"); err == nil || !strings.Contains(err.Error(), "resolve SBOM output directory") {
		t.Fatalf("prepareOutputDir from removed working directory = %v, want path-resolution failure", err)
	}
}

func TestPythonToolCacheRequiresUsableHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	spec := InstallSpec{Package: "cyclonedx-bom", PythonPackage: true}
	if _, err := pythonToolVenvDir(Config{}, spec); err == nil || !strings.Contains(err.Error(), "user cache dir") {
		t.Fatalf("pythonToolVenvDir without a cache home = %v", err)
	}
	if err := prependPythonToolPath(Config{}, spec); err == nil || !strings.Contains(err.Error(), "user cache dir") {
		t.Fatalf("prependPythonToolPath without a cache home = %v", err)
	}
	if err := installPythonPackageTool(context.Background(), Config{}, spec, "python"); err == nil || !strings.Contains(err.Error(), "user cache dir") {
		t.Fatalf("installPythonPackageTool without a cache home = %v", err)
	}
}
