package dockerimage

import (
	"os"
	"runtime"
	"testing"
)

func TestDockerInventoryRejectsRelativePathsWithoutWorkingDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("removing the current directory is only portable on Linux")
	}
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	removed := t.TempDir()
	if err := os.Chdir(removed); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chdir(previous); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	}()
	if err := os.Remove(removed); err != nil {
		t.Fatal(err)
	}

	if _, _, err := DiscoverFilesWithWarnings("relative-root", 0); err == nil {
		t.Fatal("DiscoverFilesWithWarnings accepted a relative root without a working directory")
	}
	if _, err := impliedDockerInventoryRoot("Dockerfile", "Dockerfile"); err == nil {
		t.Fatal("impliedDockerInventoryRoot accepted a relative path without a working directory")
	}
	if _, err := parseFile(File{Path: "Dockerfile", RelPath: "Dockerfile", Kind: KindDockerfile}); err == nil {
		t.Fatal("parseFile accepted a relative path without a working directory")
	}
}
