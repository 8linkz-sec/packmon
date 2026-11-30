package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadExplicitCLIConfigRejectsHomeRelativePathsWithoutHome(t *testing.T) {
	// An explicit config is still usable when the process has no home directory,
	// but paths written with ~ must fail instead of resolving under the repo.
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")

	tests := []struct {
		name    string
		content string
		want    string
	}{
		{"local database", "db:\n  path: ~/packmon-db\n", "resolve db.path"},
		{"repository", "repos:\n  - name: example\n    path: ~/project\n", "resolve repos[0].path"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			_, _, err := loadCLIConfig(path)
			if err == nil || !strings.Contains(err.Error(), test.want) || !strings.Contains(err.Error(), "resolve home directory") {
				t.Fatalf("load config error = %v, want %q and home-directory cause", err, test.want)
			}
		})
	}
}
