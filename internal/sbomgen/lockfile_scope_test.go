package sbomgen

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnyRegularLockfileScopedChecksEveryCandidate(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "workspace")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(project, "first.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "second.lock"), []byte("lock"), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := anyRegularLockfileScoped(root, project, []string{"first.lock", "second.lock"})
	if err != nil || !found {
		t.Fatalf("second regular lockfile = %v, %v; want true, nil", found, err)
	}
	found, err = anyRegularLockfileScoped(root, project, []string{"first.lock", "missing.lock"})
	if err != nil || found {
		t.Fatalf("directory and missing lockfile = %v, %v; want false, nil", found, err)
	}
}
