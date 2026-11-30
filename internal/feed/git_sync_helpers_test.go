package feed

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestApplyGitSyncOptionsPreservesOrderAndPointer(t *testing.T) {
	type target struct{ applied []int }
	value := &target{}
	if got := ApplyGitSyncOptions[target, func(*target)](value); got != value || len(value.applied) != 0 {
		t.Fatalf("no-option syncer = %p with %v, want original untouched pointer", got, value.applied)
	}
	first := func(v *target) { v.applied = append(v.applied, 1) }
	second := func(v *target) { v.applied = append(v.applied, 2) }
	if got := ApplyGitSyncOptions(value, first, second); got != value || !slices.Equal(value.applied, []int{1, 2}) {
		t.Fatalf("ordered options = %p with %v, want original pointer and [1 2]", got, value.applied)
	}
}

func TestGitSyncDefaultsAndMirrorOverride(t *testing.T) {
	logger, dir := GitSyncDefaults(nil, "", "ghsa")
	if logger == nil || dir != os.TempDir() {
		t.Fatalf("nil logger or default directory = %v, %q", logger, dir)
	}
	provided := slog.New(slog.DiscardHandler)
	logger, dir = GitSyncDefaults(provided, "custom", "ghsa")
	if logger == nil || dir != "custom" {
		t.Fatalf("provided logger or directory = %v, %q", logger, dir)
	}
	if got := GitRepoURLOverride("original", " \t "); got != "original" {
		t.Fatalf("blank mirror override = %q", got)
	}
	if got := GitRepoURLOverride("original", "  mirror  "); got != "mirror" {
		t.Fatalf("nonblank mirror override = %q", got)
	}
}

func TestJSONGitEntryPrecheckHonorsCancellationBeforeFileType(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "dir.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "entry.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, entry := range entries {
		if process, err := JSONGitEntryPrecheck(ctx, entry); process || err != context.Canceled {
			t.Fatalf("canceled %q = %v, %v", entry.Name(), process, err)
		}
	}
	for _, entry := range entries {
		process, err := JSONGitEntryPrecheck(context.Background(), entry)
		if err != nil || process != (entry.Name() == "entry.json") {
			t.Fatalf("normal %q = %v, %v", entry.Name(), process, err)
		}
	}
}
