package feed

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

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
