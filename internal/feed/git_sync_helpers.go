package feed

import (
	"context"
	"log/slog"
	"os"
	"strings"
)

// GitSyncDefaults supplies the shared logger and checkout parent defaults.
func GitSyncDefaults(logger *slog.Logger, dataDir, feedName string) (*slog.Logger, string) {
	if logger == nil {
		logger = slog.Default()
	}
	if dataDir == "" {
		dataDir = os.TempDir()
	}
	return logger.With(slog.String("feed", feedName)), dataDir
}

// GitRepoURLOverride retains the current URL when a mirror is blank.
func GitRepoURLOverride(current, override string) string {
	if normalized := strings.TrimSpace(override); normalized != "" {
		return normalized
	}
	return current
}

// ApplyGitSyncOptions applies source-specific options in caller order.
func ApplyGitSyncOptions[T any, O ~func(*T)](syncer *T, options ...O) *T {
	for _, option := range options {
		option(syncer)
	}
	return syncer
}

// JSONGitEntryPrecheck applies the common cancellation and file-type gates.
func JSONGitEntryPrecheck(ctx context.Context, entry os.DirEntry) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json"), nil
}
