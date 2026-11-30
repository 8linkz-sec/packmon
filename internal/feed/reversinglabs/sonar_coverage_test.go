package reversinglabs

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestReversingLabsPruneFailureRecordsWarning(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	store := &fakeStore{pruneErr: errors.New("prune failed")}
	worker := newWorker(store, "token", slog.New(slog.NewTextHandler(&logs, nil)), WithCacheRetention(48*time.Hour))
	worker.pruneCache(context.Background())
	if store.prunedSource != FeedName || store.prunedOlder != 48*time.Hour {
		t.Fatalf("prune request = %q/%v", store.prunedSource, store.prunedOlder)
	}
	if !strings.Contains(logs.String(), "failed to prune ReversingLabs cache") {
		t.Fatalf("missing prune warning: %s", logs.String())
	}
}
