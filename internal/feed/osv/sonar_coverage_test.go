package osv

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestOSVETagWriteFailureIsReportedWithoutLeakingStoreDetail(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	syncer := NewSyncer(slog.New(slog.NewTextHandler(&logs, nil)))
	store := &osvStoreStub{
		status:    &db.FeedSyncStatus{FeedName: FeedName},
		upsertErr: errors.New("GET https://user:secret@db.example.test/private?token=abc failed"),
	}
	syncer.saveEcosystemETags(context.Background(), store, map[string]string{"npm": "etag"})
	if !strings.Contains(logs.String(), "failed to save ecosystem ETags") {
		t.Fatalf("missing ETag write warning: %s", logs.String())
	}
	if strings.Contains(logs.String(), "secret") || strings.Contains(logs.String(), "token=abc") {
		t.Fatalf("ETag write warning leaked credentials: %s", logs.String())
	}
	if len(store.statusHistory) != 0 {
		t.Fatalf("failed ETag write was recorded: %+v", store.statusHistory)
	}
}
