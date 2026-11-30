package reversinglabs

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestReversingLabsNon404PackageErrorStaysRetryable(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"community":{"errors":[{"uuid":"npm:missing@1.0.0","error":{"code":503,"info":"provider unavailable"}}]}}`)
	}))
	defer server.Close()

	worker := newWorker(&fakeStore{}, "token", slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithBaseURL(server.URL), WithLookupTTL(24*time.Hour))
	results, err := worker.lookupBatch(context.Background(), []db.PackageReputation{{
		Ecosystem: "npm", Name: "missing", Version: "1.0.0", Source: FeedName, Status: "pending",
	}})
	if err != nil {
		t.Fatalf("lookupBatch() error = %v", err)
	}
	if len(results) != 1 || results[0].Status != "error" || !strings.Contains(results[0].LastError, "503") {
		t.Fatalf("lookupBatch() results = %+v, want one retryable package error", results)
	}
	if results[0].LastCheckedAt == nil || results[0].NextCheckAt == nil || results[0].NextCheckAt.Sub(*results[0].LastCheckedAt) != time.Hour {
		t.Fatalf("package error retry timestamps = %+v", results[0])
	}
}
