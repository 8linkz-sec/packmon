package nvd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"testing"
)

func TestNVDInterruptedRetryWaitPreservesCancellationAndProgress(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	requests := 0
	syncer := NewSyncer(slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithAPIURL("https://example.test/rest/json/cves/2.0"),
		WithHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			requests++
			cancel()
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{"Retry-After": []string{"1"}},
				Body:       http.NoBody,
			}, nil
		})}),
	)
	progress := &nvdSyncProgress{total: 1}
	operationErrors := &nvdOperationErrorCollector{}
	err := syncer.processNVDEntry(ctx, &nvdStoreStub{}, "CVE-2026-0001", &nvdRequestRateLimiter{}, progress, operationErrors)
	var retryWaitErr *rateLimitRetryWaitError
	if !errors.As(err, &retryWaitErr) || !errors.Is(err, context.Canceled) {
		t.Fatalf("processNVDEntry() error = %v, want canceled retry wait", err)
	}
	if requests != 1 || progress.processed != 0 || progress.skipped != 0 || progress.failed != 0 || operationErrors.err() != nil {
		t.Fatalf("retry interruption requests=%d progress=%+v operationError=%v", requests, progress, operationErrors.err())
	}
}
