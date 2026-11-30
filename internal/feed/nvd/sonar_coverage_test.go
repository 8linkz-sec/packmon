package nvd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
)

type nvdNegativeLookupStore struct {
	db.Store
	id  string
	err error
}

func (s *nvdNegativeLookupStore) RecordNVDCVSSNegativeLookup(_ context.Context, id string) error {
	s.id = id
	return s.err
}

func TestNVDNegativeLookupForwardsIDAndStoreFailure(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("write failed")
	store := &nvdNegativeLookupStore{err: wantErr}
	if err := recordNVDNegativeLookup(context.Background(), store, "CVE-2026-0001"); !errors.Is(err, wantErr) {
		t.Fatalf("recordNVDNegativeLookup() error = %v", err)
	}
	if store.id != "CVE-2026-0001" {
		t.Fatalf("recorded ID = %q", store.id)
	}
}

func TestNVDNegativeLookupWriteFailureStaysVisible(t *testing.T) {
	t.Parallel()

	store := &nvdStoreStub{negativeErr: errors.New("negative lookup write failed")}
	syncer := NewSyncer(slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithAPIURL("https://example.test/rest/json/cves/2.0"),
		WithHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: http.NoBody}, nil
		})}),
	)
	progress := &nvdSyncProgress{total: 1}
	operationErrors := &nvdOperationErrorCollector{}
	if err := syncer.processNVDEntry(context.Background(), store, "CVE-2026-0001", &nvdRequestRateLimiter{}, progress, operationErrors); err != nil {
		t.Fatalf("processNVDEntry() error = %v", err)
	}
	if progress.skipped != 1 || progress.updated != 0 || operationErrors.err() == nil {
		t.Fatalf("negative lookup failure was lost: progress=%+v operationError=%v", progress, operationErrors.err())
	}
}
