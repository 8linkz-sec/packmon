package epss

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestEPSSStreamingSyncPreservesUnchangedCounts(t *testing.T) {
	store := &epssStreamingStoreStub{epssStoreStub: epssStoreStub{status: &db.FeedSyncStatus{
		EntriesSynced: 12, EntriesTotal: 34, LastETag: `"epss-etag"`,
	}}}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if got := req.Header.Get("If-None-Match"); got != `"epss-etag"` {
			t.Errorf("If-None-Match = %q", got)
		}
		return &http.Response{StatusCode: http.StatusNotModified, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})}
	syncer := NewSyncer(nil, WithScoresURL("https://example.test/scores.csv"), WithHTTPClient(client))
	result, err := syncer.Sync(context.Background(), store)
	if err != nil || result == nil || result.EntriesSynced != 12 || result.EntriesTotal != 34 {
		t.Fatalf("Sync(unchanged streaming snapshot) = %+v, %v; want retained counts 12/34", result, err)
	}
	if store.streamReplaceCallCount != 0 {
		t.Fatalf("stream replace calls = %d, want zero", store.streamReplaceCallCount)
	}
}

func TestEPSSStreamingSyncPropagatesMalformedSnapshot(t *testing.T) {
	store := &epssStreamingStoreStub{}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("invalid CSV")), Request: req}, nil
	})}
	syncer := NewSyncer(nil, WithScoresURL("https://example.test/scores.csv"), WithHTTPClient(client))
	result, err := syncer.Sync(context.Background(), store)
	if result != nil || err == nil || !strings.Contains(err.Error(), "epss: stream replace scores") {
		t.Fatalf("Sync(malformed streaming snapshot) = %+v, %v", result, err)
	}
	if store.streamReplaceCallCount != 0 {
		t.Fatalf("stream replace calls = %d, want zero before parsing succeeds", store.streamReplaceCallCount)
	}
}

func TestEPSSMetadataMergeKeepsFirstUsableValues(t *testing.T) {
	t.Parallel()

	metadata := parseCommentMetadata([]string{"#model_version: v1,score_date: 2026-11-29"})
	metadata.merge(epssMetadata{ETag: "etag", LastModified: "yesterday", ModelVersion: "v2", ScoreDate: "2026-11-30"})
	if metadata.ModelVersion != "v1" || metadata.ScoreDate != "2026-11-29" || metadata.ETag != "etag" || metadata.LastModified != "yesterday" {
		t.Fatalf("merged metadata = %+v", metadata)
	}
	metadata.merge(epssMetadata{ETag: "new", LastModified: "today"})
	if metadata.ETag != "etag" || metadata.LastModified != "yesterday" {
		t.Fatalf("later metadata replaced first validators: %+v", metadata)
	}
}
