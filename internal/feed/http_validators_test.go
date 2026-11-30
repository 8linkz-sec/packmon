package feed

import (
	"net/http"
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestMergeHTTPValidatorsPreservesStoredValuesWhenHeadersAreBlank(t *testing.T) {
	resp := &http.Response{Header: http.Header{}}
	resp.Header.Set("ETag", "  updated  ")
	etag, modified := MergeHTTPValidators("old", "previous", resp)
	if etag != "updated" || modified != "previous" {
		t.Fatalf("validators = %q, %q; want updated, previous", etag, modified)
	}
	etag, modified = MergeHTTPValidators(etag, modified, nil)
	if etag != "updated" || modified != "previous" {
		t.Fatalf("nil response changed validators to %q, %q", etag, modified)
	}
}

func TestMergeHTTPValidatorsUpdatesLastModifiedIndependently(t *testing.T) {
	resp := &http.Response{Header: http.Header{}}
	resp.Header.Set("Last-Modified", "  Tue, 10 Nov 2026 09:00:00 GMT  ")
	etag, modified := MergeHTTPValidators("stored-etag", "old date", resp)
	if etag != "stored-etag" || modified != "Tue, 10 Nov 2026 09:00:00 GMT" {
		t.Fatalf("validators = %q, %q; want stored ETag and updated date", etag, modified)
	}
}

func TestFeedStatusCountsNilAndPopulated(t *testing.T) {
	if synced, total := FeedStatusCounts(nil); synced != 0 || total != 0 {
		t.Fatalf("nil counts = %d, %d", synced, total)
	}
	status := &db.FeedSyncStatus{EntriesSynced: 3, EntriesTotal: 7}
	if synced, total := FeedStatusCounts(status); synced != 3 || total != 7 {
		t.Fatalf("counts = %d, %d; want 3, 7", synced, total)
	}
}
