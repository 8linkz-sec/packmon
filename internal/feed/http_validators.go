package feed

import (
	"net/http"
	"strings"

	"github.com/8linkz-sec/packmon/internal/db"
)

// MergeHTTPValidators keeps the last nonblank conditional request validators.
func MergeHTTPValidators(etag, lastModified string, resp *http.Response) (string, string) {
	if resp == nil {
		return etag, lastModified
	}
	if value := strings.TrimSpace(resp.Header.Get("ETag")); value != "" {
		etag = value
	}
	if value := strings.TrimSpace(resp.Header.Get("Last-Modified")); value != "" {
		lastModified = value
	}
	return etag, lastModified
}

// FeedStatusCounts returns zero counts when there is no prior status.
func FeedStatusCounts(status *db.FeedSyncStatus) (synced, total int) {
	if status == nil {
		return 0, 0
	}
	return status.EntriesSynced, status.EntriesTotal
}
