package vulncheck

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestBackupJSONStopsWhenPersistenceFails(t *testing.T) {
	t.Parallel()
	persistErr := errors.New("database write failed")
	emitted := 0
	stats, err := streamBackupJSONWithStats(strings.NewReader(`[{"id":"CVE-2026-7001"}]`), func(entries []db.VulnCheckEntry) error {
		emitted += len(entries)
		return persistErr
	})
	if !errors.Is(err, persistErr) || emitted != 1 || stats.entriesTotal != 1 {
		t.Fatalf("streamBackupJSONWithStats() = stats %+v, emitted %d, error %v", stats, emitted, err)
	}
}

func TestUnchangedBackupRetainsRejectionMetadataWithoutDownloading(t *testing.T) {
	t.Parallel()
	digest := strings.Repeat("a", 64)
	backupRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != nvd2Endpoint {
			backupRequests++
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(backupLinkResponse{Data: []backupLink{{
			URL: "/backup.json", SHA256: digest,
		}}})
	}))
	defer server.Close()
	now := time.Now().UTC()
	metadata := json.RawMessage(`{"rejected_count":3}`)
	store := &vulncheckStoreStub{status: &db.FeedSyncStatus{
		FeedName: feedName, LastSyncAt: &now, LastSyncStatus: db.FeedSyncStatusSuccess,
		LastETag: digest, EntriesTotal: 7, Metadata: metadata,
	}}
	syncer := NewSyncer("token", nil, WithBaseURL(server.URL))
	updated, total, copied, gotDigest, err := syncer.processBulk(context.Background(), store)
	if err != nil || updated != 0 || total != 7 || gotDigest != digest || string(copied) != string(metadata) || backupRequests != 0 {
		t.Fatalf("processBulk(unchanged) = updated %d, total %d, metadata %s, digest %s, requests %d, error %v", updated, total, copied, gotDigest, backupRequests, err)
	}
	copied[0] = '['
	if string(store.status.Metadata) != `{"rejected_count":3}` {
		t.Fatalf("stored metadata changed after result mutation: %s", store.status.Metadata)
	}
}

func TestCrossOriginBackupRejectsNonDefaultPort(t *testing.T) {
	t.Parallel()
	_, err := resolveBackupURL("https://api.example.test", "https://backup.s3.amazonaws.com:8443/archive.zip")
	if err == nil || !strings.Contains(err.Error(), "non-default port") {
		t.Fatalf("resolveBackupURL(non-default port) error = %v", err)
	}
}

func TestBackupDownloadPropagatesBodyReadFailure(t *testing.T) {
	t.Parallel()
	readErr := errors.New("backup response interrupted")
	syncer := NewSyncer("token", nil, WithHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(vulncheckErrorReader{err: readErr})}, nil
	})}))
	path, _, _, err := syncer.downloadBackupToTemp(context.Background(), "https://api.example.test/backup.json")
	if path != "" || !errors.Is(err, readErr) {
		t.Fatalf("downloadBackupToTemp(read error) = path %q, error %v", path, err)
	}
}

func TestBackupRequestConstructionAndDownloadStatusFailures(t *testing.T) {
	t.Parallel()
	badEndpoint := NewSyncer("token", nil, WithBaseURL("://bad"))
	if _, err := badEndpoint.fetchBackupSelection(context.Background()); err == nil || !strings.Contains(err.Error(), "create request") {
		t.Fatalf("fetchBackupSelection(bad endpoint) error = %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	syncer := NewSyncer("token", nil, WithHTTPClient(server.Client()))
	path, _, _, err := syncer.downloadBackupToTemp(context.Background(), server.URL)
	if path != "" || err == nil || !strings.Contains(err.Error(), "status 503") {
		t.Fatalf("downloadBackupToTemp(503) = path %q, error %v", path, err)
	}
}
