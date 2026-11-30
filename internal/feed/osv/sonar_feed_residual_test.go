package osv

import (
	"archive/zip"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSyncStopsOnCanceledContextBeforeFetchingArchives(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	store := &osvStoreStub{}
	result, err := NewSyncer(nil).Sync(ctx, store)
	if result != nil || err != context.Canceled {
		t.Fatalf("Sync(canceled) = %+v, %v", result, err)
	}
	if len(store.statusHistory) != 1 || store.statusHistory[0].LastSyncStatus != "error" {
		t.Fatalf("canceled sync status history = %+v", store.statusHistory)
	}
}

func TestSyncEcosystemSkipsNonJSONArchiveMembers(t *testing.T) {
	t.Parallel()
	archive := createZIP(t, map[string][]byte{
		"README.txt":    []byte("not an advisory"),
		"advisory.json": []byte(`{"id":"OSV-2026-1","affected":[{"package":{"ecosystem":"npm","name":"pkg"}}]}`),
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(archive)
	}))
	defer server.Close()
	store := &osvStoreStub{}
	synced, total, _, err := NewSyncer(nil, WithBaseURL(server.URL)).syncEcosystem(context.Background(), store, "npm", "")
	if err != nil || synced != 1 || total != 1 || len(store.vulns) != 1 {
		t.Fatalf("syncEcosystem() = synced %d, total %d, vulns %d, error %v", synced, total, len(store.vulns), err)
	}
}

func TestProcessOSVEntryRejectsUnreadableArchiveMembers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		corrupt func(*zip.File)
	}{
		{"unsupported compression", func(f *zip.File) { f.Method = 0xffff }},
		{"checksum mismatch", func(f *zip.File) { f.CRC32++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			file := zipEntry(t, "advisory.json", []byte(`{"id":"OSV-2026-1"}`))
			tc.corrupt(file)
			store := &osvStoreStub{}
			result := NewSyncer(nil).processOSVEntry(context.Background(), store, file)
			if result.outcome != osvEntryOutcomeError || result.errors != 1 || len(store.vulns) != 0 {
				t.Fatalf("processOSVEntry(corrupt) = %+v, stored %d vulnerabilities", result, len(store.vulns))
			}
		})
	}
}
