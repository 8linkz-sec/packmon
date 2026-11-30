package vulncheck

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
)

type cancelAtEOFReader struct {
	reader io.Reader
	cancel context.CancelFunc
}

func TestBackupZipSkipsUnsupportedEntryAndUsesNextJSON(t *testing.T) {
	t.Parallel()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, entry := range []struct{ name, body string }{
		{name: "unsupported.json", body: `[{"id":"CVE-2026-7001"}]`},
		{name: "supported.json", body: `[{"id":"CVE-2026-7002"}]`},
	} {
		file, err := writer.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(file, entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	archive := buffer.Bytes()
	localHeader := bytes.Index(archive, []byte("PK\x03\x04"))
	centralHeader := bytes.Index(archive, []byte("PK\x01\x02"))
	if localHeader < 0 || centralHeader < 0 {
		t.Fatal("expected local and central ZIP headers")
	}
	// An unknown method leaves a valid archive directory but makes the first
	// entry unreadable. The later JSON entry should still be processed.
	binary.LittleEndian.PutUint16(archive[localHeader+8:localHeader+10], 99)
	binary.LittleEndian.PutUint16(archive[centralHeader+10:centralHeader+12], 99)
	var entries []db.VulnCheckEntry
	stats, err := streamBackupZipWithStats(bytes.NewReader(archive), func(batch []db.VulnCheckEntry) error {
		entries = append(entries, batch...)
		return nil
	})
	if err != nil || stats.entriesTotal != 1 || len(entries) != 1 || entries[0].CVEID != "CVE-2026-7002" {
		t.Fatalf("streamBackupZipWithStats() = stats %+v, entries %+v, error %v", stats, entries, err)
	}
}

func (r *cancelAtEOFReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if errors.Is(err, io.EOF) {
		r.cancel()
	}
	return n, err
}

func TestProcessBulkStopsBeforePersistenceWhenDownloadIsCancelled(t *testing.T) {
	t.Parallel()
	backup := `[{"id":"CVE-2026-7001"}]`
	digest := sha256.Sum256([]byte(backup))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var body io.Reader
		switch req.URL.Path {
		case nvd2Endpoint:
			body = strings.NewReader(fmt.Sprintf(`{"data":[{"url":"/backup.json","sha256":"%s"}]}`, hex.EncodeToString(digest[:])))
		case "/backup.json":
			body = &cancelAtEOFReader{reader: strings.NewReader(backup), cancel: cancel}
		default:
			t.Fatalf("unexpected request path %q", req.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(body)}, nil
	})}
	syncer := NewSyncer("test-key", nil, WithBaseURL("https://api.example.test"), WithHTTPClient(client))
	store := &vulncheckStoreStub{}
	_, _, _, _, err := syncer.processBulk(ctx, store)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("processBulk() error = %v, want context cancellation", err)
	}
	if len(store.entries) != 0 {
		t.Fatalf("persisted %d entries after cancellation", len(store.entries))
	}
}
