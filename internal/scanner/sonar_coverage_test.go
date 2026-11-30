package scanner

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/domain"
	"github.com/8linkz-sec/packmon/internal/parser"
)

func TestRunWithCollectionMissingRootIsOperational(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	s := New(parser.NewRegistry(), Config{Path: missing, Mode: ModeLocal})
	result, exitCode, collection := s.RunWithCollection(context.Background())
	if exitCode != ExitOperational || collection != nil || result == nil {
		t.Fatalf("RunWithCollection(missing root) = %+v, %d, %+v", result, exitCode, collection)
	}
	if result.FeedStatus != string(domain.ScanFeedStatusError) || !strings.Contains(result.ScanError, "collect packages") {
		t.Fatalf("missing-root status = %q, error = %q", result.FeedStatus, result.ScanError)
	}
}

type brokenRemoteBody struct{ err error }

func (b brokenRemoteBody) Read([]byte) (int, error) { return 0, b.err }

func TestRemoteCheckReportsUnreadableServerErrorBody(t *testing.T) {
	readErr := errors.New("response stream interrupted")
	s := New(parser.NewRegistry(), Config{Mode: ModeRemote, ServerURL: "https://example.test"})
	s.client.Transport = scannerRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: io.NopCloser(brokenRemoteBody{err: readErr})}, nil
	})
	_, err := s.postRemoteCheck(context.Background(), "https://example.test/api/v1/check", []domain.Package{{Ecosystem: domain.EcosystemNPM, Name: "left-pad", Version: "1.0.0"}})
	if !errors.Is(err, readErr) || !strings.Contains(err.Error(), "read response") {
		t.Fatalf("postRemoteCheck(unreadable body) = %v, want wrapped read error", err)
	}
}
