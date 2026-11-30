package scanner

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/8linkz-sec/packmon/internal/checkcontract"
	"github.com/8linkz-sec/packmon/internal/domain"
)

func TestRemoteChunkFailureDiscardsEarlierChunkResults(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			writeJSONForScannerTest(t, w, domain.ScanResult{Findings: []domain.Finding{{Name: "first"}}})
			return
		}
		http.Error(w, "second chunk failed", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	packages := make([]domain.Package, checkcontract.MaxPackagesPerCheck+1)
	for i := range packages {
		packages[i] = domain.Package{Name: "same-package", Version: "1.0.0", Ecosystem: domain.EcosystemNPM}
	}
	scanner := New(nil, Config{ServerURL: server.URL, AllowInsecureHTTP: true, Timeout: time.Second})
	result, err := scanner.checkRemoteResult(context.Background(), packages)
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("chunk failure = %v, want HTTP 503", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("remote requests = %d, want 2", got)
	}
	if len(result.Result.Findings) != 0 {
		t.Fatalf("partial findings escaped the failed scan: %+v", result.Result.Findings)
	}
}

type repeatedByteReader byte

func (r repeatedByteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

func responseAtSizeLimit(prefix, suffix string) io.Reader {
	filler := maxRemoteCheckResponseSize + 1 - len(prefix) - len(suffix)
	return io.MultiReader(strings.NewReader(prefix), io.LimitReader(repeatedByteReader('x'), int64(filler)), strings.NewReader(suffix))
}

func TestDecodeRemoteCheckResponseRejectsBodiesAtLimitAfterEachDecode(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix string
		suffix string
	}{
		{name: "first document", prefix: `{"scan_id":"`, suffix: `"}`},
		{name: "malformed trailing document", prefix: `{}{"extra":"`},
		{name: "valid trailing document", prefix: `{}{"extra":"`, suffix: `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var result domain.ScanResult
			err := decodeRemoteCheckResponse(responseAtSizeLimit(tc.prefix, tc.suffix), &result)
			if err == nil || !strings.Contains(err.Error(), "response body exceeds") {
				t.Fatalf("decode response at byte limit = %v, want size rejection", err)
			}
		})
	}
}

func TestDecodeRemoteCheckResponseTrailingWhitespaceHonorsExactSizeLimit(t *testing.T) {
	for _, testCase := range []struct {
		name         string
		spaces       int64
		wantTooLarge bool
	}{
		{name: "exact limit", spaces: maxRemoteCheckResponseSize - 2},
		{name: "one byte over", spaces: maxRemoteCheckResponseSize - 1, wantTooLarge: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var result domain.ScanResult
			body := io.MultiReader(
				strings.NewReader("{}"),
				io.LimitReader(repeatedByteReader(' '), testCase.spaces),
			)
			err := decodeRemoteCheckResponse(body, &result)
			if testCase.wantTooLarge {
				if !errors.Is(err, errRemoteCheckResponseTooLarge) {
					t.Fatalf("decode trailing whitespace error = %v, want size rejection", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("decode exact-limit trailing whitespace error = %v, want success", err)
			}
		})
	}
}

type failingBatchLocalChecker struct {
	stage string
}

func (c failingBatchLocalChecker) FindVulnerabilities(context.Context, string, string, string) ([]domain.Finding, error) {
	panic("single-package lookup must not run when batch lookup is available")
}

func (c failingBatchLocalChecker) FindMalicious(context.Context, string, string, string) ([]domain.Finding, error) {
	panic("single-package lookup must not run when batch lookup is available")
}

func (c failingBatchLocalChecker) FindVulnerabilitiesBatch(context.Context, []PackageLookup) ([]domain.Finding, error) {
	return c.failAt("vulnerability")
}

func (c failingBatchLocalChecker) FindMaliciousBatch(context.Context, []PackageLookup) ([]domain.Finding, error) {
	return c.failAt("malicious")
}

func (c failingBatchLocalChecker) FindReputationFindingsBatch(context.Context, []PackageLookup, string) ([]domain.Finding, error) {
	return c.failAt("reputation")
}

func (c failingBatchLocalChecker) FindLifecycleFindingsBatch(context.Context, []PackageLookup, time.Time) ([]domain.Finding, error) {
	return c.failAt("lifecycle")
}

func (c failingBatchLocalChecker) failAt(stage string) ([]domain.Finding, error) {
	if c.stage == stage {
		return nil, errors.New(stage + " source unavailable")
	}
	return nil, nil
}

func TestCheckLocalPropagatesEveryBatchSourceFailure(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"vulnerability", "malicious", "reputation", "lifecycle"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			scanner := New(nil, Config{})
			scanner.SetLocalChecker(failingBatchLocalChecker{stage: stage})
			findings, err := scanner.checkLocal(context.Background(), []domain.Package{{Name: "package", Version: "1.0.0", Ecosystem: domain.EcosystemNPM}})
			if err == nil || !strings.Contains(err.Error(), stage+" source unavailable") {
				t.Fatalf("local %s failure = %v, want source error", stage, err)
			}
			if len(findings) != 0 {
				t.Fatalf("partial findings escaped failed local check: %+v", findings)
			}
		})
	}
}
