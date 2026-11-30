package reversinglabs

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
)

type rejectingReputationStore struct {
	*fakeStore
	upsertErr error
}

func (s *rejectingReputationStore) UpsertPackageReputation(context.Context, *db.PackageReputation) error {
	return s.upsertErr
}

func TestReversingLabsDoesNotCompleteJobSilentlyWhenQueueWriteFails(t *testing.T) {
	t.Parallel()
	store := &fakeStore{
		dequeued:    &db.RefreshJob{ID: 87, Ecosystem: "npm", Name: "pkg"},
		completeErr: errors.New("queue completion failed"),
	}
	var logs bytes.Buffer
	worker := newWorker(store, "token", slog.New(slog.NewTextHandler(&logs, nil)))
	worker.processNextJob(context.Background())
	if store.completedJob != 87 || !strings.Contains(logs.String(), "failed to complete job") || !strings.Contains(logs.String(), "queue completion failed") {
		t.Fatalf("completion = %d, log = %s", store.completedJob, logs.String())
	}
}

func TestReversingLabsPropagatesReputationWriteFailures(t *testing.T) {
	t.Parallel()
	writeErr := errors.New("reputation store unavailable")
	for _, tc := range []struct {
		name       string
		rep        db.PackageReputation
		excluded   []string
		wantLookup bool
	}{
		{"private namespace", db.PackageReputation{Ecosystem: "npm", Name: "@private/pkg", Version: "1"}, []string{"npm/@private/"}, false},
		{"unmappable package", db.PackageReputation{Ecosystem: "go", Name: "github.com/acme/pkg", Version: "1"}, nil, false},
		{"lookup result", db.PackageReputation{Ecosystem: "npm", Name: "pkg", Version: "1"}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"community":{"packages":[]}}`))
			}))
			defer server.Close()
			store := &rejectingReputationStore{fakeStore: &fakeStore{due: []db.PackageReputation{tc.rep}}, upsertErr: writeErr}
			worker := newWorker(store, "token", nil, WithBaseURL(server.URL), WithExcludedNamespaces(tc.excluded))
			lookedUp, err := worker.processJob(context.Background(), &db.RefreshJob{Ecosystem: tc.rep.Ecosystem, Name: tc.rep.Name})
			if lookedUp != tc.wantLookup || !errors.Is(err, writeErr) {
				t.Fatalf("processJob() = lookup %t, error %v", lookedUp, err)
			}
		})
	}
}

type oversizeFallbackCase struct {
	name       string
	reps       []db.PackageReputation
	secondCode int
	wantError  string
	wantCount  int
}

func TestReversingLabsOversizeFallbackPropagatesLookupFailures(t *testing.T) {
	t.Parallel()
	valid := db.PackageReputation{Ecosystem: "npm", Name: "pkg", Version: "1"}
	unsupported := db.PackageReputation{Ecosystem: "go", Name: "github.com/acme/pkg", Version: "1"}
	for _, tc := range []oversizeFallbackCase{
		{"single request rejected", []db.PackageReputation{valid}, 0, "too large", 1},
		{"unsupported entry skipped", []db.PackageReputation{valid, unsupported}, http.StatusOK, "", 2},
		{"fallback request fails", []db.PackageReputation{valid, valid}, http.StatusServiceUnavailable, "unexpected", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertOversizeFallback(t, tc)
		})
	}
}

func assertOversizeFallback(t *testing.T, tc oversizeFallbackCase) {
	t.Helper()
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(tc.secondCode)
		if tc.secondCode == http.StatusOK {
			_, _ = w.Write([]byte(`{"community":{"packages":[{"uuid":"npm:pkg@1","package":{}}]}}`))
		}
	}))
	defer server.Close()
	worker := newWorker(&fakeStore{}, "token", nil, WithBaseURL(server.URL), WithBatchSize(2), WithRateLimit(2))
	results, err := worker.lookupBatch(context.Background(), tc.reps)
	assertOversizeFallbackResult(t, tc, results, err)
	if calls != tc.wantCount {
		t.Fatalf("HTTP requests = %d, want %d", calls, tc.wantCount)
	}
}

func assertOversizeFallbackResult(t *testing.T, tc oversizeFallbackCase, results []db.PackageReputation, err error) {
	t.Helper()
	if tc.wantError == "" {
		if err != nil || len(results) != 1 || results[0].Name != "pkg" {
			t.Fatalf("lookupBatch() = %+v, %v", results, err)
		}
	} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
		t.Fatalf("lookupBatch() error = %v, want %q", err, tc.wantError)
	}
}
