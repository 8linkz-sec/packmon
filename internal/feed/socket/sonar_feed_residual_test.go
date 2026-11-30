package socket

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
)

type socketFailingResponseBody struct{ err error }

func (b socketFailingResponseBody) Read([]byte) (int, error) { return 0, b.err }
func (socketFailingResponseBody) Close() error               { return nil }

func TestSocketCheckRejectsUnsupportedAndUnreadableResponses(t *testing.T) {
	t.Parallel()
	job := &db.RefreshJob{Ecosystem: "hex", Name: "pkg"}
	worker := NewWorker(&socketTestStore{}, "token", nil)
	if err := worker.checkPackage(context.Background(), job); err == nil || !strings.Contains(err.Error(), "unsupported ecosystem") {
		t.Fatalf("checkPackage(unsupported) error = %v", err)
	}

	job.Ecosystem = "npm"
	worker.baseURL = "://bad"
	if err := worker.checkPackage(context.Background(), job); err == nil || !strings.Contains(err.Error(), "create request") {
		t.Fatalf("checkPackage(bad URL) error = %v", err)
	}

	readErr := errors.New("response body interrupted")
	worker = NewWorker(&socketTestStore{}, "token", nil, WithHTTPClient(&http.Client{
		Transport: socketRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: socketFailingResponseBody{err: readErr}}, nil
		}),
	}))
	if err := worker.checkPackage(context.Background(), job); !errors.Is(err, readErr) {
		t.Fatalf("checkPackage(unreadable body) error = %v", err)
	}
}

func TestSocketCompletionFailureIsLoggedForSkippedAndCheckedJobs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		job      db.RefreshJob
		excluded []string
	}{
		{"private namespace", db.RefreshJob{ID: 31, Ecosystem: "npm", Name: "@private/pkg"}, []string{"npm/@private/"}},
		{"checked package", db.RefreshJob{ID: 32, Ecosystem: "npm", Name: "pkg"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			completeErr := errors.New("queue completion failed")
			store := &socketTestStore{job: &tc.job, completeErr: completeErr}
			worker := NewWorker(store, "token", slog.New(slog.NewTextHandler(&logs, nil)),
				WithExcludedNamespaces(tc.excluded), WithHTTPClient(&http.Client{Transport: socketRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: http.NoBody}, nil
				})}))
			if !worker.processNextJobWithoutReset(context.Background()) {
				t.Fatal("worker made no queue progress")
			}
			if len(store.completed) != 1 || store.completed[0].id != tc.job.ID {
				t.Fatalf("completed jobs = %+v", store.completed)
			}
			if !strings.Contains(logs.String(), "failed to complete job") || !strings.Contains(logs.String(), "queue completion failed") {
				t.Fatalf("completion failure not logged: %s", logs.String())
			}
		})
	}
}
