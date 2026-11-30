package web

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestSearchAndFeedsKeepDistinctHTMXHeaderMatching(t *testing.T) {
	search := httptest.NewRecorder()
	searchRequest := httptest.NewRequest(http.MethodGet, "/search?q=example", nil)
	searchRequest.Header.Set("HX-Request", " TRUE ")
	HandleSearch(&mockStore{}, testRenderer(), discardLogger())(search, searchRequest)
	if search.Code != http.StatusOK || !strings.Contains(search.Body.String(), "<!DOCTYPE html>") {
		t.Fatalf("search with nonexact HX-Request = %d, full=%v; want full page", search.Code, strings.Contains(search.Body.String(), "<!DOCTYPE html>"))
	}

	feeds := httptest.NewRecorder()
	feedsRequest := httptest.NewRequest(http.MethodGet, "/feeds?partial=status", nil)
	feedsRequest.Header.Set("HX-Request", " TRUE ")
	HandleFeeds(&mockStore{}, testRenderer(), discardLogger())(feeds, feedsRequest)
	if feeds.Code != http.StatusOK || strings.Contains(feeds.Body.String(), "<!DOCTYPE html>") {
		t.Fatalf("feeds with normalized HX-Request = %d, full=%v; want partial", feeds.Code, strings.Contains(feeds.Body.String(), "<!DOCTYPE html>"))
	}
}

func TestSearchPartialRenderFailureKeepsGenericResponseAndLogLabel(t *testing.T) {
	renderer := NewRendererWithLayoutLinks(fstest.MapFS{
		"templates/layout.html": {Data: []byte(`{{define "layout"}}{{template "content" .}}{{end}}`)},
	}, false, LayoutLinks{})
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/search?q=example", nil)
	req.Header.Set("HX-Request", "true")
	HandleSearch(&mockStore{}, renderer, logger)(rec, req)
	if rec.Code != http.StatusInternalServerError || rec.Body.String() != "internal server error\n" {
		t.Fatalf("render failure = %d, %q; want generic 500", rec.Code, rec.Body.String())
	}
	if !strings.Contains(logs.String(), "search: partial render failed") {
		t.Fatalf("render failure log = %q; want search partial label", logs.String())
	}
}
