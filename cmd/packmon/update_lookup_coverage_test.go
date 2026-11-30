package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

type registryResponseCase struct {
	name   string
	status int
	body   string
}

func TestRegistryLatestLookupRejectsUnavailableAndInvalidMetadata(t *testing.T) {
	for _, tc := range []registryResponseCase{
		{name: "unavailable", status: http.StatusServiceUnavailable},
		{name: "malformed", status: http.StatusOK, body: "{"},
		{name: "no versions", status: http.StatusOK, body: `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertRegistryResponseRejected(t, tc)
		})
	}
}

func assertRegistryResponseRejected(t *testing.T, tc registryResponseCase) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(tc.status)
		_, _ = w.Write([]byte(tc.body))
	}))
	defer server.Close()

	if _, ok := fetchNPMMetadataFromBase(context.Background(), server.URL, "package"); ok {
		t.Fatal("npm metadata was accepted despite invalid registry response")
	}
	if tc.status != http.StatusOK {
		if got := fetchPyPILatestFromBase(context.Background(), server.URL, "package"); got != "" {
			t.Fatalf("PyPI latest = %q, want unknown", got)
		}
	}
	if tc.name != "no versions" {
		if got := fetchGoLatestFromBase(context.Background(), server.URL, "github.com/acme/lib"); got != "" {
			t.Fatalf("Go latest = %q, want unknown", got)
		}
	}
}

func TestRegistryLatestLookupUnavailableAcrossEcosystems(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "registry unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)

	cases := []struct {
		name  string
		fetch func(context.Context, string) string
	}{
		{"crates", func(ctx context.Context, base string) string { return fetchCratesLatestFromBase(ctx, base, "serde") }},
		{"nuget", func(ctx context.Context, base string) string {
			return fetchNuGetLatestFromBase(ctx, base, "Newtonsoft.Json")
		}},
		{"chocolatey", func(ctx context.Context, base string) string {
			return fetchChocolateyLatestFromFeeds(ctx, []string{" ", base}, "git")
		}},
		{"rubygems", func(ctx context.Context, base string) string { return fetchRubyGemsLatestFromBase(ctx, base, "rake") }},
		{"packagist", func(ctx context.Context, base string) string {
			return fetchPackagistLatestFromBase(ctx, base, "vendor/package")
		}},
		{"pub", func(ctx context.Context, base string) string { return fetchPubLatestFromBase(ctx, base, "http") }},
		{"hex", func(ctx context.Context, base string) string { return fetchHexLatestFromBase(ctx, base, "plug") }},
		{"cran", func(ctx context.Context, base string) string { return fetchCRANLatestFromBase(ctx, base, "ggplot2") }},
		{"cocoapods", func(ctx context.Context, base string) string {
			return fetchCocoaPodsLatestFromBase(ctx, base, "Alamofire")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := requests.Load()
			ctx, phase := withRegistryLookupPhase(context.Background(), 0)
			if got := tc.fetch(ctx, server.URL); got != "" {
				t.Fatalf("latest version = %q after HTTP 503, want unknown", got)
			}
			if got := requests.Load() - before; got != 1 {
				t.Fatalf("registry requests = %d, want one failed request", got)
			}
			if got := phase.refusedCount(); got != 1 {
				t.Fatalf("refused requests = %d, want one for the user warning", got)
			}
		})
	}
}
