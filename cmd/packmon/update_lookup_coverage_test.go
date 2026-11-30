package main

import (
	"context"
	"net/http"
	"net/http/httptest"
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
