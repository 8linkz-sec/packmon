package httpclient

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSafeRedirectPolicy(t *testing.T) {
	mustURL := func(raw string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse URL %q: %v", raw, err)
		}
		return u
	}
	req := func(raw string) *http.Request {
		return &http.Request{URL: mustURL(raw), Header: make(http.Header)}
	}

	t.Run("allows initial request and missing URL context", func(t *testing.T) {
		assertSafeRedirectInitialRequests(t, req)
	})

	t.Run("stops long redirect chains", func(t *testing.T) {
		assertSafeRedirectChainLimit(t, req)
	})

	t.Run("rejects https to http downgrade", func(t *testing.T) {
		assertSafeRedirectDowngrade(t, req)
	})

	t.Run("strips authorization across origins", func(t *testing.T) {
		assertSafeRedirectStripsCrossOriginAuth(t, req)
	})

	t.Run("preserves authorization on same origin", func(t *testing.T) {
		assertSafeRedirectPreservesSameOriginAuth(t, req)
	})
}

func assertSafeRedirectInitialRequests(t *testing.T, req func(string) *http.Request) {
	t.Helper()
	if err := SafeRedirectPolicy(req("https://example.test/a"), nil); err != nil {
		t.Fatalf("initial redirect error = %v", err)
	}
	if err := SafeRedirectPolicy(nil, []*http.Request{req("https://example.test/a")}); err != nil {
		t.Fatalf("nil request error = %v", err)
	}
}

func assertSafeRedirectChainLimit(t *testing.T, req func(string) *http.Request) {
	t.Helper()
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = req("https://example.test/a")
	}
	if err := SafeRedirectPolicy(req("https://example.test/b"), via); err == nil || !strings.Contains(err.Error(), "10 redirects") {
		t.Fatalf("long chain error = %v, want 10 redirects", err)
	}
}

func assertSafeRedirectDowngrade(t *testing.T, req func(string) *http.Request) {
	t.Helper()
	if err := SafeRedirectPolicy(req("http://example.test/b"), []*http.Request{req("https://example.test/a")}); err == nil || !strings.Contains(err.Error(), "https to http") {
		t.Fatalf("downgrade error = %v, want refusal", err)
	}
}

func assertSafeRedirectStripsCrossOriginAuth(t *testing.T, req func(string) *http.Request) {
	t.Helper()
	next := req("https://other.test/b")
	next.Header.Set("Authorization", "Bearer secret")
	if err := SafeRedirectPolicy(next, []*http.Request{req("https://example.test/a")}); err != nil {
		t.Fatalf("cross-origin redirect error = %v", err)
	}
	if got := next.Header.Get("Authorization"); got != "" {
		t.Fatalf("Authorization after cross-origin redirect = %q, want empty", got)
	}
}

func assertSafeRedirectPreservesSameOriginAuth(t *testing.T, req func(string) *http.Request) {
	t.Helper()
	next := req("https://example.test/b")
	next.Header.Set("Authorization", "Bearer secret")
	if err := SafeRedirectPolicy(next, []*http.Request{req("https://example.test/a")}); err != nil {
		t.Fatalf("same-origin redirect error = %v", err)
	}
	if got := next.Header.Get("Authorization"); got != "Bearer secret" {
		t.Fatalf("Authorization after same-origin redirect = %q", got)
	}
}

func TestCloneWithSafeRedirectPolicy(t *testing.T) {
	mustURL := func(raw string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse URL %q: %v", raw, err)
		}
		return u
	}

	t.Run("clones client and installs safe policy", func(t *testing.T) {
		original := &http.Client{}
		client := CloneWithSafeRedirectPolicy(original)
		if client == original {
			t.Fatal("CloneWithSafeRedirectPolicy returned original client, want shallow copy")
		}
		if err := client.CheckRedirect(
			&http.Request{URL: mustURL("http://example.test/next")},
			[]*http.Request{{URL: mustURL("https://example.test/start")}},
		); err == nil || !strings.Contains(err.Error(), "https to http") {
			t.Fatalf("CheckRedirect() error = %v, want HTTPS downgrade refusal", err)
		}
	})

	t.Run("installs safe policy for nil client", func(t *testing.T) {
		client := CloneWithSafeRedirectPolicy(nil)
		if client == nil {
			t.Fatal("CloneWithSafeRedirectPolicy(nil) = nil")
		}
		if err := client.CheckRedirect(
			&http.Request{URL: mustURL("http://example.test/next")},
			[]*http.Request{{URL: mustURL("https://example.test/start")}},
		); err == nil || !strings.Contains(err.Error(), "https to http") {
			t.Fatalf("CheckRedirect() error = %v, want HTTPS downgrade refusal", err)
		}
	})

	t.Run("chains existing and safe policies without mutating original", func(t *testing.T) {
		assertCloneChainsRedirectPolicies(t, mustURL)
	})

	t.Run("returns existing policy error before shared policy", func(t *testing.T) {
		wantErr := errors.New("existing redirect rejected")
		client := CloneWithSafeRedirectPolicy(&http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return wantErr
			},
		})

		err := client.CheckRedirect(
			&http.Request{URL: mustURL("http://example.test/next")},
			[]*http.Request{{URL: mustURL("https://example.test/start")}},
		)
		if !errors.Is(err, wantErr) {
			t.Fatalf("CheckRedirect() error = %v, want existing policy error", err)
		}
	})
}

func assertCloneChainsRedirectPolicies(t *testing.T, mustURL func(string) *url.URL) {
	t.Helper()
	existingCalls := 0
	original := &http.Client{
		Transport: http.DefaultTransport,
		Timeout:   3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			existingCalls++
			return nil
		},
	}
	client := CloneWithSafeRedirectPolicy(original)
	if client == original {
		t.Fatal("CloneWithSafeRedirectPolicy returned original client, want shallow copy")
	}
	if client.Transport != original.Transport || client.Timeout != original.Timeout {
		t.Fatalf("clone fields = (%T, %v), want original fields (%T, %v)", client.Transport, client.Timeout, original.Transport, original.Timeout)
	}

	originalNext := &http.Request{
		URL:    mustURL("http://other.test/next"),
		Header: http.Header{"Authorization": {"Bearer secret"}},
	}
	if err := original.CheckRedirect(
		originalNext,
		[]*http.Request{{URL: mustURL("https://example.test/start")}},
	); err != nil {
		t.Fatalf("original CheckRedirect() error = %v", err)
	}
	if got := originalNext.Header.Get("Authorization"); got != "Bearer secret" {
		t.Fatalf("original policy Authorization = %q, want unchanged", got)
	}

	crossOrigin := &http.Request{
		URL:    mustURL("https://other.test/next"),
		Header: http.Header{"Authorization": {"Bearer secret"}},
	}
	if err := client.CheckRedirect(
		crossOrigin,
		[]*http.Request{{URL: mustURL("https://example.test/start")}},
	); err != nil {
		t.Fatalf("chained cross-origin CheckRedirect() error = %v", err)
	}
	if got := crossOrigin.Header.Get("Authorization"); got != "" {
		t.Fatalf("chained cross-origin Authorization = %q, want empty", got)
	}

	if err := client.CheckRedirect(
		&http.Request{URL: mustURL("http://example.test/next")},
		[]*http.Request{{URL: mustURL("https://example.test/start")}},
	); err == nil || !strings.Contains(err.Error(), "https to http") {
		t.Fatalf("chained downgrade error = %v, want HTTPS downgrade refusal", err)
	}
	if existingCalls != 3 {
		t.Fatalf("existing policy calls = %d, want 3", existingCalls)
	}
}
