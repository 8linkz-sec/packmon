package web

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
)

func TestMissingStaticAssetUsesUnversionedURL(t *testing.T) {
	versions := newStaticAssetVersions(fstest.MapFS{})
	if got := versions.URL("/static/missing.css"); got != "/static/missing.css" {
		t.Fatalf("URL(missing asset) = %q, want unversioned path", got)
	}
}

type stagedAssetFS struct {
	fstest.MapFS
	entered chan int
	release [2]chan struct{}
	reads   atomic.Int32
}

func (s *stagedAssetFS) ReadFile(name string) ([]byte, error) {
	if name != "static/app.css" {
		return fs.ReadFile(s.MapFS, name)
	}
	call := int(s.reads.Add(1))
	s.entered <- call
	<-s.release[call-1]
	if call == 1 {
		return []byte("first body"), nil
	}
	return []byte("second body"), nil
}

func TestConcurrentStaticAssetMissesUseFirstCachedVersion(t *testing.T) {
	assets := &stagedAssetFS{
		MapFS:   fstest.MapFS{"static/app.css": {Data: []byte("initial body")}},
		entered: make(chan int, 2),
		release: [2]chan struct{}{make(chan struct{}), make(chan struct{})},
	}
	versions := newStaticAssetVersions(assets)
	firstOpen, secondOpen := true, true
	defer func() {
		if firstOpen {
			close(assets.release[0])
		}
		if secondOpen {
			close(assets.release[1])
		}
	}()
	first := make(chan string, 1)
	second := make(chan string, 1)
	go func() { first <- versions.version("static/app.css") }()
	awaitAssetRead(t, assets.entered, 1)
	go func() { second <- versions.version("static/app.css") }()
	awaitAssetRead(t, assets.entered, 2)

	close(assets.release[0])
	firstOpen = false
	firstVersion := awaitAssetVersion(t, first)
	close(assets.release[1])
	secondOpen = false
	secondVersion := awaitAssetVersion(t, second)
	wantSum := sha256.Sum256([]byte("first body"))
	want := hex.EncodeToString(wantSum[:])[:staticAssetVersionLength]
	if firstVersion != want || secondVersion != want {
		t.Fatalf("concurrent versions = %q, %q, want cached first version %q", firstVersion, secondVersion, want)
	}
}

func awaitAssetRead(t *testing.T, entered <-chan int, want int) {
	t.Helper()
	select {
	case got := <-entered:
		if got != want {
			t.Fatalf("asset read order = %d, want %d", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("asset read %d did not start", want)
	}
}

func awaitAssetVersion(t *testing.T, result <-chan string) string {
	t.Helper()
	select {
	case version := <-result:
		return version
	case <-time.After(5 * time.Second):
		t.Fatal("asset version read did not finish")
		return ""
	}
}

func TestLayoutDirectionHandlesPointerAndMapBoundaries(t *testing.T) {
	type page struct{ LayoutDir string }
	for _, testCase := range []struct {
		name string
		data any
		want string
	}{
		{name: "pointer", data: &page{LayoutDir: "rtl"}, want: "rtl"},
		{name: "typed nil pointer", data: (*page)(nil), want: "ltr"},
		{name: "non-string map key", data: map[int]string{1: "rtl"}, want: "ltr"},
		{name: "non-string map value", data: map[string]any{"LayoutDir": 42}, want: "ltr"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if got := layoutDir(testCase.data); got != testCase.want {
				t.Fatalf("layoutDir() = %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestFeedModeLabelTreatsNilAndBlankAsUnknown(t *testing.T) {
	for _, mode := range []any{nil, "  "} {
		if got := feedModeLabel(mode); got != "Unknown" {
			t.Errorf("feedModeLabel(%v) = %q, want Unknown", mode, got)
		}
	}
}

func TestAdminAlertWithoutVariantUsesDefaultPresentation(t *testing.T) {
	alert := adminAlertViewFor(map[string]any{"Live": true})
	if alert.Variant != "default" || alert.ContainerClass != "pm-alert-default" || alert.IconClass != "pm-alert-icon-default" {
		t.Fatalf("adminAlertViewFor(no variant) = %+v, want default presentation", alert)
	}
	if alert.Role != "status" || alert.AriaLive != "polite" {
		t.Fatalf("adminAlertViewFor(no variant) live attributes = %q, %q", alert.Role, alert.AriaLive)
	}
}

func TestTruncateWithZeroLimitReturnsEmptyString(t *testing.T) {
	if got := truncate("visible text", 0); got != "" {
		t.Fatalf("truncate(zero limit) = %q, want empty string", got)
	}
}
