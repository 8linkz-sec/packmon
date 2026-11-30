//go:build linux

package sbomgen

import (
	"errors"
	"net"
	"path/filepath"
	"syscall"
	"testing"
)

func TestScopedReadRejectsUnixSocketManifest(t *testing.T) {
	root := t.TempDir()
	manifest := filepath.Join(root, "package.json")
	listener, err := net.Listen("unix", manifest)
	if err != nil {
		t.Fatalf("create socket manifest: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	bounds, err := newScanRootBounds(root)
	if err != nil {
		t.Fatalf("newScanRootBounds: %v", err)
	}
	if err := bounds.requireExisting(manifest); err != nil {
		t.Fatalf("requireExisting(socket manifest) = %v, want the path to remain in scope", err)
	}

	if _, err := readFileLimitedScoped(root, manifest, 128, "manifest"); !errors.Is(err, syscall.ENXIO) {
		t.Fatalf("readFileLimitedScoped(socket manifest) = %v, want an open error", err)
	}
}
