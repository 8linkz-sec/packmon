//go:build linux

package feed

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadRootFileLimitedRejectsOversizedStream(t *testing.T) {
	rootPath := t.TempDir()
	pipePath := filepath.Join(rootPath, "advisory.pipe")
	if err := syscall.Mkfifo(pipePath, 0o600); err != nil {
		t.Fatalf("create named pipe: %v", err)
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		t.Fatalf("open root: %v", err)
	}
	defer func() { _ = root.Close() }()

	written := make(chan error, 1)
	go func() {
		writer, err := os.OpenFile(pipePath, os.O_WRONLY, 0) // #nosec G304 -- test opens the named pipe it created under t.TempDir.
		if err == nil {
			_, err = writer.Write([]byte("12345"))
			_ = writer.Close()
		}
		written <- err
	}()

	data, err := ReadRootFileLimited(root, "advisory.pipe", 4)
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum advisory JSON size") || data != nil {
		t.Fatalf("ReadRootFileLimited(oversized stream) = %q, %v; want size error and no data", data, err)
	}
	select {
	case err := <-written:
		if err != nil {
			t.Fatalf("write named pipe: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("named-pipe writer did not finish")
	}
}
