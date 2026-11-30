package envfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAtomicPostCreateFailuresPreserveTargetAndRemoveTemp(t *testing.T) {
	for _, test := range []struct {
		name string
		fail func(*atomicFileOps, error)
	}{
		{"write", func(ops *atomicFileOps, failure error) {
			ops.write = func(*os.File, []byte) (int, error) { return 0, failure }
		}},
		{"close", func(ops *atomicFileOps, failure error) {
			ops.close = func(file *os.File) error {
				if err := file.Close(); err != nil {
					return err
				}
				return failure
			}
		}},
		{"chmod", func(ops *atomicFileOps, failure error) {
			ops.chmod = func(string, os.FileMode) error { return failure }
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			target := filepath.Join(root, ".env")
			if err := os.WriteFile(target, []byte("original\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			failure := errors.New(test.name + " failed")
			ops := defaultAtomicFileOps()
			test.fail(&ops, failure)
			if err := writeAtomicWithOps(target, []byte("replacement\n"), 0o600, ops); !errors.Is(err, failure) {
				t.Fatalf("writeAtomicWithOps() error = %v; want %v", err, failure)
			}
			content, err := os.ReadFile(target) // #nosec G304 -- temp directory path created by this test.
			if err != nil || string(content) != "original\n" {
				t.Fatalf("target after failure = %q, %v; want original", content, err)
			}
			matches, err := filepath.Glob(filepath.Join(root, ".env-*.tmp"))
			if err != nil || len(matches) != 0 {
				t.Fatalf("temporary files after failure = %v, %v; want none", matches, err)
			}
		})
	}
}
