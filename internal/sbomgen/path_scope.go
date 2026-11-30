package sbomgen

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var errScanRootEscape = errors.New("path escapes scan root")

type scanRootBounds struct {
	absRoot  string
	realRoot string
}

func newScanRootBounds(root string) (scanRootBounds, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return scanRootBounds{}, err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return scanRootBounds{}, err
	}
	return scanRootBounds{
		absRoot:  filepath.Clean(absRoot),
		realRoot: filepath.Clean(realRoot),
	}, nil
}

func (b scanRootBounds) enabled() bool {
	return strings.TrimSpace(b.absRoot) != ""
}

func (b scanRootBounds) requireExisting(path string) error {
	_, err := b.scopedRelativePath(path, true)
	return err
}

func (b scanRootBounds) requireDerived(path string) error {
	_, err := b.scopedRelativePath(path, false)
	return err
}

func (b scanRootBounds) scopedRelativePath(path string, existing bool) (string, error) {
	if !b.enabled() {
		return "", nil
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	absPath = filepath.Clean(absPath)
	rel, err := filepath.Rel(b.absRoot, absPath)
	if err != nil || !relWithinRoot(rel) {
		return "", b.escapeError(path)
	}

	realPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		if existing || !os.IsNotExist(err) {
			return "", err
		}
		return rel, nil
	}
	if !pathWithinRoot(b.realRoot, realPath) {
		return "", b.escapeError(path)
	}
	return rel, nil
}

func (b scanRootBounds) escapeError(path string) error {
	display := filepath.ToSlash(relDisplay(b.absRoot, path))
	return fmt.Errorf("%s escapes scan root: %w", display, errScanRootEscape)
}

func pathWithinRoot(root, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	return err == nil && relWithinRoot(rel)
}

func relWithinRoot(rel string) bool {
	if rel == "." {
		return true
	}
	return rel != ".." &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator)) &&
		!filepath.IsAbs(rel)
}

func readAutoSBOMManifestScoped(root, path string) ([]byte, error) {
	if strings.TrimSpace(root) == "" {
		return readAutoSBOMManifest(path)
	}
	return readFileLimitedScoped(root, path, maxAutoSBOMManifestBytes, "auto-SBOM manifest")
}

func readFileLimitedScoped(root, path string, maxBytes int, label string) ([]byte, error) {
	bounds, err := newScanRootBounds(root)
	if err != nil {
		return nil, err
	}
	rel, err := bounds.scopedRelativePath(path, true)
	if err != nil {
		return nil, err
	}

	rootHandle, err := os.OpenRoot(bounds.absRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rootHandle.Close() }()

	file, err := rootHandle.Open(filepath.Clean(rel))
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	return readOpenedFileLimited(file, filepath.ToSlash(rel), maxBytes, label)
}
