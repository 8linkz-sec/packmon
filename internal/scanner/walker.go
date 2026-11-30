// Package scanner provides directory walking and orchestration for
// dependency scanning.
package scanner

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/8linkz-sec/packmon/internal/parser"
)

// LockFile represents a discovered lock file on disk.
type LockFile struct {
	// Path is the absolute path to the lock file.
	Path string
	// RelPath is the path relative to the walk root.
	RelPath string
	// Parser is the parser that can handle this file.
	Parser parser.Parser
}

// Walker recursively searches a directory tree for lock files that can be
// parsed by the provided registry.
type Walker struct {
	registry   *parser.Registry
	maxDepth   int
	ecosystems map[string]struct{} // nil means all
}

type walkDirFunc func(root string, fn fs.WalkDirFunc) error

// NewWalker creates a Walker. If ecosystems is empty, all ecosystems are
// included.
func NewWalker(reg *parser.Registry, maxDepth int, ecosystems []string) *Walker {
	var ecoFilter map[string]struct{}
	if len(ecosystems) > 0 {
		ecoFilter = make(map[string]struct{}, len(ecosystems))
		for _, e := range ecosystems {
			ecoFilter[strings.ToLower(strings.TrimSpace(e))] = struct{}{}
		}
	}
	return &Walker{
		registry:   reg,
		maxDepth:   maxDepth,
		ecosystems: ecoFilter,
	}
}

// Walk discovers lock files under root up to maxDepth levels deep.
// It skips hidden directories (starting with ".") and common vendor/node_modules
// directories.
func (w *Walker) Walk(root string) ([]LockFile, error) {
	return w.walk(root, filepath.WalkDir)
}

func (w *Walker) walk(root string, walkDir walkDirFunc) ([]LockFile, error) {
	return w.walkWithRootResolver(root, walkDir, filepath.Abs)
}

func (w *Walker) walkWithRootResolver(root string, walkDir walkDirFunc, resolveRoot func(string) (string, error)) ([]LockFile, error) {
	absRoot, err := resolveRoot(root)
	if err != nil {
		return nil, err
	}

	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, &fs.PathError{Op: "walk", Path: absRoot, Err: fs.ErrInvalid}
	}

	var files []LockFile
	rootDepth := strings.Count(filepath.ToSlash(absRoot), "/")

	err = walkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		file, found, err := w.walkEntry(absRoot, rootDepth, path, d, walkErr)
		if found {
			files = append(files, file)
		}
		return err
	})

	return files, err
}

func (w *Walker) walkEntry(root string, rootDepth int, path string, d fs.DirEntry, walkErr error) (LockFile, bool, error) {
	if walkErr != nil {
		return LockFile{}, false, walkInputError(root, path, walkErr)
	}
	if d.IsDir() {
		return LockFile{}, false, w.walkDirectory(path, d.Name(), rootDepth)
	}
	p := w.registry.ParserFor(path)
	if p == nil {
		return LockFile{}, false, nil
	}
	if w.ecosystems != nil {
		eco := strings.ToLower(string(p.Ecosystem()))
		if _, ok := w.ecosystems[eco]; !ok {
			return LockFile{}, false, nil
		}
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = path
	}
	return LockFile{Path: path, RelPath: filepath.ToSlash(rel), Parser: p}, true, nil
}

func (w *Walker) walkDirectory(path, name string, rootDepth int) error {
	// Hidden directories are skipped except .github, which holds workflows.
	if name != "." && name != ".github" && strings.HasPrefix(name, ".") {
		return fs.SkipDir
	}
	if name == "node_modules" || name == "vendor" || name == "__pycache__" {
		return fs.SkipDir
	}
	depth := strings.Count(filepath.ToSlash(path), "/") - rootDepth
	if depth > w.maxDepth {
		return fs.SkipDir
	}
	return nil
}

func walkInputError(root, path string, cause error) error {
	display := filepath.ToSlash(path)
	if rel, err := filepath.Rel(root, path); err == nil && rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".." {
		display = filepath.ToSlash(rel)
	}
	return fmt.Errorf("discover input %s: %w", display, cause)
}
