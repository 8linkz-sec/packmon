package dockerimage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type Kind string

const (
	KindDockerfile Kind = "dockerfile"
	KindCompose    Kind = "compose"
)

// File is a discovered Docker inventory input with its absolute path, display
// path relative to the root, and parser kind.
type File struct {
	Path    string
	RelPath string
	Kind    Kind
}

var walkDockerInventoryDir = filepath.WalkDir

// DiscoverFilesWithWarnings returns Docker inventory files below root up to
// maxDepth and reports non-fatal walk warnings. It skips hidden directories
// except .github plus common dependency caches such as node_modules, vendor,
// and __pycache__.
func DiscoverFilesWithWarnings(root string, maxDepth int) ([]File, []string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, err
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		return nil, nil, &fs.PathError{Op: "walk", Path: absRoot, Err: fs.ErrInvalid}
	}

	walk := &dockerInventoryWalk{
		root: absRoot, rootDepth: strings.Count(filepath.ToSlash(absRoot), "/"), maxDepth: maxDepth,
	}
	err = walkDockerInventoryDir(absRoot, walk.visit)
	return walk.files, walk.warnings, err
}

type dockerInventoryWalk struct {
	root      string
	rootDepth int
	maxDepth  int
	files     []File
	warnings  []string
}

func (w *dockerInventoryWalk) visit(path string, d fs.DirEntry, walkErr error) error {
	if walkErr != nil {
		w.warnings = append(w.warnings, dockerInventoryWalkWarning(w.root, path, walkErr))
		if d != nil && d.IsDir() {
			return fs.SkipDir
		}
		return nil
	}
	if d.IsDir() {
		return w.visitDir(path, d.Name())
	}
	kind, ok := classifyFile(filepath.Base(path))
	if !ok {
		return nil
	}
	rel, err := filepath.Rel(w.root, path)
	if err != nil {
		w.warnings = append(w.warnings, dockerInventoryWalkWarning(w.root, path, errors.New("cannot make path relative to scan root")))
		return nil
	}
	relPath, err := cleanDockerInventoryRelPath(rel)
	if err != nil {
		w.warnings = append(w.warnings, err.Error())
		return nil
	}
	w.files = append(w.files, File{Path: path, RelPath: filepath.ToSlash(relPath), Kind: kind})
	return nil
}

func (w *dockerInventoryWalk) visitDir(path, name string) error {
	if name != "." && name != ".github" && strings.HasPrefix(name, ".") {
		return fs.SkipDir
	}
	if name == "node_modules" || name == "vendor" || name == "__pycache__" {
		return fs.SkipDir
	}
	depth := strings.Count(filepath.ToSlash(path), "/") - w.rootDepth
	if depth > w.maxDepth {
		return fs.SkipDir
	}
	return nil
}

func cleanDockerInventoryRelPath(rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == "." || !filepath.IsLocal(clean) {
		return "", fmt.Errorf("%s: escapes scan root", dockerInventoryRelDisplay(filepath.Base(clean)))
	}
	return clean, nil
}

func dockerInventoryRelDisplay(rel string) string {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if strings.TrimSpace(clean) == "" || clean == "." {
		return "docker-inventory-file"
	}
	if filepath.IsAbs(clean) {
		base := filepath.Base(clean)
		if strings.TrimSpace(base) == "" || base == "." || base == string(filepath.Separator) {
			return "docker-inventory-file"
		}
		return filepath.ToSlash(base)
	}
	return filepath.ToSlash(clean)
}

func dockerInventoryWalkWarning(root, path string, cause error) string {
	display := dockerInventoryRelDisplay(filepath.Base(path))
	if rel, err := filepath.Rel(root, path); err == nil {
		switch {
		case rel == ".":
			display = dockerInventoryRelDisplay(rel)
		case rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)):
			display = filepath.ToSlash(rel)
		}
	}
	if pathErr, ok := cause.(*fs.PathError); ok {
		return fmt.Sprintf("%s: %v", display, pathErr.Err)
	}
	return fmt.Sprintf("%s: %v", display, cause)
}

func classifyFile(base string) (Kind, bool) {
	lower := strings.ToLower(base)
	switch lower {
	case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
		return KindCompose, true
	}
	if base == "Dockerfile" || strings.HasPrefix(base, "Dockerfile.") {
		return KindDockerfile, true
	}
	return "", false
}
