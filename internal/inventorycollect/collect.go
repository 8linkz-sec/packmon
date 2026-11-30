// Package inventorycollect coordinates bounded inventory discovery and parsing.
package inventorycollect

import (
	"os"
	"path/filepath"

	"github.com/8linkz-sec/packmon/internal/ioutils"
)

// Result preserves the discovery and parse diagnostics alongside collected items.
type Result[T any] struct {
	Items             []T
	ParseErrors       []string
	DiscoveryWarnings []string
	Files             int
}

// Collect opens a confined root once and parses each discovered file without
// letting one malformed inventory file suppress healthy siblings.
func Collect[F, T any](root string, maxDepth int, discover func(string, int) ([]F, []string, error), parse func(*os.Root, F) ([]T, error), dedup func([]T) []T) (Result[T], error) {
	return collectWithRootResolver(root, maxDepth, discover, parse, dedup, filepath.Abs)
}

func collectWithRootResolver[F, T any](root string, maxDepth int, discover func(string, int) ([]F, []string, error), parse func(*os.Root, F) ([]T, error), dedup func([]T) []T, resolveRoot func(string) (string, error)) (Result[T], error) {
	files, warnings, err := discover(root, maxDepth)
	if err != nil {
		return Result[T]{}, err
	}
	absRoot, err := resolveRoot(root)
	if err != nil {
		return Result[T]{}, err
	}
	rootHandle, err := os.OpenRoot(absRoot)
	if err != nil {
		return Result[T]{}, err
	}
	defer ioutils.CloseSilently(rootHandle)

	result := Result[T]{Files: len(files), DiscoveryWarnings: warnings}
	for _, file := range files {
		items, parseErr := parse(rootHandle, file)
		if parseErr != nil {
			result.ParseErrors = append(result.ParseErrors, parseErr.Error())
			continue
		}
		result.Items = append(result.Items, items...)
	}
	result.Items = dedup(result.Items)
	return result, nil
}
