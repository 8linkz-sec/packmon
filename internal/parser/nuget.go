package parser

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/8linkz-sec/packmon/internal/domain"
	"github.com/8linkz-sec/packmon/internal/packageid"
)

// NuGetParser parses packages.lock.json files (NuGet/.NET ecosystem).
type NuGetParser struct{}

// nugetLockFile represents the top-level structure of packages.lock.json.
// The "dependencies" key maps target framework monikers (e.g. "net8.0") to
// a map of package name -> package metadata.
type nugetLockFile struct {
	Version      int                                     `json:"version"`
	Dependencies map[string]map[string]nugetPackageEntry `json:"dependencies"`
}

// nugetPackageEntry represents a single package entry inside a framework group.
type nugetPackageEntry struct {
	Type     string `json:"type"`
	Resolved string `json:"resolved"`
}

func NewNuGetParser() *NuGetParser {
	return &NuGetParser{}
}

func (p *NuGetParser) CanParse(filename string) bool {
	return strings.EqualFold(baseFilename(filename), "packages.lock.json")
}

func (p *NuGetParser) Ecosystem() domain.Ecosystem {
	return domain.EcosystemNuGet
}

func (p *NuGetParser) Parse(r io.Reader) ([]domain.Package, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("nuget: reading input: %w", err)
	}

	var lockFile nugetLockFile
	if err := json.Unmarshal(data, &lockFile); err != nil {
		return nil, fmt.Errorf("nuget: parsing JSON: %w", err)
	}

	packages, errs := collectNuGetPackages(lockFile.Dependencies)

	var retErr error
	if len(errs) > 0 {
		retErr = fmt.Errorf("nuget: %d entries skipped: %s", len(errs), strings.Join(errs, "; "))
	}

	return packages, retErr
}

type nugetPackageKey struct {
	name    string
	version string
}

func collectNuGetPackages(dependencies map[string]map[string]nugetPackageEntry) ([]domain.Package, []string) {
	seen := make(map[nugetPackageKey]struct{})
	var packages []domain.Package
	var errs []string
	for framework, deps := range dependencies {
		for name, entry := range deps {
			pkg, reason, ok := nugetPackageFromEntry(framework, name, entry)
			if reason != "" {
				errs = append(errs, reason)
				continue
			}
			if !ok {
				continue
			}
			key := nugetPackageKey{name: pkg.Name, version: pkg.Version}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			packages = append(packages, pkg)
		}
	}
	return packages, errs
}

func nugetPackageFromEntry(framework, name string, entry nugetPackageEntry) (domain.Package, string, bool) {
	canonicalName := packageid.NormalizeName(string(domain.EcosystemNuGet), name)
	if canonicalName == "" {
		return domain.Package{}, fmt.Sprintf("framework %s: empty package name", framework), false
	}
	if nugetEntryIsProjectReference(entry.Type) {
		return domain.Package{}, "", false
	}
	if entry.Resolved == "" {
		return domain.Package{}, fmt.Sprintf("framework %s: missing resolved version", framework), false
	}
	return domain.Package{Name: canonicalName, Version: entry.Resolved, Ecosystem: domain.EcosystemNuGet}, "", true
}

func nugetEntryIsProjectReference(entryType string) bool {
	entryType = strings.ToLower(strings.TrimSpace(entryType))
	return entryType == "project" || entryType == "projectreference"
}
