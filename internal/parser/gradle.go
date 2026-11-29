package parser

import (
	"fmt"
	"io"
	"strings"

	"github.com/8linkz-sec/packmon/internal/domain"
)

// GradleParser parses gradle.lockfile files. Gradle uses Maven repositories,
// so the ecosystem is EcosystemMaven.
type GradleParser struct{}

func NewGradleParser() *GradleParser {
	return &GradleParser{}
}

func (p *GradleParser) CanParse(filename string) bool {
	return strings.EqualFold(baseFilename(filename), "gradle.lockfile")
}

func (p *GradleParser) Ecosystem() domain.Ecosystem {
	return domain.EcosystemMaven
}

func (p *GradleParser) Parse(r io.Reader) ([]domain.Package, error) {
	scanner := newLineScanner(r)

	type pkgKey struct {
		name    string
		version string
	}
	seen := make(map[pkgKey]int)

	var (
		packages []domain.Package
		errs     []string
		lineNum  int
	)

	for scanner.Scan() {
		lineNum++
		pkg, reason, ok := parseGradlePackageLine(scanner.Text(), lineNum)
		if reason != "" {
			errs = append(errs, reason)
			continue
		}
		if !ok {
			continue
		}
		key := pkgKey{name: pkg.Name, version: pkg.Version}
		if idx, exists := seen[key]; exists {
			if packages[idx].Dev && !pkg.Dev {
				packages[idx].Dev = false
			}
			continue
		}
		seen[key] = len(packages)
		packages = append(packages, pkg)
	}

	if err := scanner.Err(); err != nil {
		return packages, fmt.Errorf("gradle: reading input: %w", err)
	}

	var retErr error
	if len(errs) > 0 {
		retErr = fmt.Errorf("gradle: %d entries skipped: %s", len(errs), strings.Join(errs, "; "))
	}

	return packages, retErr
}

func parseGradlePackageLine(raw string, lineNum int) (domain.Package, string, bool) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") || (strings.HasSuffix(line, "=") && !strings.Contains(line, ":")) {
		return domain.Package{}, "", false
	}
	// Expected format: group:artifact:version=variant(s).
	coordinate, configurations, _ := strings.Cut(line, "=")
	parts := strings.SplitN(coordinate, ":", 3)
	if len(parts) != 3 {
		return domain.Package{}, fmt.Sprintf("line %d: expected group:artifact:version", lineNum), false
	}
	group, artifact, version := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2])
	if group == "" || artifact == "" {
		return domain.Package{}, fmt.Sprintf("line %d: empty group or artifact", lineNum), false
	}
	if version == "" {
		return domain.Package{}, fmt.Sprintf("line %d: missing version", lineNum), false
	}
	return domain.Package{
		Name: group + ":" + artifact, Version: version, Ecosystem: domain.EcosystemMaven,
		Dev: gradleConfigurationsDev(configurations),
	}, "", true
}

func gradleConfigurationsDev(configurations string) bool {
	configurations = strings.TrimSpace(configurations)
	if configurations == "" {
		return false
	}
	hasDev := false
	for _, raw := range strings.Split(configurations, ",") {
		config := strings.ToLower(strings.TrimSpace(raw))
		if config == "" {
			continue
		}
		if strings.Contains(config, "test") || strings.Contains(config, "dev") {
			hasDev = true
			continue
		}
		return false
	}
	return hasDev
}
