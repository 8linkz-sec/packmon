package parser

import (
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/8linkz-sec/packmon/internal/domain"
)

// GemParser parses Gemfile.lock files (Ruby/Gem ecosystem).
type GemParser struct{}

// gemSpecLine matches lines like "    nokogiri (1.16.5)" in the GEM > specs section.
// The package name is captured in group 1, the version in group 2.
var gemSpecLine = regexp.MustCompile(`^\s{4}(\S+)\s+\(([^)]+)\)$`)

func NewGemParser() *GemParser {
	return &GemParser{}
}

func (p *GemParser) CanParse(filename string) bool {
	return strings.EqualFold(baseFilename(filename), "Gemfile.lock")
}

func (p *GemParser) Ecosystem() domain.Ecosystem {
	return domain.EcosystemGem
}

// Parse reads a Gemfile.lock and extracts packages from the GEM > specs section.
//
// Gemfile.lock structure (simplified):
//
//	GEM
//	  remote: https://rubygems.org/
//	  specs:
//	    actioncable (7.1.3)
//	      actionpack (= 7.1.3)
//	    actionpack (7.1.3)
//	      ...
//	PATH
//	  ...
//	PLATFORMS
//	  ...
//	DEPENDENCIES
//	  ...
//
// Only top-level entries under "specs:" are extracted (4-space indent, not 6+).
func (p *GemParser) Parse(r io.Reader) ([]domain.Package, error) {
	scanner := newLineScanner(r)
	state := gemParseState{}
	for scanner.Scan() {
		state.lineNumber++
		state.consume(scanner.Text())
	}

	if err := scanner.Err(); err != nil {
		scanErr := fmt.Errorf("gem: reading input: %w", err)
		if len(state.packages) > 0 {
			// Return partial results along with the error.
			return state.packages, scanErr
		}
		return nil, scanErr
	}

	var retErr error
	if len(state.errs) > 0 {
		retErr = fmt.Errorf("gem: %d entries skipped: %s", len(state.errs), strings.Join(state.errs, "; "))
	}

	return state.packages, retErr
}

type gemParseState struct {
	packages   []domain.Package
	errs       []string
	inGEM      bool
	inSpecs    bool
	remotes    []string
	lineNumber int
}

func (s *gemParseState) consume(line string) {
	// Section headers in Gemfile.lock start at column zero.
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		s.inGEM, s.inSpecs = false, false
		return
	}
	if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
		s.inGEM = trimmed == "GEM"
		s.inSpecs = false
		return
	}
	if s.inGEM && strings.HasPrefix(trimmed, "remote:") {
		s.remotes = append(s.remotes, strings.TrimSpace(strings.TrimPrefix(trimmed, "remote:")))
		return
	}
	if s.inGEM && trimmed == "specs:" {
		s.inSpecs = true
		return
	}
	if s.inSpecs {
		s.appendSpec(line)
	}
}

func (s *gemParseState) appendSpec(line string) {
	// Only 4-space entries are top-level gems; sub-dependencies are skipped.
	matches := gemSpecLine.FindStringSubmatch(line)
	if matches == nil {
		return
	}
	name, version := matches[1], matches[2]
	if name == "" {
		s.errs = append(s.errs, fmt.Sprintf("line %d: empty package name", s.lineNumber))
		return
	}
	if version == "" {
		s.errs = append(s.errs, fmt.Sprintf("line %d: empty version", s.lineNumber))
		return
	}
	s.packages = append(s.packages, domain.Package{
		Name: name, Version: version, Ecosystem: domain.EcosystemGem,
		SourceRefs: cleanSourceRefs(s.remotes...),
	})
}
