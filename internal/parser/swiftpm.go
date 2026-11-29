package parser

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"

	"github.com/8linkz-sec/packmon/internal/domain"
)

// SwiftPMParser parses Swift Package Manager Package.resolved files (v1 and v2 formats).
type SwiftPMParser struct{}

// swiftResolvedV2 is the v2 format (version field == 2 or 3).
type swiftResolvedV2 struct {
	Version int          `json:"version"`
	Pins    []swiftPinV2 `json:"pins"`
}

type swiftPinV2 struct {
	Identity string       `json:"identity"`
	Location string       `json:"location"`
	State    swiftStateV2 `json:"state"`
}

type swiftStateV2 struct {
	Version  string `json:"version"`
	Revision string `json:"revision"`
	Branch   string `json:"branch"`
}

// swiftResolvedV1 is the v1 format (version field == 1).
type swiftResolvedV1 struct {
	Version int           `json:"version"`
	Object  swiftObjectV1 `json:"object"`
}

type swiftObjectV1 struct {
	Pins []swiftPinV1 `json:"pins"`
}

type swiftPinV1 struct {
	Package       string       `json:"package"`
	RepositoryURL string       `json:"repositoryURL"`
	State         swiftStateV1 `json:"state"`
}

type swiftStateV1 struct {
	Version  *string `json:"version"`
	Revision string  `json:"revision"`
	Branch   *string `json:"branch"`
}

// NewSwiftPMParser creates a new SwiftPMParser.
func NewSwiftPMParser() *SwiftPMParser {
	return &SwiftPMParser{}
}

func (p *SwiftPMParser) CanParse(filename string) bool {
	return baseFilename(filename) == "Package.resolved"
}

func (p *SwiftPMParser) Parse(r io.Reader) ([]domain.Package, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("swiftpm: reading input: %w", err)
	}

	// Peek at the version field to decide the format.
	var versionProbe struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &versionProbe); err != nil {
		return nil, fmt.Errorf("swiftpm: parsing JSON: %w", err)
	}

	switch versionProbe.Version {
	case 2, 3:
		return parseSwiftV2(data)
	case 1:
		return parseSwiftV1(data)
	default:
		// Attempt v2 as a reasonable default.
		pkgs, v2Err := parseSwiftV2(data)
		if v2Err != nil || len(pkgs) == 0 {
			return pkgs, fmt.Errorf("swiftpm: unsupported Package.resolved version %d", versionProbe.Version)
		}
		return pkgs, nil
	}
}

func parseSwiftV2(data []byte) ([]domain.Package, error) {
	var resolved swiftResolvedV2
	if err := json.Unmarshal(data, &resolved); err != nil {
		return nil, fmt.Errorf("swiftpm v2: parsing JSON: %w", err)
	}

	var (
		packages []domain.Package
		errs     []string
	)

	for _, pin := range resolved.Pins {
		name := swiftPackageName(pin.Location, pin.Identity)
		if name == "" {
			errs = append(errs, fmt.Sprintf("pin with empty identity (location: %s)", swiftLocationForError(pin.Location)))
			continue
		}

		version := pin.State.Version
		if version == "" {
			// Branch-based or revision-only pins have no semver version; skip them.
			continue
		}

		packages = append(packages, domain.Package{
			Name:      name,
			Version:   version,
			Ecosystem: domain.EcosystemSwiftPM,
		})
	}

	var retErr error
	if len(errs) > 0 {
		retErr = fmt.Errorf("swiftpm v2: %d entries skipped: %s", len(errs), strings.Join(errs, "; "))
	}

	return packages, retErr
}

func parseSwiftV1(data []byte) ([]domain.Package, error) {
	var resolved swiftResolvedV1
	if err := json.Unmarshal(data, &resolved); err != nil {
		return nil, fmt.Errorf("swiftpm v1: parsing JSON: %w", err)
	}

	var (
		packages []domain.Package
		errs     []string
	)

	for _, pin := range resolved.Object.Pins {
		name := swiftPackageName(pin.RepositoryURL, pin.Package)
		if name == "" {
			errs = append(errs, fmt.Sprintf("pin with empty package name (repo: %s)", swiftLocationForError(pin.RepositoryURL)))
			continue
		}

		if pin.State.Version == nil || *pin.State.Version == "" {
			// Branch-based or revision-only pins; skip.
			continue
		}

		packages = append(packages, domain.Package{
			Name:      name,
			Version:   *pin.State.Version,
			Ecosystem: domain.EcosystemSwiftPM,
		})
	}

	var retErr error
	if len(errs) > 0 {
		retErr = fmt.Errorf("swiftpm v1: %d entries skipped: %s", len(errs), strings.Join(errs, "; "))
	}

	return packages, retErr
}

func (p *SwiftPMParser) Ecosystem() domain.Ecosystem {
	return domain.EcosystemSwiftPM
}

func swiftPackageName(location, fallback string) string {
	if canonical := canonicalSwiftPackageLocation(location); canonical != "" {
		return canonical
	}
	return swiftPackageFallbackName(fallback)
}

func canonicalSwiftPackageLocation(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}

	if strings.Contains(raw, "://") {
		return canonicalSwiftURLLocation(raw)
	}

	// SCP-like remote (user@host:path). As in Git, a slash before the first
	// colon makes the location a local path rather than a remote.
	if userHost, path, ok := strings.Cut(raw, ":"); ok && !strings.Contains(userHost, "/") {
		if _, host, ok := strings.Cut(userHost, "@"); ok {
			if !isSwiftHostname(host) {
				return ""
			}
			return canonicalSwiftHostPath(host, path)
		}
	}

	if host, path, ok := strings.Cut(raw, "/"); ok && isSwiftBareHost(host) {
		return canonicalSwiftHostPath(host, path)
	}

	return ""
}

func canonicalSwiftURLLocation(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || !isSwiftHTTPURLScheme(parsed.Scheme) {
		return ""
	}
	host := parsed.Hostname()
	if !isSwiftHostname(host) && net.ParseIP(host) == nil {
		return ""
	}
	return canonicalSwiftHostPath(host, parsed.Path)
}

func swiftPackageFallbackName(fallback string) string {
	name := strings.TrimSpace(fallback)
	if name == "" || isSwiftPathLikePackageName(name) {
		return ""
	}
	return name
}

func isSwiftPathLikePackageName(name string) bool {
	return name == "." ||
		name == ".." ||
		strings.Contains(name, "://") ||
		strings.ContainsAny(name, `/\:`)
}

func isSwiftHTTPURLScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http", "https":
		return true
	default:
		return false
	}
}

// isSwiftBareHost reports whether host can start a scheme-less "host/path"
// location. It must be a valid hostname with at least one dot, so relative
// paths such as "vendor/lib" are not mistaken for a repository host.
func isSwiftBareHost(host string) bool {
	return isSwiftHostname(host) && strings.Contains(host, ".")
}

// isSwiftHostname reports whether host is a syntactically valid DNS hostname:
// at most 253 characters of non-empty, dot-separated labels of at most 63
// ASCII letters, digits, or hyphens that neither start nor end with a hyphen.
// Leading, trailing, or repeated dots, whitespace, and any other character
// reject the host, so a malformed repository location never becomes a package
// identity.
func isSwiftHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !isSwiftHostLabel(label) {
			return false
		}
	}
	return true
}

func isSwiftHostLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func canonicalSwiftHostPath(host, path string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	path = strings.TrimSpace(path)
	if idx := strings.IndexAny(path, "?#"); idx >= 0 {
		path = path[:idx]
	}
	path = strings.Trim(path, "/")
	if strings.HasSuffix(strings.ToLower(path), ".git") {
		path = path[:len(path)-len(".git")]
	}
	if host == "" || path == "" {
		return ""
	}
	return host + "/" + path
}

func swiftLocationForError(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "<empty>"
	}
	if strings.Contains(raw, "://") {
		parsed, err := url.Parse(raw)
		if err == nil && parsed.Scheme != "" {
			host := strings.TrimSpace(parsed.Hostname())
			if host == "" {
				return strings.ToLower(parsed.Scheme) + "://..."
			}
			return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(host) + "/..."
		}
	}
	if _, rest, ok := strings.Cut(raw, "@"); ok {
		if host, _, ok := strings.Cut(rest, ":"); ok && strings.TrimSpace(host) != "" {
			return strings.ToLower(strings.TrimSpace(host)) + ":..."
		}
	}
	return "<redacted>"
}
