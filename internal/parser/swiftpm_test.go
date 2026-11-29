package parser

import (
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/domain"
)

func TestSwiftPMParser_CanParse(t *testing.T) {
	t.Parallel()
	p := NewSwiftPMParser()

	tests := []struct {
		filename string
		want     bool
	}{
		{"Package.resolved", true},
		{"package.resolved", false},
		{"Podfile.lock", false},
		{"", false},
	}

	for _, tt := range tests {
		if got := p.CanParse(tt.filename); got != tt.want {
			t.Errorf("CanParse(%q) = %v, want %v", tt.filename, got, tt.want)
		}
	}
}

func TestSwiftPMParser_Ecosystem(t *testing.T) {
	t.Parallel()
	if got := NewSwiftPMParser().Ecosystem(); got != domain.EcosystemSwiftPM {
		t.Errorf("Ecosystem() = %q, want %q", got, domain.EcosystemSwiftPM)
	}
}

func TestSwiftPMParser_Parse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		input     string
		wantCount int
		wantPkgs  map[string]string
		wantErr   bool
	}{
		{
			name: "v2 format",
			input: `{
				"version": 2,
				"pins": [
					{
						"identity": "alamofire",
						"location": "https://github.com/Alamofire/Alamofire.git",
						"state": {"version": "5.9.0", "revision": "abc123"}
					},
					{
						"identity": "swift-argument-parser",
						"location": "https://github.com/apple/swift-argument-parser.git",
						"state": {"version": "1.3.0", "revision": "def456"}
					}
				]
			}`,
			wantCount: 2,
			wantPkgs: map[string]string{
				"github.com/Alamofire/Alamofire":         "5.9.0",
				"github.com/apple/swift-argument-parser": "1.3.0",
			},
		},
		{
			name: "v1 format",
			input: `{
				"version": 1,
				"object": {
					"pins": [
						{
							"package": "Alamofire",
							"repositoryURL": "https://github.com/Alamofire/Alamofire.git",
							"state": {"version": "5.9.0", "revision": "abc123", "branch": null}
						},
						{
							"package": "Kingfisher",
							"repositoryURL": "https://github.com/onevcat/Kingfisher.git",
							"state": {"version": "7.11.0", "revision": "def456", "branch": null}
						}
					]
				}
			}`,
			wantCount: 2,
			wantPkgs: map[string]string{
				"github.com/Alamofire/Alamofire": "5.9.0",
				"github.com/onevcat/Kingfisher":  "7.11.0",
			},
		},
		{
			name: "v1 branch-only pin skipped",
			input: `{
				"version": 1,
				"object": {
					"pins": [
						{
							"package": "BranchDep",
							"repositoryURL": "https://example.com/branch-dep.git",
							"state": {"revision": "abc123", "branch": "main"}
						},
						{
							"package": "VersionedDep",
							"repositoryURL": "https://example.com/versioned-dep.git",
							"state": {"version": "1.2.3", "revision": "def456", "branch": null}
						}
					]
				}
			}`,
			wantCount: 1,
			wantPkgs:  map[string]string{"example.com/versioned-dep": "1.2.3"},
		},
		{
			name: "v1 revision-only pin skipped",
			input: `{
				"version": 1,
				"object": {
					"pins": [
						{
							"package": "RevisionDep",
							"repositoryURL": "https://example.com/revision-dep.git",
							"state": {"revision": "abc123"}
						},
						{
							"package": "VersionedDep",
							"repositoryURL": "https://example.com/versioned-dep.git",
							"state": {"version": "1.2.3", "revision": "def456", "branch": null}
						}
					]
				}
			}`,
			wantCount: 1,
			wantPkgs:  map[string]string{"example.com/versioned-dep": "1.2.3"},
		},
		{
			name: "v3 format (same as v2)",
			input: `{
				"version": 3,
				"pins": [
					{
						"identity": "swift-nio",
						"location": "https://github.com/apple/swift-nio.git",
						"state": {"version": "2.65.0", "revision": "abc"}
					}
				]
			}`,
			wantCount: 1,
			wantPkgs:  map[string]string{"github.com/apple/swift-nio": "2.65.0"},
		},
		{
			name: "branch pin skipped (no version)",
			input: `{
				"version": 2,
				"pins": [
					{
						"identity": "branch-dep",
						"location": "https://example.com/repo.git",
						"state": {"version": "", "revision": "abc", "branch": "main"}
					},
					{
						"identity": "versioned-dep",
						"location": "https://example.com/other.git",
						"state": {"version": "1.0.0", "revision": "def"}
					}
				]
			}`,
			wantCount: 1,
			wantPkgs:  map[string]string{"example.com/other": "1.0.0"},
		},
		{
			name:      "empty pins",
			input:     `{"version": 2, "pins": []}`,
			wantCount: 0,
		},
		{
			name:    "invalid json",
			input:   `{broken`,
			wantErr: true,
		},
		{
			name: "v2 pin with empty identity and location",
			input: `{
				"version": 2,
				"pins": [
					{
						"identity": "",
						"location": "https://example.com/repo.git",
						"state": {"version": "1.0.0", "revision": "abc"}
					}
				]
			}`,
			wantCount: 1,
			wantPkgs:  map[string]string{"example.com/repo": "1.0.0"},
		},
		{
			name: "scp-style location canonicalized",
			input: `{
				"version": 2,
				"pins": [
					{
						"identity": "swift-nio",
						"location": "git@github.com:apple/swift-nio.git",
						"state": {"version": "2.65.0", "revision": "abc"}
					}
				]
			}`,
			wantCount: 1,
			wantPkgs:  map[string]string{"github.com/apple/swift-nio": "2.65.0"},
		},
		{
			name: "scp-style location with invalid host falls back to identity",
			input: `{
				"version": 2,
				"pins": [
					{
						"identity": "private-lib",
						"location": "git@.gitserver.example:org/private-lib.git",
						"state": {"version": "1.2.3", "revision": "abc"}
					}
				]
			}`,
			wantCount: 1,
			wantPkgs:  map[string]string{"private-lib": "1.2.3"},
		},
		{
			name: "url userinfo is discarded from canonical identity",
			input: `{
				"version": 2,
				"pins": [
					{
						"identity": "private-lib",
						"location": "https://user:token@example.com/org/private-lib.git",
						"state": {"version": "1.2.3", "revision": "abc"}
					}
				]
			}`,
			wantCount: 1,
			wantPkgs:  map[string]string{"example.com/org/private-lib": "1.2.3"},
		},
		{
			name: "non-http URL scheme falls back to identity",
			input: `{
				"version": 2,
				"pins": [
					{
						"identity": "private-lib",
						"location": "ssh://internal-host/org/private-lib.git",
						"state": {"version": "1.2.3", "revision": "abc"}
					}
				]
			}`,
			wantCount: 1,
			wantPkgs:  map[string]string{"private-lib": "1.2.3"},
		},
		{
			name: "v2 pin with empty identity and location",
			input: `{
				"version": 2,
				"pins": [
					{
						"identity": "",
						"location": "",
						"state": {"version": "1.0.0", "revision": "abc"}
					}
				]
			}`,
			wantCount: 0,
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assertSwiftPMParseCase(t, tt.input, tt.wantCount, tt.wantPkgs, tt.wantErr)
		})
	}
}

func assertSwiftPMParseCase(t *testing.T, input string, wantCount int, wantPkgs map[string]string, wantErr bool) {
	t.Helper()
	pkgs, err := NewSwiftPMParser().Parse(strings.NewReader(input))
	if wantErr {
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if len(pkgs) != wantCount {
			t.Fatalf("got %d packages, want %d (with error)", len(pkgs), wantCount)
		}
		return
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(pkgs) != wantCount {
		t.Fatalf("got %d packages, want %d", len(pkgs), wantCount)
	}
	assertSwiftPMPackages(t, pkgs, wantPkgs)
}

func assertSwiftPMPackages(t *testing.T, pkgs []domain.Package, wantPkgs map[string]string) {
	t.Helper()
	seen := make(map[string]struct{}, len(pkgs))
	for _, pkg := range pkgs {
		if pkg.Ecosystem != domain.EcosystemSwiftPM {
			t.Errorf("package %q ecosystem = %q, want %q", pkg.Name, pkg.Ecosystem, domain.EcosystemSwiftPM)
		}
		if wantVer, ok := wantPkgs[pkg.Name]; ok {
			if pkg.Version != wantVer {
				t.Errorf("package %q version = %q, want %q", pkg.Name, pkg.Version, wantVer)
			}
		} else if len(wantPkgs) > 0 {
			t.Errorf("unexpected package %q@%s", pkg.Name, pkg.Version)
		}
		seen[pkg.Name] = struct{}{}
	}
	for wantName := range wantPkgs {
		if _, ok := seen[wantName]; !ok {
			t.Errorf("missing package %q", wantName)
		}
	}
}

func TestSwiftPMParserRedactsRepositoryURLsInErrors(t *testing.T) {
	//nolint:gosec // fake credential-bearing URL verifies redaction.
	input := `{
		"version": 2,
		"pins": [
			{
				"identity": "",
				"location": "ssh://user:token@internal-host/org/private-lib.git",
				"state": {"version": "1.2.3", "revision": "abc"}
			}
		]
	}`

	_, err := NewSwiftPMParser().Parse(strings.NewReader(input))
	if err == nil {
		t.Fatal("Parse() error = nil, want redacted skipped-entry error")
	}
	msg := err.Error()
	for _, leaked := range []string{"user:token", "internal-host/org/private-lib", "private-lib.git"} {
		if strings.Contains(msg, leaked) {
			t.Fatalf("SwiftPM parse error leaked %q in %q", leaked, msg)
		}
	}
	if !strings.Contains(msg, "ssh://internal-host/...") {
		t.Fatalf("SwiftPM parse error = %q, want redacted URL host", msg)
	}
}

func TestSwiftPMParserV1RedactsRepositoryURLsInErrors(t *testing.T) {
	//nolint:gosec // fake credential-bearing URL verifies redaction.
	input := `{
		"version": 1,
		"object": {
			"pins": [
				{
					"package": "",
					"repositoryURL": "ssh://user:token@internal-host/org/private-lib.git",
					"state": {"version": "1.2.3", "revision": "abc", "branch": null}
				}
			]
		}
	}`

	pkgs, err := NewSwiftPMParser().Parse(strings.NewReader(input))
	if err == nil {
		t.Fatal("Parse() error = nil, want redacted skipped-entry error")
	}
	if len(pkgs) != 0 {
		t.Fatalf("Parse() returned %d packages, want 0", len(pkgs))
	}
	msg := err.Error()
	for _, want := range []string{"swiftpm v1", "empty package name", "ssh://internal-host/..."} {
		if !strings.Contains(msg, want) {
			t.Fatalf("SwiftPM parse error = %q, want %q", msg, want)
		}
	}
	for _, leaked := range []string{"user:token", "internal-host/org/private-lib", "private-lib.git"} {
		if strings.Contains(msg, leaked) {
			t.Fatalf("SwiftPM parse error leaked %q in %q", leaked, msg)
		}
	}
}

func TestSwiftPMParserLocalPathsUseFallbackIdentity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		input    string
		wantName string
		wantVer  string
	}{
		{
			name: "v2 relative local path",
			input: `{
				"version": 2,
				"pins": [
					{
						"identity": "local-helper",
						"location": "../Private/LocalHelper",
						"state": {"version": "1.2.3", "revision": "abc"}
					}
				]
			}`,
			wantName: "local-helper",
			wantVer:  "1.2.3",
		},
		{
			name: "v1 absolute local path",
			input: `{
				"version": 1,
				"object": {
					"pins": [
						{
							"package": "LocalHelper",
							"repositoryURL": "/Users/alice/Private/LocalHelper",
							"state": {"version": "2.3.4", "revision": "def", "branch": null}
						}
					]
				}
			}`,
			wantName: "LocalHelper",
			wantVer:  "2.3.4",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pkgs, err := NewSwiftPMParser().Parse(strings.NewReader(tt.input))
			if err != nil {
				t.Fatalf("Parse() error = %v, want nil", err)
			}
			if len(pkgs) != 1 {
				t.Fatalf("Parse() returned %d packages, want 1", len(pkgs))
			}
			if pkgs[0].Name != tt.wantName {
				t.Fatalf("Parse() package name = %q, want %q", pkgs[0].Name, tt.wantName)
			}
			if pkgs[0].Version != tt.wantVer {
				t.Fatalf("Parse() package version = %q, want %q", pkgs[0].Version, tt.wantVer)
			}
		})
	}
}

func TestSwiftPMParserLocalPathsRedactedInErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		input    string
		leaked   []string
		wantHint string
	}{
		{
			name: "v2 relative local path",
			input: `{
				"version": 2,
				"pins": [
					{
						"identity": "",
						"location": "../Private/LocalHelper",
						"state": {"version": "1.2.3", "revision": "abc"}
					}
				]
			}`,
			leaked:   []string{"../Private/LocalHelper", "Private", "LocalHelper"},
			wantHint: "<redacted>",
		},
		{
			name: "v1 absolute local path",
			input: `{
				"version": 1,
				"object": {
					"pins": [
						{
							"package": "",
							"repositoryURL": "/Users/alice/Private/LocalHelper",
							"state": {"version": "2.3.4", "revision": "def", "branch": null}
						}
					]
				}
			}`,
			leaked:   []string{"/Users/alice/Private/LocalHelper", "alice", "Private", "LocalHelper"},
			wantHint: "<redacted>",
		},
		{
			name: "v2 file URL with path-like identity",
			input: `{
				"version": 2,
				"pins": [
					{
						"identity": "../Private/LocalHelper",
						"location": "file:///Users/alice/Private/LocalHelper",
						"state": {"version": "3.4.5", "revision": "ghi"}
					}
				]
			}`,
			leaked:   []string{"/Users/alice/Private/LocalHelper", "alice", "Private", "LocalHelper"},
			wantHint: "file://...",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pkgs, err := NewSwiftPMParser().Parse(strings.NewReader(tt.input))
			if err == nil {
				t.Fatal("Parse() error = nil, want redacted skipped-entry error")
			}
			if len(pkgs) != 0 {
				t.Fatalf("Parse() returned %d packages, want 0", len(pkgs))
			}
			msg := err.Error()
			if !strings.Contains(msg, tt.wantHint) {
				t.Fatalf("SwiftPM parse error = %q, want %q", msg, tt.wantHint)
			}
			for _, leaked := range tt.leaked {
				if strings.Contains(msg, leaked) {
					t.Fatalf("SwiftPM parse error leaked %q in %q", leaked, msg)
				}
			}
		})
	}
}

func TestSwiftPMParserReportsReadAndUnsupportedVersionErrors(t *testing.T) {
	t.Parallel()

	t.Run("read error", func(t *testing.T) {
		t.Parallel()

		packages, err := NewSwiftPMParser().Parse(errorReader{})
		if err == nil || !strings.Contains(err.Error(), "swiftpm: reading input: forced read error") {
			t.Fatalf("Parse(read error) = %v, want contextual read error", err)
		}
		if packages != nil {
			t.Fatalf("packages = %#v, want nil", packages)
		}
	})

	t.Run("unknown version with pins remains readable", func(t *testing.T) {
		t.Parallel()

		packages, err := NewSwiftPMParser().Parse(strings.NewReader(`{
			"version": 4,
			"pins": [{
				"identity": "swift-nio",
				"location": "https://github.com/apple/swift-nio.git",
				"state": {"version": "2.65.0"}
			}]
		}`))
		if err != nil {
			t.Fatalf("Parse(unknown version with v2 pins) error = %v, want nil", err)
		}
		if len(packages) != 1 || packages[0].Name != "github.com/apple/swift-nio" || packages[0].Version != "2.65.0" {
			t.Fatalf("Parse(unknown version with v2 pins) = %#v, want canonical v2 package", packages)
		}
	})

	t.Run("unknown version without pins is rejected", func(t *testing.T) {
		t.Parallel()

		packages, err := NewSwiftPMParser().Parse(strings.NewReader(`{"version": 4}`))
		if err == nil || !strings.Contains(err.Error(), "unsupported Package.resolved version 4") {
			t.Fatalf("Parse(unknown empty version) = %v, want unsupported-version error", err)
		}
		if len(packages) != 0 {
			t.Fatalf("Parse(unknown empty version) packages = %#v, want none", packages)
		}
	})
}

func TestCanonicalSwiftPackageLocationRejectsInvalidHostsAndPaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "dotless bare host", raw: "gitserver/org/repo", want: ""},
		{name: "trailing-dot bare host", raw: "gitserver.example./org/repo", want: ""},
		{name: "http URL without a path", raw: "https://gitserver.example", want: ""},
		{name: "query and git suffix are discarded", raw: "https://GitServer.Example/org/repo.git?ref=v1", want: "gitserver.example/org/repo"},
		{name: "leading-dot bare host", raw: ".gitserver.example/org/repo", want: ""},
		{name: "empty-label bare host", raw: "gitserver..example/org/repo", want: ""},
		{name: "leading-hyphen bare host label", raw: "-gitserver.example/org/repo", want: ""},
		{name: "trailing-hyphen bare host label", raw: "gitserver-.example/org/repo", want: ""},
		{name: "invalid-character bare host", raw: "git_server.example/org/repo", want: ""},
		{name: "scp remote", raw: "git@GitServer.Example:org/repo.git", want: "gitserver.example/org/repo"},
		{name: "scp remote with single-label host", raw: "git@gitserver:org/repo.git", want: "gitserver/org/repo"},
		{name: "scp remote with hyphenated host", raw: "git@git-server.example:org/repo", want: "git-server.example/org/repo"},
		{name: "leading-dot scp host", raw: "git@.gitserver.example:org/repo", want: ""},
		{name: "trailing-dot scp host", raw: "git@gitserver.example.:org/repo", want: ""},
		{name: "dot-only scp host", raw: "git@.:org/repo", want: ""},
		{name: "dot-dot scp host", raw: "git@..:org/repo", want: ""},
		{name: "empty scp host", raw: "git@:org/repo", want: ""},
		{name: "empty-label scp host", raw: "git@gitserver..example:org/repo", want: ""},
		{name: "leading-hyphen scp host label", raw: "git@-gitserver.example:org/repo", want: ""},
		{name: "trailing-hyphen scp host label", raw: "git@gitserver.example-:org/repo", want: ""},
		{name: "invalid-character scp host", raw: "git@git_server.example:org/repo", want: ""},
		{name: "path-separator scp host", raw: "git@gitserver/evil:org/repo", want: ""},
		{name: "whitespace inside scp host", raw: "git@git server.example:org/repo", want: ""},
		{name: "over-long scp host label", raw: "git@" + strings.Repeat("a", 64) + ".example:org/repo", want: ""},
		{name: "over-long scp host", raw: "git@" + strings.Repeat("a.", 127) + "example:org/repo", want: ""},
		{name: "local path containing at-sign and colon", raw: "../Private/Lib@v1:org/repo", want: ""},
		{name: "scp remote without a path", raw: "git@gitserver.example:", want: ""},
		{name: "http IPv6 literal host", raw: "https://[2001:db8::1]/org/repo", want: "2001:db8::1/org/repo"},
		{name: "leading-dot http host", raw: "https://.gitserver.example/org/repo", want: ""},
		{name: "empty-label http host", raw: "https://gitserver..example/org/repo", want: ""},
		{name: "http host with port", raw: "https://gitserver.example:8443/org/repo", want: "gitserver.example/org/repo"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := canonicalSwiftPackageLocation(tt.raw); got != tt.want {
				t.Fatalf("canonicalSwiftPackageLocation(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestSwiftPMFocusedHelperBoundaries(t *testing.T) {
	t.Parallel()

	if _, err := parseSwiftV2([]byte(`{"pins":`)); err == nil || !strings.Contains(err.Error(), "swiftpm v2: parsing JSON") {
		t.Fatalf("parseSwiftV2(invalid JSON) = %v, want contextual error", err)
	}
	if _, err := parseSwiftV1([]byte(`{"object":`)); err == nil || !strings.Contains(err.Error(), "swiftpm v1: parsing JSON") {
		t.Fatalf("parseSwiftV1(invalid JSON) = %v, want contextual error", err)
	}
	if got := canonicalSwiftPackageLocation("GitServer.Example/org/repo.git"); got != "gitserver.example/org/repo" {
		t.Fatalf("bare-host canonical location = %q", got)
	}
	if got := canonicalSwiftHostPath(" GitServer.Example ", "/org/repo.git?ref=v1"); got != "gitserver.example/org/repo" {
		t.Fatalf("canonicalSwiftHostPath(query) = %q", got)
	}
	if got := swiftLocationForError("git@GitServer.Example:org/private.git"); got != "gitserver.example:..." {
		t.Fatalf("swiftLocationForError(SCP remote) = %q", got)
	}
}
