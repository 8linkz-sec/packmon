//go:build windows

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestProjectRepoInheritsTrustedRoutingAndPrivacyAcrossPathCase(t *testing.T) {
	trustedPath := filepath.Join(t.TempDir(), "Repository")
	dst := cliConfig{Repos: []cliRepoConfig{{
		Name:             "trusted",
		Path:             trustedPath,
		Server:           "https://packmon.example",
		SendRepoMetadata: boolPtr(false),
	}}}
	src := cliConfig{Repos: []cliRepoConfig{{
		Name: "project",
		Path: strings.ToLower(trustedPath),
	}}}

	overlayCLIReposConfig(&dst, src)
	if len(dst.Repos) != 1 || dst.Repos[0].Server != "https://packmon.example" {
		t.Fatalf("project repo did not inherit trusted routing: %+v", dst.Repos)
	}
	if dst.Repos[0].SendRepoMetadata == nil || *dst.Repos[0].SendRepoMetadata {
		t.Fatalf("project repo did not inherit trusted metadata opt-out: %+v", dst.Repos[0].SendRepoMetadata)
	}
}
