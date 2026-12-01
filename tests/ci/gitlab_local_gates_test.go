package ci

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

func TestGitLabSupplyChainReferencesAreImmutable(t *testing.T) {
	t.Parallel()
	var pipeline struct {
		Include []struct {
			Project string `yaml:"project"`
			Ref     string `yaml:"ref"`
			File    string `yaml:"file"`
		} `yaml:"include"`
	}
	publicCI := readRepoFile(t, ".gitlab-ci.yml")
	var publicJobs map[string]yaml.Node
	if err := yaml.Unmarshal([]byte(publicCI), &publicJobs); err != nil {
		t.Fatalf("parse .gitlab-ci.yml: %v", err)
	}
	if len(publicJobs) != 1 {
		t.Fatalf("public GitLab config has %d top-level entries, want only include", len(publicJobs))
	}
	if err := yaml.Unmarshal([]byte(publicCI), &pipeline); err != nil {
		t.Fatalf("parse .gitlab-ci.yml: %v", err)
	}
	if len(pipeline.Include) != 1 {
		t.Fatalf("GitLab includes = %d, want one shared template project", len(pipeline.Include))
	}
	if got := pipeline.Include[0].Project; got != "8linkz-sec/ci-templates" {
		t.Errorf("shared CI template project = %q, want 8linkz-sec/ci-templates", got)
	}
	if got := pipeline.Include[0].File; got != "projects/packmon.yml" {
		t.Errorf("private CI config file = %q, want projects/packmon.yml", got)
	}
	const templateCommit = "1dbfd1ad8273d45095fd2d99db2d62ca1b5ec5a9"
	if got := pipeline.Include[0].Ref; got != templateCommit {
		t.Errorf("private CI config ref = %q, want verified commit %s", got, templateCommit)
	}
}

func TestGitLabPrivateSupplyChainReferencesAreImmutable(t *testing.T) {
	t.Parallel()
	const trivyImage = "aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
	if got := gitLabJobs(t, readPrivateGitLabCI(t))["trivy-fs"].Image; got != trivyImage {
		t.Errorf("Trivy job image = %q, want immutable image %s", got, trivyImage)
	}
}

func TestGitLabRaceJobUsesTwentyMinutePackageTimeout(t *testing.T) {
	t.Parallel()
	jobs := gitLabJobs(t, readPrivateGitLabCI(t))
	raceScript := strings.Join(jobs["go-test-race"].Script, "\n")
	if !strings.Contains(raceScript, "-race -count=1 -timeout=20m") {
		t.Fatalf("go-test-race must allow 20 minutes per package under runner load: %s", raceScript)
	}
	plainScript := strings.Join(jobs["go-test"].Script, "\n")
	if !strings.Contains(plainScript, "-count=1 -timeout=10m") {
		t.Fatalf("go-test package timeout changed unexpectedly: %s", plainScript)
	}
}

// The GitLab jobs that repeat a `make verify` gate (lint-shell, lint-docker, lint-powershell, lint-nongo,
// security, the coverage check of `make test`) must use the Makefile's pins and flags, so the local gate and
// the pipeline cannot drift apart.
func TestGitLabLocalGateJobsMatchMakefilePins(t *testing.T) {
	t.Parallel()

	pins := makefileAssignments(t, "SHELLCHECK_IMAGE", "HADOLINT_IMAGE", "PSSCRIPTANALYZER_VERSION", "COVERAGE_MIN")
	jobs := gitLabJobs(t, readPrivateGitLabCI(t))
	for _, tc := range []struct {
		job   string
		image string
		wants []string
	}{
		{job: "shellcheck", image: pins["SHELLCHECK_IMAGE"], wants: []string{"shellcheck scripts/*.sh scripts/lib/*.sh deploy/n8n/*.sh"}},
		{job: "hadolint", image: pins["HADOLINT_IMAGE"], wants: []string{"hadolint - < Dockerfile"}},
		{job: "psscriptanalyzer", wants: []string{
			"sha256sum -c",
			"$ErrorActionPreference = 'Stop'",
			"Install-Module -Name PSScriptAnalyzer -RequiredVersion " + pins["PSSCRIPTANALYZER_VERSION"],
			"Invoke-ScriptAnalyzer -Path scripts -Recurse -Severity Error",
		}},
		{job: "non-go-format", wants: []string{"make lint-nongo"}},
		{job: "gosec", wants: []string{"gosec", "-nosec-require-rules -nosec-require-justification"}},
		{job: "trivy-fs", wants: []string{"trivy fs --scanners vuln --pkg-types library --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1"}},
		{job: "npm-audit", wants: []string{"npm audit --audit-level=high"}},
		{job: "go-coverage-gate", wants: []string{"go run ./tools/checkcoverage -profile=coverage.out -min=" + pins["COVERAGE_MIN"]}},
	} {
		job, ok := jobs[tc.job]
		if !ok {
			t.Fatalf("private CI config has no job %s", tc.job)
		}
		if tc.image != "" && job.Image != tc.image {
			t.Fatalf("private CI config job %s image = %q, want the Makefile pin %q", tc.job, job.Image, tc.image)
		}
		script := strings.Join(job.Script, "\n")
		for _, want := range tc.wants {
			if !strings.Contains(script, want) {
				t.Fatalf("private CI config job %s script misses %q:\n%s", tc.job, want, script)
			}
		}
	}
	if script := strings.Join(jobs["npm-audit"].Script, "\n"); strings.Contains(script, "--omit=dev") {
		t.Fatalf("private CI config npm-audit omits dev dependencies, unlike make security:\n%s", script)
	}
}

type gitLabJob struct {
	Image  string
	Script []string
}

// gitLabJobs decodes the repository's own job definitions; an image may be a string or a {name: ...} map.
func gitLabJobs(t *testing.T, config string) map[string]gitLabJob {
	t.Helper()
	var pipeline map[string]yaml.Node
	if err := yaml.Unmarshal([]byte(config), &pipeline); err != nil {
		t.Fatalf("parse private CI config: %v", err)
	}
	jobs := make(map[string]gitLabJob)
	for name, node := range pipeline {
		if node.Kind != yaml.MappingNode {
			continue
		}
		var raw struct {
			Image  yaml.Node `yaml:"image"`
			Script []string  `yaml:"script"`
		}
		if err := node.Decode(&raw); err != nil {
			t.Fatalf("decode private CI config job %s: %v", name, err)
		}
		job := gitLabJob{Script: raw.Script}
		switch raw.Image.Kind {
		case yaml.ScalarNode:
			job.Image = raw.Image.Value
		case yaml.MappingNode:
			var image struct {
				Name string `yaml:"name"`
			}
			if err := raw.Image.Decode(&image); err != nil {
				t.Fatalf("decode private CI config job %s image: %v", name, err)
			}
			job.Image = image.Name
		}
		jobs[name] = job
	}
	return jobs
}

func readPrivateGitLabCI(t *testing.T) string {
	t.Helper()
	var publicConfig struct {
		Include []struct {
			Project string `yaml:"project"`
			Ref     string `yaml:"ref"`
			File    string `yaml:"file"`
		} `yaml:"include"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".gitlab-ci.yml")), &publicConfig); err != nil {
		t.Fatalf("parse public CI config: %v", err)
	}
	if len(publicConfig.Include) != 1 || publicConfig.Include[0].Project != "8linkz-sec/ci-templates" || publicConfig.Include[0].File != "projects/packmon.yml" {
		t.Fatal("public CI config must include the private Packmon project file")
	}
	ref := publicConfig.Include[0].Ref
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(ref) {
		t.Fatalf("public CI config ref %q is not a full commit SHA", ref)
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}
	templatesRoot := os.Getenv("CI_TEMPLATES_REPO")
	explicitRoot := templatesRoot != ""
	if !explicitRoot {
		templatesRoot = filepath.Join(root, "..", "ci-templates")
	} else if !filepath.IsAbs(templatesRoot) {
		templatesRoot = filepath.Join(root, templatesRoot)
	}
	_, err = os.Stat(templatesRoot) // #nosec G703 -- read-only test checkout path selected by the operator.
	if errors.Is(err, os.ErrNotExist) && !explicitRoot {
		t.Skip("private CI contract checks require a local ci-templates checkout or CI_TEMPLATES_REPO")
	}
	if err != nil {
		t.Fatalf("inspect ci-templates checkout %s: %v", templatesRoot, err)
	}
	cmd := exec.Command("git", "-C", templatesRoot, "show", ref+":projects/packmon.yml") // #nosec G204 G702 -- fixed command, validated SHA, read-only test checkout.
	data, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("read private CI config at %s: %v: %s", ref, err, data)
	}
	return string(data)
}

func makefileAssignments(t *testing.T, names ...string) map[string]string {
	t.Helper()
	values := make(map[string]string, len(names))
	for _, line := range strings.Split(readRepoFile(t, "Makefile"), "\n") {
		for _, name := range names {
			if value, ok := strings.CutPrefix(line, name+" ?= "); ok {
				values[name] = strings.TrimSpace(value)
			}
		}
	}
	for _, name := range names {
		if values[name] == "" {
			t.Fatalf("Makefile has no %s ?= assignment", name)
		}
	}
	return values
}
