package ci

import (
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
		} `yaml:"include"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".gitlab-ci.yml")), &pipeline); err != nil {
		t.Fatalf("parse .gitlab-ci.yml: %v", err)
	}
	if len(pipeline.Include) != 1 {
		t.Fatalf("GitLab includes = %d, want one shared template project", len(pipeline.Include))
	}
	if got := pipeline.Include[0].Project; got != "8linkz-sec/ci-templates" {
		t.Errorf("shared CI template project = %q, want 8linkz-sec/ci-templates", got)
	}
	const templateCommit = "50d2489e28d9a712ee29724d9e2269ff3c775407"
	if got := pipeline.Include[0].Ref; got != templateCommit {
		t.Errorf("shared CI template ref = %q, want immutable commit %s", got, templateCommit)
	}
	const trivyImage = "aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
	if got := gitLabJobs(t)["trivy-fs"].Image; got != trivyImage {
		t.Errorf("Trivy job image = %q, want immutable image %s", got, trivyImage)
	}
}

func TestGitLabRaceJobUsesTwentyMinutePackageTimeout(t *testing.T) {
	t.Parallel()
	jobs := gitLabJobs(t)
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
	jobs := gitLabJobs(t)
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
			t.Fatalf(".gitlab-ci.yml has no job %s", tc.job)
		}
		if tc.image != "" && job.Image != tc.image {
			t.Fatalf(".gitlab-ci.yml job %s image = %q, want the Makefile pin %q", tc.job, job.Image, tc.image)
		}
		script := strings.Join(job.Script, "\n")
		for _, want := range tc.wants {
			if !strings.Contains(script, want) {
				t.Fatalf(".gitlab-ci.yml job %s script misses %q:\n%s", tc.job, want, script)
			}
		}
	}
	if script := strings.Join(jobs["npm-audit"].Script, "\n"); strings.Contains(script, "--omit=dev") {
		t.Fatalf(".gitlab-ci.yml npm-audit omits dev dependencies, unlike make security:\n%s", script)
	}
}

type gitLabJob struct {
	Image  string
	Script []string
}

// gitLabJobs decodes the repository's own job definitions; an image may be a string or a {name: ...} map.
func gitLabJobs(t *testing.T) map[string]gitLabJob {
	t.Helper()
	var pipeline map[string]yaml.Node
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".gitlab-ci.yml")), &pipeline); err != nil {
		t.Fatalf("parse .gitlab-ci.yml: %v", err)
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
			t.Fatalf("decode .gitlab-ci.yml job %s: %v", name, err)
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
				t.Fatalf("decode .gitlab-ci.yml job %s image: %v", name, err)
			}
			job.Image = image.Name
		}
		jobs[name] = job
	}
	return jobs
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
