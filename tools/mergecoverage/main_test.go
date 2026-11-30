package main

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestMergeProfilesPreservesHitsFromEitherRun(t *testing.T) {
	unit := writeFixtureProfile(t, "unit.out", `mode: set
example.org/repo/a.go:1.1,1.9 1 1
example.org/repo/a.go:2.1,2.9 1 0
example.org/repo/b.go:1.1,1.9 1 1
`)
	tagged := writeFixtureProfile(t, "tagged.out", `mode: set
example.org/repo/a.go:1.1,1.9 1 0
example.org/repo/a.go:2.1,2.9 1 1
example.org/repo/c.go:1.1,1.9 1 1
`)
	output := filepath.Join(t.TempDir(), "sonar.out")
	if err := mergeProfiles(unit, tagged, output); err != nil {
		t.Fatalf("mergeProfiles() error = %v", err)
	}
	got, err := os.ReadFile(output) // #nosec G304 -- output is under this test's temporary directory.
	if err != nil {
		t.Fatalf("read merged profile: %v", err)
	}
	want := "mode: set\n" +
		"example.org/repo/a.go:1.1,1.9 1 1\n" +
		"example.org/repo/a.go:2.1,2.9 1 1\n" +
		"example.org/repo/b.go:1.1,1.9 1 1\n" +
		"example.org/repo/c.go:1.1,1.9 1 1\n"
	if string(got) != want {
		t.Fatalf("merged profile = %q, want %q", got, want)
	}
}

func TestMergeProfilesUnionsDuplicateBlocksWithinProfiles(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mode   string
		unit   string
		tagged string
		want   string
	}{
		{name: "set tagged only", mode: "set", unit: "0", tagged: "0\n1", want: "1"},
		{name: "set both", mode: "set", unit: "1\n0", tagged: "0\n1", want: "1"},
		{name: "count both", mode: "count", unit: "2\n3", tagged: "4\n5", want: "14"},
		{name: "atomic both", mode: "atomic", unit: "2\n3", tagged: "4\n5", want: "14"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			blockLines := func(hits string) string {
				var lines strings.Builder
				for _, hit := range strings.Split(hits, "\n") {
					lines.WriteString("a.go:1.1,1.9 1 " + hit + "\n")
				}
				return "mode: " + tt.mode + "\n" + lines.String()
			}
			unit := writeFixtureProfile(t, "unit.out", blockLines(tt.unit))
			tagged := writeFixtureProfile(t, "tagged.out", blockLines(tt.tagged))
			output := filepath.Join(t.TempDir(), "sonar.out")
			if err := mergeProfiles(unit, tagged, output); err != nil {
				t.Fatalf("mergeProfiles() error = %v", err)
			}
			got, err := os.ReadFile(output) // #nosec G304 -- output is under this test's temporary directory.
			if err != nil {
				t.Fatalf("read merged profile: %v", err)
			}
			if want := blockLines(tt.want); string(got) != want {
				t.Fatalf("merged profile = %q, want %q", got, want)
			}
		})
	}
}

func TestMergeProfilesFailsClosedOnIncompatibleInputs(t *testing.T) {
	tests := []struct {
		name   string
		unit   string
		tagged string
		want   string
	}{
		{
			name:   "different modes",
			unit:   "mode: set\na.go:1.1,1.9 1 1\n",
			tagged: "mode: count\na.go:1.1,1.9 1 1\n",
			want:   "mode",
		},
		{
			name:   "different block sets",
			unit:   "mode: set\na.go:1.1,1.9 1 1\n",
			tagged: "mode: set\na.go:2.1,2.9 1 1\n",
			want:   "block layout",
		},
		{
			name:   "different block counts",
			unit:   "mode: set\na.go:1.1,1.9 1 1\n",
			tagged: "mode: set\na.go:1.1,1.9 1 1\na.go:2.1,2.9 1 0\n",
			want:   "block layout",
		},
		{
			name:   "different statement counts",
			unit:   "mode: set\na.go:1.1,1.9 1 1\n",
			tagged: "mode: set\na.go:1.1,1.9 2 1\n",
			want:   "statement count",
		},
		{
			name:   "invalid record",
			unit:   "mode: set\na.go:1.1,1.9 1 1\n",
			tagged: "mode: set\na.go:1.1,1.9 1 invalid\n",
			want:   "invalid",
		},
		{
			name:   "duplicate block with different statement counts",
			unit:   "mode: set\na.go:1.1,1.9 1 1\na.go:1.1,1.9 2 1\n",
			tagged: "mode: set\na.go:1.1,1.9 1 0\n",
			want:   "statement count differs",
		},
		{
			name:   "count overflow within tagged profile",
			unit:   "mode: count\na.go:1.1,1.9 1 0\n",
			tagged: "mode: count\na.go:1.1,1.9 1 " + strconv.FormatInt(math.MaxInt64, 10) + "\na.go:1.1,1.9 1 1\n",
			want:   "overflows",
		},
		{
			name:   "count overflow",
			unit:   "mode: count\na.go:1.1,1.9 1 " + strconv.FormatInt(math.MaxInt64, 10) + "\n",
			tagged: "mode: count\na.go:1.1,1.9 1 1\n",
			want:   "overflows",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unit := writeFixtureProfile(t, "unit.out", tt.unit)
			tagged := writeFixtureProfile(t, "tagged.out", tt.tagged)
			output := filepath.Join(t.TempDir(), "sonar.out")
			if err := mergeProfiles(unit, tagged, output); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("mergeProfiles() error = %v, want %q", err, tt.want)
			}
			if _, err := os.Stat(output); !os.IsNotExist(err) {
				t.Fatalf("output after failed merge: stat error = %v, want not exist", err)
			}
		})
	}
}

func TestMergeProfilesAddsHitsInCountAndAtomicModes(t *testing.T) {
	for _, mode := range []string{"count", "atomic"} {
		t.Run(mode, func(t *testing.T) {
			unit := writeFixtureProfile(t, "unit.out", "mode: "+mode+"\na.go:1.1,1.9 1 2\n")
			tagged := writeFixtureProfile(t, "tagged.out", "mode: "+mode+"\na.go:1.1,1.9 1 3\n")
			output := filepath.Join(t.TempDir(), "sonar.out")
			if err := mergeProfiles(unit, tagged, output); err != nil {
				t.Fatalf("mergeProfiles(%s) error = %v", mode, err)
			}
			got, err := os.ReadFile(output) // #nosec G304 -- output is under this test's temporary directory.
			if err != nil {
				t.Fatalf("read merged profile: %v", err)
			}
			want := "mode: " + mode + "\na.go:1.1,1.9 1 5\n"
			if string(got) != want {
				t.Fatalf("merged profile = %q, want %q", got, want)
			}
		})
	}
}

func TestMergeProfilesRejectsInvalidInputsAndOutput(t *testing.T) {
	valid := writeFixtureProfile(t, "valid.out", "mode: set\na.go:1.1,1.9 1 1\n")
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{name: "missing mode", content: "", want: "missing coverage mode"},
		{name: "unsupported mode", content: "mode: unknown\na.go:1.1,1.9 1 1\n", want: "invalid coverage mode"},
		{name: "empty profile", content: "mode: set\n", want: "no blocks"},
		{name: "negative hits", content: "mode: set\na.go:1.1,1.9 1 -1\n", want: "invalid hit count"},
		{name: "invalid statements", content: "mode: set\na.go:1.1,1.9 -1 1\n", want: "invalid statement count"},
		{name: "invalid location", content: "mode: set\na.go:1,1.9 1 1\n", want: "invalid coverage block"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bad := writeFixtureProfile(t, "bad.out", tt.content)
			output := filepath.Join(t.TempDir(), "sonar.out")
			if err := mergeProfiles(bad, valid, output); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("mergeProfiles() error = %v, want %q", err, tt.want)
			}
		})
	}
	output := filepath.Join(t.TempDir(), "missing", "sonar.out")
	if err := mergeProfiles(valid, valid, output); err == nil || !strings.Contains(err.Error(), "create merged coverage profile") {
		t.Fatalf("mergeProfiles(unwritable output) error = %v", err)
	}
}

func TestMergeProfilesKeepsDirectoryWhenPublicationFails(t *testing.T) {
	valid := writeFixtureProfile(t, "valid.out", "mode: set\na.go:1.1,1.9 1 1\n")
	outputDir := filepath.Join(t.TempDir(), "sonar.out")
	if err := os.Mkdir(outputDir, 0o700); err != nil {
		t.Fatalf("make output directory: %v", err)
	}
	if err := mergeProfiles(valid, valid, outputDir); err == nil || !strings.Contains(err.Error(), "publish merged coverage profile") {
		t.Fatalf("mergeProfiles(directory output) error = %v, want publish error", err)
	}
	entries, err := os.ReadDir(filepath.Dir(outputDir))
	if err != nil {
		t.Fatalf("read output directory: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(outputDir) || !entries[0].IsDir() {
		t.Fatalf("output directory entries after failed publication = %v, want only existing directory", entries)
	}
}

func TestRunRequiresArgumentsAndAcceptsValidProfiles(t *testing.T) {
	var stderr bytes.Buffer
	if code := run(nil, &stderr); code != 2 || !strings.Contains(stderr.String(), "requires -unit") {
		t.Fatalf("run(no arguments) = %d, %q, want usage error", code, stderr.String())
	}
	stderr.Reset()
	if code := run([]string{"-unknown"}, &stderr); code != 2 {
		t.Fatalf("run(unknown flag) = %d, %q, want flag error", code, stderr.String())
	}
	unit := writeFixtureProfile(t, "unit.out", "mode: set\na.go:1.1,1.9 1 1\n")
	output := filepath.Join(t.TempDir(), "sonar.out")
	stderr.Reset()
	if code := run([]string{"-unit", unit, "-tagged", unit, "-output", output}, &stderr); code != 0 {
		t.Fatalf("run(valid profiles) = %d, %q, want success", code, stderr.String())
	}
	stderr.Reset()
	if code := run([]string{"-unit", unit, "-tagged", filepath.Join(t.TempDir(), "absent"), "-output", output}, &stderr); code != 1 || !strings.Contains(stderr.String(), "tagged profile") {
		t.Fatalf("run(missing tagged profile) = %d, %q, want tagged error", code, stderr.String())
	}
}

func writeFixtureProfile(t *testing.T, name, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	return path
}
