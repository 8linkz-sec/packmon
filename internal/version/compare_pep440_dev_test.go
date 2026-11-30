package version

import "testing"

// PEP 440 permits development releases of pre-releases and post-releases.
// Each development build precedes its own parent release, while a post-release
// development build still follows the base final release.
func TestComparePEP440DevelopmentReleaseOrder(t *testing.T) {
	t.Parallel()
	ordered := []string{
		"1.0.dev1",
		"1.0a1.dev2",
		"1.0a1",
		"1.0rc1.dev2",
		"1.0rc1",
		"1.0",
		"1.0.post1.dev2",
		"1.0.post1.dev3",
		"1.0.post1",
		"1.0.post2.dev1",
	}
	for i, lower := range ordered {
		for _, higher := range ordered[i+1:] {
			if got := Compare(lower, higher, "ECOSYSTEM", "pypi"); got != -1 {
				t.Errorf("Compare(%q, %q) = %d, want -1", lower, higher, got)
			}
			if got := Compare(higher, lower, "ECOSYSTEM", "pypi"); got != 1 {
				t.Errorf("Compare(%q, %q) = %d, want 1", higher, lower, got)
			}
		}
	}
}

func TestVersionAffectedPEP440DevelopmentBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		version string
		ranges  string
		want    bool
	}{
		{
			name:    "post development build before fixed post release remains affected",
			version: "1.0.post1.dev2",
			ranges:  `[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"1.0.post1"}]}]`,
			want:    true,
		},
		{
			name:    "fixed post release is unaffected",
			version: "1.0.post1",
			ranges:  `[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"1.0.post1"}]}]`,
		},
		{
			name:    "candidate development build after introduced beta is affected",
			version: "1.0rc1.dev2",
			ranges:  `[{"type":"ECOSYSTEM","events":[{"introduced":"1.0b1"},{"fixed":"1.0rc1"}]}]`,
			want:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := VersionAffected(tt.version, tt.ranges, `[]`, "pypi")
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("VersionAffected(%q) = %v, want %v", tt.version, got, tt.want)
			}
		})
	}
}
