package sbom

import "testing"

func TestPackageFromPURLRejectsMissingIdentityAndExtraComposerSegment(t *testing.T) {
	for _, raw := range []string{
		"pkg:",
		"pkg:   ",
		"pkg:npm@1.0.0",
		"pkg:/left-pad@1.0.0",
		"pkg:composer/vendor/library/extra@1.0.0",
	} {
		if pkg, ok := PackageFromPURL(raw); ok {
			t.Errorf("PackageFromPURL(%q) = %+v, true; want rejection", raw, pkg)
		}
	}
}
