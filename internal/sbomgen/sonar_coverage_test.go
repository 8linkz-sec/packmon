package sbomgen

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/domain"
)

func TestDetectRejectsMissingRootBeforeReadingManifests(t *testing.T) {
	root := filepath.Join(t.TempDir(), "missing")
	if detections, err := Detect(root, 2); err == nil || len(detections) != 0 {
		t.Fatalf("Detect(missing root) = %v, %v; want a root error", detections, err)
	}
}

func TestDetectRejectsExternalNPMInputsThroughSymlinks(t *testing.T) {
	t.Run("unsupported lockfile", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "repo")
		outside := filepath.Join(parent, "outside", "yarn.lock")
		writeFile(t, root, "package.json", `{"name":"repo"}`)
		writeFile(t, filepath.Dir(outside), filepath.Base(outside), "external")
		if err := os.Symlink(outside, filepath.Join(root, "yarn.lock")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if detections, err := Detect(root, 2); !errors.Is(err, errScanRootEscape) || len(detections) != 0 {
			t.Fatalf("Detect(external lockfile) = %v, %v; want scan-root escape", detections, err)
		}
	})

	t.Run("workspace directory", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "repo")
		outside := filepath.Join(parent, "outside")
		writeFile(t, root, "package.json", `{"name":"repo","workspaces":["packages/*"]}`)
		writeFile(t, outside, "package.json", `{"name":"external"}`)
		if err := os.MkdirAll(filepath.Join(root, "packages"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "packages", "external")); err != nil {
			t.Skipf("directory symlink unavailable: %v", err)
		}
		if detections, err := Detect(root, 3); !errors.Is(err, errScanRootEscape) || len(detections) != 0 {
			t.Fatalf("Detect(external workspace) = %v, %v; want scan-root escape", detections, err)
		}
	})
}

func TestMavenGeneratorToolMetadataAndModuleRootValidation(t *testing.T) {
	gen := mavenGenerator{}
	if gen.Ecosystem() != domain.EcosystemMaven || gen.Tool() != "mvn" {
		t.Fatalf("Maven tool identity = %q, %q", gen.Ecosystem(), gen.Tool())
	}
	if spec := gen.InstallSpec(); spec.Package != "cyclonedx-maven-plugin" || spec.Source != "Maven Central" || spec.CanAutoInstall {
		t.Fatalf("Maven install spec = %+v", spec)
	}

	root := t.TempDir()
	writeFile(t, root, "pom.xml", `<project><modules><module>child</module></modules></project>`)
	if declares, err := mavenProjectDeclaresDependencies(filepath.Join(root, "missing"), root, GenerateOptions{}, map[string]struct{}{}); err == nil || declares {
		t.Fatalf("Maven dependency walk with missing scan root = %t, %v; want error", declares, err)
	}
}

func TestScanRootBoundsRejectsExternalSymlinkTarget(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	outside := filepath.Join(parent, "outside.txt")
	writeFile(t, root, "inside.txt", "inside")
	if err := os.WriteFile(outside, []byte("external"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "external.txt")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	bounds, err := newScanRootBounds(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := bounds.requireExisting(filepath.Join(root, "external.txt")); !errors.Is(err, errScanRootEscape) {
		t.Fatalf("requireExisting(external symlink) = %v, want scan-root escape", err)
	}
	if _, err := readFileLimitedScoped(root, filepath.Join(root, "external.txt"), 128, "manifest"); !errors.Is(err, errScanRootEscape) {
		t.Fatalf("readFileLimitedScoped(external symlink) = %v, want scan-root escape", err)
	}
}

func TestMavenGeneratorReportsMalformedProjectBeforeModuleWalk(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "pom.xml", `<project><modules><module>child</project>`)
	declares, err := (mavenGenerator{}).DeclaresDependencies(Detection{ScanRoot: root, ProjectDir: root}, GenerateOptions{})
	if err == nil || declares || !strings.Contains(err.Error(), "XML syntax") {
		t.Fatalf("DeclaresDependencies(malformed pom) = %t, %v; want XML error", declares, err)
	}
}

func TestRunRejectsUnwritableKeepDirectoryBeforeStartingGenerator(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"name":"repo"}`)
	keepPath := filepath.Join(t.TempDir(), "keep-is-a-file")
	if err := os.WriteFile(keepPath, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	gen := &fakeGenerator{ecosystem: domain.EcosystemNPM, tool: "cyclonedx-npm"}
	result, err := Run(context.Background(), Config{
		Target:      root,
		KeepSBOMDir: keepPath,
		Registry:    map[domain.Ecosystem]Generator{domain.EcosystemNPM: gen},
		LookPath:    func(string) (string, error) { t.Fatal("tool lookup ran before output validation"); return "", nil },
	})
	if err == nil || !strings.Contains(err.Error(), "create SBOM output directory") || len(result.SBOMPaths) != 0 || gen.generateCalls != 0 {
		t.Fatalf("Run(file as keep directory) = %+v, %v; generator calls = %d", result, err, gen.generateCalls)
	}
	if data, readErr := os.ReadFile(keepPath); readErr != nil || string(data) != "existing" { // #nosec G304 -- test reads a fixed file it created under t.TempDir.
		t.Fatalf("keep path changed: %q, %v", data, readErr)
	}
}

type missingOutputGenerator struct{ fakeGenerator }

func (*missingOutputGenerator) Generate(context.Context, Detection, string, GenerateOptions, RunnerFunc) error {
	return nil
}

func TestRunRejectsGeneratorSuccessWithoutAnSBOMFile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"name":"repo"}`)
	gen := &missingOutputGenerator{fakeGenerator{ecosystem: domain.EcosystemNPM, tool: "cyclonedx-npm"}}
	result, err := Run(context.Background(), Config{
		Target:   root,
		Registry: map[domain.Ecosystem]Generator{domain.EcosystemNPM: gen},
		LookPath: func(string) (string, error) { return "found", nil },
	})
	if err == nil || !strings.Contains(err.Error(), "set generated SBOM permissions") || len(result.SBOMPaths) != 0 {
		t.Fatalf("Run(generator omitted output) = %+v, %v; want missing-output error", result, err)
	}
}
