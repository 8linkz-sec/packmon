package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// hookGuardRepo creates a fake Git working tree (a directory with a .git
// directory), makes it the working directory the way Git does for a hook, and
// stubs git so the guard falls back to the filesystem walk. It returns the
// repository root.
func hookGuardRepo(t *testing.T) string {
	t.Helper()
	isolateCLIConfigDiscovery(t)
	stubGitCommandOutput(t, func(context.Context, ...string) ([]byte, error) {
		return nil, errors.New("git unavailable in this test")
	})

	root := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o750); err != nil {
		t.Fatalf("create fake repository: %v", err)
	}
	t.Chdir(root)
	return root
}

func stubGitCommandOutput(t *testing.T, output func(context.Context, ...string) ([]byte, error)) {
	t.Helper()
	original := gitCommandOutput
	gitCommandOutput = output
	t.Cleanup(func() { gitCommandOutput = original })
}

// hookGuardResolve resolves hook-mode scan settings for "." with the history
// database pointed outside the repository, so only the destination under test
// can trip the guard. Report paths in flags count as explicit flags.
func hookGuardResolve(t *testing.T, flags scanFlagValues) (scanSettings, scanFlagValues) {
	t.Helper()
	t.Setenv("PACKMON_DB_PATH", t.TempDir())
	t.Setenv("PACKMON_HISTORY_ENABLED", "")

	cfg, _, err := loadCurrentCLIConfig()
	if err != nil {
		t.Fatalf("loadCurrentCLIConfig: %v", err)
	}
	flags.Hook = true
	settings, err := resolveScanSettings(newScanCmd(), cfg, scanTarget{Name: "repo", Path: "."}, flags)
	if err != nil {
		t.Fatalf("resolveScanSettings: %v", err)
	}
	return settings, flags
}

// applyHookGuard runs the guard and returns the adjusted settings, the
// warnings it printed, and its error.
func applyHookGuard(t *testing.T, settings scanSettings, flags scanFlagValues) (scanSettings, string, error) {
	t.Helper()
	var warnings bytes.Buffer
	guarded, err := applyHookScanWriteGuard(newScanCmd(), settings, flags, &warnings)
	return guarded, warnings.String(), err
}

func runHookScan(t *testing.T, flags scanFlagValues) (string, error) {
	t.Helper()
	cmd := newScanCmd()
	cmd.SetContext(context.Background())
	flags.Hook = true
	flags.FailOn = "CRITICAL"
	flags.MaxDepth = 2
	flags.Timeout = 1
	flags.Quiet = true
	var err error
	stderr := captureStderr(t, func() {
		captureStdout(t, func() {
			err = runScanCommand(cmd, []string{"."}, flags)
		})
	})
	return stderr, err
}

func TestHookScriptRunsTheScanInHookMode(t *testing.T) {
	t.Parallel()

	if script := hookScript("HIGH"); !strings.Contains(script, "packmon scan . --hook --fail-on HIGH --quiet\n") {
		t.Fatalf("hook script = %q, want the scan to run with --hook", script)
	}
}

// TestRunScanCommandHookModeSkipsAUserGlobalRelativeOutputFile is the
// AUDIT-035 regression: a trusted user-global output.file with a relative path
// resolves against the working directory, which is the repository when Git
// runs the hook. The hook scan must still run and gate, but write nothing into
// the repository and say so on stderr even under --quiet.
func TestRunScanCommandHookModeSkipsAUserGlobalRelativeOutputFile(t *testing.T) {
	root := hookGuardRepo(t)
	writeUserGlobalConfig(t, "output:\n  format: json\n  file: packmon-report.json\n")
	t.Setenv("PACKMON_DB_PATH", t.TempDir())

	stderr, err := runHookScan(t, scanFlagValues{})
	if err != nil {
		t.Fatalf("runScanCommand(--hook) error = %v, want the scan to run without the in-repository report", err)
	}
	if !strings.Contains(stderr, "warning: --hook: skipping output.file packmon-report.json (inside the repository)") {
		t.Fatalf("stderr = %q, want the skipped output.file warning", stderr)
	}
	if _, statErr := os.Stat(filepath.Join(root, "packmon-report.json")); !os.IsNotExist(statErr) {
		t.Fatalf("report file in repository: stat error = %v, want it never written", statErr)
	}
}

func TestRunScanCommandHookModeWritesAUserGlobalOutputFileOutsideTheRepository(t *testing.T) {
	hookGuardRepo(t)
	outside := filepath.Join(t.TempDir(), "reports", "packmon-report.json")
	writeUserGlobalConfig(t, "output:\n  format: json\n  file: "+yamlQuote(outside)+"\n")
	t.Setenv("PACKMON_DB_PATH", t.TempDir())

	stderr, err := runHookScan(t, scanFlagValues{})
	if err != nil {
		t.Fatalf("runScanCommand(--hook) error = %v", err)
	}
	if strings.Contains(stderr, "skipping output.file") {
		t.Fatalf("stderr = %q, want no skip warning for a destination outside the repository", stderr)
	}
	if _, statErr := os.Stat(outside); statErr != nil {
		t.Fatalf("report outside the repository: stat error = %v, want it written", statErr)
	}
}

func TestRunScanCommandHookModeRejectsAnExplicitReportFlagInsideTheRepository(t *testing.T) {
	root := hookGuardRepo(t)
	t.Setenv("PACKMON_DB_PATH", t.TempDir())

	_, err := runHookScan(t, scanFlagValues{OutputJSON: "result.json"})
	if err == nil || !strings.Contains(err.Error(), "hook scans never write inside the repository") || !strings.Contains(err.Error(), "--output-json") {
		t.Fatalf("runScanCommand(--hook --output-json) error = %v, want the explicit in-repository flag rejected", err)
	}
	if code := exitCodeForError(err); code != ExitOperational {
		t.Fatalf("exit code = %d, want %d", code, ExitOperational)
	}
	if _, statErr := os.Stat(filepath.Join(root, "result.json")); !os.IsNotExist(statErr) {
		t.Fatalf("report file in repository: stat error = %v, want it never written", statErr)
	}
}

func TestRunScanCommandHookModeRejectsALocalDatabaseInsideTheRepository(t *testing.T) {
	root := hookGuardRepo(t)
	t.Setenv("PACKMON_DB_PATH", "packmon-db")
	t.Setenv("PACKMON_HISTORY_ENABLED", "")

	_, err := runHookScan(t, scanFlagValues{})
	if err == nil || !strings.Contains(err.Error(), "local database") || !strings.Contains(err.Error(), "PACKMON_DB_PATH or db.path") {
		t.Fatalf("runScanCommand(--hook) error = %v, want the in-repository database rejected", err)
	}
	if code := exitCodeForError(err); code != ExitOperational {
		t.Fatalf("exit code = %d, want %d", code, ExitOperational)
	}
	if _, statErr := os.Stat(filepath.Join(root, "packmon-db")); !os.IsNotExist(statErr) {
		t.Fatalf("database directory in repository: stat error = %v, want it never created", statErr)
	}
}

// TestRunScanCommandHookModeSkipsConfigOutputForMultipleTargets keeps the
// multi-target output check from rejecting a hook scan whose only report is a
// config-derived destination that the hook skips anyway.
func TestRunScanCommandHookModeSkipsConfigOutputForMultipleTargets(t *testing.T) {
	root := hookGuardRepo(t)
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	writeUserGlobalConfig(t, "output:\n  format: json\n  file: packmon-report.json\nrepos:\n"+
		"  - name: a\n    path: "+yamlQuote(root)+"\n"+
		"  - name: b\n    path: "+yamlQuote(sub)+"\n")
	t.Setenv("PACKMON_DB_PATH", t.TempDir())

	cmd := newScanCmd()
	cmd.SetContext(context.Background())
	var err error
	stderr := captureStderr(t, func() {
		captureStdout(t, func() {
			err = runScanCommand(cmd, nil, scanFlagValues{All: true, Hook: true, FailOn: "CRITICAL", MaxDepth: 2, Timeout: 1, Quiet: true})
		})
	})
	if err != nil {
		t.Fatalf("runScanCommand(--hook --all) error = %v, want both targets scanned", err)
	}
	if got := strings.Count(stderr, "skipping output.file"); got != 2 {
		t.Fatalf("stderr = %q, want one skip warning per target", stderr)
	}
	if _, statErr := os.Stat(filepath.Join(root, "packmon-report.json")); !os.IsNotExist(statErr) {
		t.Fatalf("report file in repository: stat error = %v, want it never written", statErr)
	}
}

func TestApplyHookScanWriteGuardRejectsEveryExplicitReportFlagInsideTheRepository(t *testing.T) {
	root := hookGuardRepo(t)

	for _, tt := range []struct {
		name  string
		flags scanFlagValues
		want  string
	}{
		{name: "json", flags: scanFlagValues{OutputJSON: "out/result.json"}, want: "--output-json"},
		{name: "sarif", flags: scanFlagValues{OutputSARIF: filepath.Join(root, "result.sarif")}, want: "--output-sarif"},
		{name: "junit", flags: scanFlagValues{OutputJUnit: "result.xml"}, want: "--output-junit"},
		{name: "html", flags: scanFlagValues{OutputHTML: "report.html"}, want: "--html"},
		{name: "git metadata", flags: scanFlagValues{OutputJSON: filepath.Join(".git", "packmon.json")}, want: "--output-json"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			settings, flags := hookGuardResolve(t, tt.flags)
			_, _, err := applyHookGuard(t, settings, flags)
			if err == nil || !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), "hook scans never write inside the repository") {
				t.Fatalf("applyHookScanWriteGuard() error = %v, want %s rejected", err, tt.want)
			}
		})
	}
}

func TestApplyHookScanWriteGuardSkipsEveryConfigReportInsideTheRepository(t *testing.T) {
	for _, format := range []string{"json", "sarif", "junit", "html"} {
		t.Run(format, func(t *testing.T) {
			hookGuardRepo(t)
			writeUserGlobalConfig(t, "output:\n  format: "+format+"\n  file: reports/packmon."+format+"\n")
			settings, flags := hookGuardResolve(t, scanFlagValues{})
			if !hasScanOutputArtifactSettings(settings) {
				t.Fatalf("settings = %+v, want the config output resolved before the guard", settings)
			}

			guarded, warnings, err := applyHookGuard(t, settings, flags)
			if err != nil {
				t.Fatalf("applyHookScanWriteGuard() error = %v, want the config output skipped", err)
			}
			if hasScanOutputArtifactSettings(guarded) {
				t.Fatalf("guarded settings still write a report: %+v", guarded)
			}
			want := "warning: --hook: skipping output.file reports/packmon." + format + " (inside the repository)\n"
			if warnings != want {
				t.Fatalf("warnings = %q, want %q", warnings, want)
			}
		})
	}
}

func TestApplyHookScanWriteGuardKeepsReportsOutsideTheRepository(t *testing.T) {
	hookGuardRepo(t)
	outside := t.TempDir()
	// A sibling whose name extends the repository name is still outside it.
	sibling := filepath.Join(filepath.Dir(mustGetwd(t)), "repo-reports", "result.json")
	configured := filepath.Join(outside, "configured.junit.xml")
	writeUserGlobalConfig(t, "output:\n  format: junit\n  file: "+yamlQuote(configured)+"\n")

	settings, flags := hookGuardResolve(t, scanFlagValues{
		OutputJSON:  sibling,
		OutputSARIF: filepath.Join(outside, "result.sarif"),
		OutputHTML:  filepath.Join(outside, "nested", "report.html"),
	})
	guarded, warnings, err := applyHookGuard(t, settings, flags)
	if err != nil || warnings != "" {
		t.Fatalf("applyHookScanWriteGuard() = %q, %v; want reports outside the repository kept silently", warnings, err)
	}
	if guarded.OutputJSON != sibling || guarded.OutputJUnit != configured || guarded.OutputHTML == "" || guarded.OutputSARIF == "" {
		t.Fatalf("guarded settings = %+v, want every outside destination kept", guarded)
	}
}

func TestApplyHookScanWriteGuardIgnoresNonHookScans(t *testing.T) {
	hookGuardRepo(t)

	settings, flags := hookGuardResolve(t, scanFlagValues{OutputJSON: "result.json"})
	settings.Hook = false
	guarded, warnings, err := applyHookGuard(t, settings, flags)
	if err != nil || warnings != "" || guarded.OutputJSON != "result.json" {
		t.Fatalf("applyHookScanWriteGuard() = %+v, %q, %v; want a manual scan to keep writing where asked", guarded, warnings, err)
	}
}

func TestApplyHookScanWriteGuardRejectsALocalDatabaseInsideTheRepository(t *testing.T) {
	hookGuardRepo(t)

	settings, flags := hookGuardResolve(t, scanFlagValues{})
	t.Setenv("PACKMON_DB_PATH", "packmon-db")
	_, _, err := applyHookGuard(t, settings, flags)
	if err == nil || !strings.Contains(err.Error(), "local database") || !strings.Contains(err.Error(), "PACKMON_DB_PATH or db.path") {
		t.Fatalf("applyHookScanWriteGuard() error = %v, want the in-repository database rejected", err)
	}
}

// TestApplyHookScanWriteGuardRejectsAnUnresolvableDefaultDatabase covers a
// hook run without a resolvable home directory: the default database has no
// location then, and the hook must fail with the way out instead of placing
// the database in the repository.
func TestApplyHookScanWriteGuardRejectsAnUnresolvableDefaultDatabase(t *testing.T) {
	root := hookGuardRepo(t)

	settings, flags := hookGuardResolve(t, scanFlagValues{})
	t.Setenv("PACKMON_DB_PATH", "")
	unsetHomeDirectory(t)
	_, _, err := applyHookGuard(t, settings, flags)
	if err == nil || !strings.Contains(err.Error(), "home directory") || !strings.Contains(err.Error(), "PACKMON_DB_PATH or db.path") {
		t.Fatalf("applyHookScanWriteGuard() error = %v, want the unknown home directory reported", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, ".packmon")); !os.IsNotExist(statErr) {
		t.Fatalf("hook guard created %s/.packmon (stat err = %v)", root, statErr)
	}
}

// TestApplyHookScanWriteGuardSkipsAnUnusedLocalDatabase covers a remote-only
// hook scan with history disabled: it never opens the local database, so its
// location does not matter.
func TestApplyHookScanWriteGuardSkipsAnUnusedLocalDatabase(t *testing.T) {
	hookGuardRepo(t)

	settings, flags := hookGuardResolve(t, scanFlagValues{})
	settings.Mode = "remote"
	t.Setenv("PACKMON_DB_PATH", "packmon-db")
	t.Setenv("PACKMON_HISTORY_ENABLED", "false")
	if _, _, err := applyHookGuard(t, settings, flags); err != nil {
		t.Fatalf("applyHookScanWriteGuard() error = %v, want an unused database location ignored", err)
	}
}

func TestApplyHookScanWriteGuardUsesTheGitReportedRepositoryDirectories(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	work := filepath.Join(t.TempDir(), "work")
	gitDir := filepath.Join(t.TempDir(), "main", ".git", "worktrees", "work")
	commonDir := filepath.Dir(filepath.Dir(gitDir))
	for _, dir := range []string{work, gitDir} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	t.Chdir(work)
	stubGitCommandOutput(t, func(_ context.Context, args ...string) ([]byte, error) {
		if !strings.Contains(strings.Join(args, " "), "rev-parse --show-toplevel --absolute-git-dir --git-common-dir") {
			return nil, errors.New("unexpected git call")
		}
		return []byte(filepath.ToSlash(work) + "\n" + filepath.ToSlash(gitDir) + "\n" + filepath.ToSlash(commonDir) + "\n"), nil
	})

	for _, path := range []string{filepath.Join(gitDir, "result.json"), filepath.Join(commonDir, "result.json")} {
		settings, flags := hookGuardResolve(t, scanFlagValues{OutputJSON: path})
		if _, _, err := applyHookGuard(t, settings, flags); err == nil || !strings.Contains(err.Error(), "--output-json") {
			t.Fatalf("applyHookScanWriteGuard(%s) error = %v, want Git metadata outside the work tree protected", path, err)
		}
	}
}

func externalHookGuardFixture(t *testing.T) string {
	t.Helper()
	isolateCLIConfigDiscovery(t)
	// The existing helper skips when CI cannot create a writable fixture
	// outside every Git ancestor of the test checkout.
	return tempDirOutsideGit(t)
}

func TestApplyHookScanWriteGuardProtectsRelativeGitCommonDirectory(t *testing.T) {
	base := externalHookGuardFixture(t)
	work := filepath.Join(base, "work")
	common := filepath.Join(base, "metadata")
	runner := filepath.Join(base, "runner", "nested")
	for _, dir := range []string{work, common, runner} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	t.Chdir(runner)
	stubGitCommandOutput(t, func(_ context.Context, args ...string) ([]byte, error) {
		if len(args) < 2 || args[0] != "-C" || filepath.Clean(args[1]) != work ||
			!strings.Contains(strings.Join(args, " "), "rev-parse --show-toplevel --absolute-git-dir --git-common-dir") {
			return nil, errors.New("unexpected git call")
		}
		return []byte(filepath.ToSlash(work) + "\n \n" + filepath.ToSlash(filepath.Join(common, "worktree")) + "\n../metadata\n"), nil
	})

	settings, flags := hookGuardResolve(t, scanFlagValues{OutputJSON: filepath.Join(common, "result.json")})
	settings.Path = work
	_, _, err := applyHookGuard(t, settings, flags)
	if err == nil || !strings.Contains(err.Error(), "--output-json") {
		t.Fatalf("relative Git common directory: error = %v, want the report blocked", err)
	}
	outside := filepath.Join(base, "outside", "result.json")
	settings, flags = hookGuardResolve(t, scanFlagValues{OutputJSON: outside})
	settings.Path = work
	if _, _, err := applyHookGuard(t, settings, flags); err != nil {
		t.Fatalf("unrelated report destination was blocked: %v", err)
	}
}

func TestApplyHookScanWriteGuardProtectsLinkedGitDirWhenGitIsUnavailable(t *testing.T) {
	base := externalHookGuardFixture(t)
	work := filepath.Join(base, "work")
	gitDir := filepath.Join(base, "metadata", "worktrees", "work")
	if err := os.MkdirAll(work, 0o750); err != nil {
		t.Fatalf("create worktree: %v", err)
	}
	if err := os.MkdirAll(gitDir, 0o750); err != nil {
		t.Fatalf("create Git directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(work, ".git"), []byte("gitdir: "+gitDir+"\n"), 0o600); err != nil {
		t.Fatalf("write linked worktree marker: %v", err)
	}
	t.Chdir(work)
	stubGitCommandOutput(t, func(context.Context, ...string) ([]byte, error) {
		return nil, errors.New("git unavailable")
	})

	settings, flags := hookGuardResolve(t, scanFlagValues{OutputJSON: filepath.Join(gitDir, "report.json")})
	_, _, err := applyHookGuard(t, settings, flags)
	if err == nil || !strings.Contains(err.Error(), "--output-json") {
		t.Fatalf("linked worktree Git directory: error = %v, want the report blocked", err)
	}
	settings, flags = hookGuardResolve(t, scanFlagValues{OutputJSON: filepath.Join(base, "outside", "report.json")})
	if _, _, err := applyHookGuard(t, settings, flags); err != nil {
		t.Fatalf("unrelated report destination was blocked: %v", err)
	}
}

func TestHookScanProtectedRootsDefaultsBlankPathToWorkingTree(t *testing.T) {
	root := hookGuardRepo(t)
	roots := hookScanProtectedRoots("  ")
	if len(roots) < 2 || roots[0] != root || roots[1] != root {
		t.Fatalf("blank scan path roots = %q, want the current worktree protected", roots)
	}
}

func TestApplyHookScanWriteGuardTreatsInvalidHistoryAndModeAsDatabaseUsers(t *testing.T) {
	for _, tt := range []struct {
		name    string
		history string
		mode    string
	}{
		{name: "invalid history", history: "invalid", mode: "remote"},
		{name: "invalid mode", history: "false", mode: "invalid"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hookGuardRepo(t)
			settings, flags := hookGuardResolve(t, scanFlagValues{})
			settings.Mode = tt.mode
			t.Setenv("PACKMON_DB_PATH", "packmon-db")
			t.Setenv("PACKMON_HISTORY_ENABLED", tt.history)

			_, _, err := applyHookGuard(t, settings, flags)
			if err == nil || !strings.Contains(err.Error(), "local database directory") {
				t.Fatalf("invalid %s guard error = %v, want in-repository database refusal", tt.name, err)
			}
		})
	}
}

// skipOrFailSymlink skips on Windows, where creating symlinks needs developer
// mode or elevated rights, and fails elsewhere.
func skipOrFailSymlink(t *testing.T, err error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skipf("creating symlinks needs developer mode or elevated rights on Windows: %v", err)
	}
	t.Fatalf("symlink: %v", err)
}

func TestPathInsideAnyRootFollowsSymlinksIntoTheRepository(t *testing.T) {
	root := t.TempDir()
	link := filepath.Join(t.TempDir(), "into-repo")
	if err := os.Symlink(root, link); err != nil {
		skipOrFailSymlink(t, err)
	}
	if !pathInsideAnyRoot([]string{root}, filepath.Join(link, "new", "result.json")) {
		t.Fatal("pathInsideAnyRoot() = false, want a path through a symlink into the repository inside")
	}
}

// TestPathInsideAnyRootFollowsDanglingSymlinks covers a destination that is,
// or runs through, a symlink whose target does not exist yet: writing it would
// create the target, so the target path decides.
func TestPathInsideAnyRootFollowsDanglingSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	intoRepo := filepath.Join(outside, "report.json")
	if err := os.Symlink(filepath.Join(root, "missing", "report.json"), intoRepo); err != nil {
		skipOrFailSymlink(t, err)
	}
	intoRepoDir := filepath.Join(outside, "reports")
	if err := os.Symlink(filepath.Join(root, "missing-dir"), intoRepoDir); err != nil {
		skipOrFailSymlink(t, err)
	}
	relativeIntoRepo := filepath.Join(root, "linked.json")
	if err := os.Symlink(filepath.Join("missing", "linked.json"), relativeIntoRepo); err != nil {
		skipOrFailSymlink(t, err)
	}
	away := filepath.Join(root, "away.json")
	if err := os.Symlink(filepath.Join(outside, "missing", "away.json"), away); err != nil {
		skipOrFailSymlink(t, err)
	}

	for _, path := range []string{intoRepo, filepath.Join(intoRepoDir, "result.json"), relativeIntoRepo} {
		if !pathInsideAnyRoot([]string{root}, path) {
			t.Fatalf("pathInsideAnyRoot(%s) = false, want a dangling symlink into the repository inside", path)
		}
	}
	// A dangling link that lives in the repository but points out of it is
	// treated conservatively: the destination path itself is inside.
	if !pathInsideAnyRoot([]string{root}, away) {
		t.Fatalf("pathInsideAnyRoot(%s) = false, want a link that lives in the repository inside", away)
	}
}

// TestPathInsideAnyRootResolvesARelativeDanglingTargetFromThePhysicalDir
// covers a dangling link with a relative target reached through a symlinked
// directory: the kernel resolves "../repo/..." against the link's physical
// directory, not against the symlinked spelling of the path.
func TestPathInsideAnyRootResolvesARelativeDanglingTargetFromThePhysicalDir(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "repo")
	physical := filepath.Join(base, "real")
	for _, dir := range []string{root, physical} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	if err := os.Symlink(filepath.Join("..", "repo", "missing", "report.json"), filepath.Join(physical, "report.json")); err != nil {
		skipOrFailSymlink(t, err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(physical, alias); err != nil {
		skipOrFailSymlink(t, err)
	}

	if !pathInsideAnyRoot([]string{root}, filepath.Join(alias, "report.json")) {
		t.Fatal("pathInsideAnyRoot() = false, want the relative dangling target resolved from the physical directory, inside the repository")
	}
}

func TestHookGuardAppendRawPreservesUnresolvedParents(t *testing.T) {
	base := filepath.Join(t.TempDir(), "alias")
	sep := string(filepath.Separator)
	path := "nested" + sep + ".." + sep + "report.json"

	for _, test := range []struct {
		name   string
		base   string
		suffix string
		want   string
	}{
		{name: "parent after alias", base: base, suffix: path, want: base + sep + path},
		{name: "leading separators", base: base, suffix: sep + sep + path, want: base + sep + path},
		{name: "base ends in separator", base: base + sep, suffix: path, want: base + sep + path},
		{name: "empty suffix", base: base, want: base},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := hookGuardAppendRaw(test.base, test.suffix); got != test.want {
				t.Fatalf("hookGuardAppendRaw(%q, %q) = %q, want %q", test.base, test.suffix, got, test.want)
			}
		})
	}
}

func TestAbsoluteDanglingSymlinkTargetPreservesAbsoluteParentSteps(t *testing.T) {
	sep := string(filepath.Separator)
	target := filepath.Join(t.TempDir(), "alias") + sep + ".." + sep + "report.json"
	got, ok := absoluteDanglingSymlinkTarget(t.TempDir(), target)
	if !ok || got != target {
		t.Fatalf("absoluteDanglingSymlinkTarget() = %q, %v; want %q, true", got, ok, target)
	}
}

func TestDanglingSymlinkTargetIgnoresRegularAndMissingFiles(t *testing.T) {
	file := filepath.Join(t.TempDir(), "regular")
	if err := os.WriteFile(file, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file, file + ".missing"} {
		if target, ok := danglingSymlinkTarget(path); ok || target != "" {
			t.Fatalf("danglingSymlinkTarget(%q) = (%q, %v), want no target", path, target, ok)
		}
	}
}

func TestApplyHookScanWriteGuardRejectsReportAfterSymlinkParent(t *testing.T) {
	root := hookGuardRepo(t)
	nested := filepath.Join(root, "nested")
	if err := os.Mkdir(nested, 0o750); err != nil {
		t.Fatalf("create repository directory: %v", err)
	}
	link := filepath.Join(t.TempDir(), "repository-link")
	if err := os.Symlink(nested, link); err != nil {
		skipOrFailSymlink(t, err)
	}
	// Join would erase the parent step before the filesystem follows the link.
	parent := link + string(filepath.Separator) + ".."
	parentInfo, err := os.Stat(parent)
	if err != nil {
		t.Fatalf("stat symlink parent: %v", err)
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		t.Fatalf("stat repository: %v", err)
	}
	if !os.SameFile(parentInfo, rootInfo) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows resolves this parent step before following the link")
		}
		t.Fatal("symlink parent did not resolve to the repository")
	}
	if err := os.Mkdir(filepath.Join(root, "reports"), 0o750); err != nil {
		t.Fatalf("create report directory: %v", err)
	}
	if err := os.Symlink(filepath.Join("reports", "result.json"), filepath.Join(root, "alias.json")); err != nil {
		skipOrFailSymlink(t, err)
	}
	for _, name := range []string{"report.json", "alias.json"} {
		t.Run(name, func(t *testing.T) {
			report := parent + string(filepath.Separator) + name
			settings, flags := hookGuardResolve(t, scanFlagValues{OutputJSON: report})

			_, _, err := applyHookGuard(t, settings, flags)
			if err == nil || !strings.Contains(err.Error(), "--output-json") {
				t.Fatalf("report through symlink parent: error = %v, want the repository write rejected", err)
			}
		})
	}
	t.Run("scan root", func(t *testing.T) {
		settings, flags := hookGuardResolve(t, scanFlagValues{OutputJSON: filepath.Join(root, "direct.json")})
		settings.Path = parent

		_, _, err := applyHookGuard(t, settings, flags)
		if err == nil || !strings.Contains(err.Error(), "--output-json") {
			t.Fatalf("scan root through symlink parent: error = %v, want the repository write rejected", err)
		}
	})
	t.Run("scan root symlink points outside", func(t *testing.T) {
		away := filepath.Join(root, "outside-link")
		if err := os.Symlink(t.TempDir(), away); err != nil {
			skipOrFailSymlink(t, err)
		}
		settings, flags := hookGuardResolve(t, scanFlagValues{OutputJSON: filepath.Join(root, "direct.json")})
		settings.Path = away

		_, _, err := applyHookGuard(t, settings, flags)
		if err == nil || !strings.Contains(err.Error(), "--output-json") {
			t.Fatalf("scan root symlink points outside: error = %v, want the original repository protected", err)
		}
	})
}

func TestApplyHookScanWriteGuardRejectsDanglingLinkWithSymlinkParentTarget(t *testing.T) {
	root := hookGuardRepo(t)
	nested := filepath.Join(root, "nested")
	if err := os.Mkdir(nested, 0o750); err != nil {
		t.Fatalf("create repository directory: %v", err)
	}
	outside := t.TempDir()
	alias := filepath.Join(outside, "alias")
	if err := os.Symlink(nested, alias); err != nil {
		skipOrFailSymlink(t, err)
	}
	link := filepath.Join(outside, "report-link.json")
	if err := os.Symlink("alias"+string(filepath.Separator)+".."+string(filepath.Separator)+"report.json", link); err != nil {
		skipOrFailSymlink(t, err)
	}
	parent := alias + string(filepath.Separator) + ".."
	parentInfo, err := os.Stat(parent)
	if err != nil {
		t.Fatalf("stat link target parent: %v", err)
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		t.Fatalf("stat repository: %v", err)
	}
	if !os.SameFile(parentInfo, rootInfo) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows resolves this parent step before following the link")
		}
		t.Fatal("link target parent did not resolve to the repository")
	}
	settings, flags := hookGuardResolve(t, scanFlagValues{OutputJSON: link})

	_, _, err = applyHookGuard(t, settings, flags)
	if err == nil || !strings.Contains(err.Error(), "--output-json") {
		t.Fatalf("dangling link with symlink parent: error = %v, want the repository write rejected", err)
	}
}

func TestAncestorIsSameFileAsAnyMatchesAnAliasedExistingParent(t *testing.T) {
	root := t.TempDir()
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		skipOrFailSymlink(t, err)
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		t.Fatalf("stat root: %v", err)
	}

	target := filepath.Join(alias, "new", "report.json")
	if !ancestorIsSameFileAsAny(target, []os.FileInfo{rootInfo}) {
		t.Fatal("aliased existing parent was not matched by file identity")
	}
	if ancestorIsSameFileAsAny(target, nil) {
		t.Fatal("a target matched without protected roots")
	}
}

func TestApplyHookScanWriteGuardRejectsLoopedReportPath(t *testing.T) {
	root := hookGuardRepo(t)
	loop := filepath.Join(root, "report-loop")
	if err := os.Symlink(filepath.Base(loop), loop); err != nil {
		skipOrFailSymlink(t, err)
	}
	settings, flags := hookGuardResolve(t, scanFlagValues{OutputJSON: loop})

	_, _, err := applyHookGuard(t, settings, flags)
	if err == nil || !strings.Contains(err.Error(), "--output-json") {
		t.Fatalf("looped in-repository report path: error = %v, want the explicit report rejected", err)
	}
}

// TestPathInsideAnyRootIgnoresCaseOnCaseInsensitiveFilesystems compares by
// file identity, so a destination spelled with different case still counts as
// inside the repository where the filesystem treats both spellings as one
// directory (Windows, default macOS).
func TestPathInsideAnyRootIgnoresCaseOnCaseInsensitiveFilesystems(t *testing.T) {
	root := filepath.Join(t.TempDir(), "CaseRepo")
	if err := os.MkdirAll(filepath.Join(root, "Reports"), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	swapped := filepath.Join(filepath.Dir(root), "caserepo", "REPORTS")
	if _, err := os.Stat(swapped); err != nil {
		t.Skipf("filesystem is case-sensitive (stat %s: %v); nothing to compare", filepath.Base(swapped), err)
	}

	for _, path := range []string{filepath.Join(swapped, "result.json"), filepath.Join(swapped, "new", "result.json")} {
		if !pathInsideAnyRoot([]string{root}, path) {
			t.Fatalf("pathInsideAnyRoot(%s) = false, want a differently cased path into the repository inside", path)
		}
	}
	if pathInsideAnyRoot([]string{root}, filepath.Join(filepath.Dir(root), "caserepo-other", "result.json")) {
		t.Fatal("pathInsideAnyRoot() = true for a sibling directory, want outside")
	}
}

func TestHookGuardTreatsReportOnAnotherVolumeAsOutside(t *testing.T) {
	repoRoot, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	outside := filepath.Join(os.TempDir(), "report.json")
	if filepath.VolumeName(repoRoot) == filepath.VolumeName(outside) {
		t.Skip("separate filesystem volumes are unavailable")
	}
	if pathWithinDir(repoRoot, outside) {
		t.Fatalf("pathWithinDir(%q, %q) = true across volumes", repoRoot, outside)
	}
	if pathInsideAnyRoot([]string{repoRoot}, outside) {
		t.Fatalf("pathInsideAnyRoot(%q, %q) = true across volumes", repoRoot, outside)
	}
}

func TestScanCommandRejectsHookWithOtherReportModes(t *testing.T) {
	isolateCLIConfigDiscovery(t)

	for _, extra := range []string{"--list-all", "--list-packages", "--outdated", "--auto-sbom"} {
		t.Run(extra, func(t *testing.T) {
			cmd := newScanCmd()
			cmd.SetArgs([]string{"--hook", extra, "."})
			cmd.SetOut(&strings.Builder{})
			cmd.SetErr(&strings.Builder{})
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), "--hook cannot be combined with "+extra) {
				t.Fatalf("scan --hook %s error = %v, want rejection", extra, err)
			}
		})
	}
}

func TestRejectHookWithReportModesAllowsPlainScans(t *testing.T) {
	for _, tt := range []struct {
		name  string
		hook  bool
		modes map[string]bool
	}{
		{name: "manual inventory", modes: map[string]bool{"--list-all": true}},
		{name: "plain hook", hook: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := rejectHookWithReportModes(tt.hook, tt.modes); err != nil {
				t.Fatalf("allowed scan mode rejected: %v", err)
			}
		})
	}
}

// TestHookStatusReportsAHookWithoutHookMode covers hooks installed before the
// scan ran with --hook: they still work but do not get the in-repository write
// guard, so status asks for a reinstall instead of reporting them as current.
func TestHookStatusReportsAHookWithoutHookMode(t *testing.T) {
	root := t.TempDir()
	hooksDir := filepath.Join(root, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o750); err != nil {
		t.Fatalf("mkdir hooks: %v", err)
	}
	legacy := "#!/bin/sh\n" + hookMarker + " -- do not edit\n# To remove: packmon hook uninstall\npackmon scan . --fail-on CRITICAL --quiet\n"
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-push"), []byte(legacy), 0o755); err != nil { //nolint:gosec // G306: a Git hook must be executable.
		t.Fatalf("write legacy hook: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte(hookScript("HIGH")), 0o755); err != nil { //nolint:gosec // G306: a Git hook must be executable.
		t.Fatalf("write current hook: %v", err)
	}
	t.Chdir(root)

	output := captureStdout(t, func() {
		if err := newHookStatusCmd().Execute(); err != nil {
			t.Fatalf("hook status: %v", err)
		}
	})
	if !strings.Contains(output, "pre-push:    packmon hook outdated (run packmon hook install to update)") {
		t.Fatalf("hook status output = %q, want the legacy pre-push hook reported as outdated", output)
	}
	if !strings.Contains(output, "pre-commit:  packmon hook installed") {
		t.Fatalf("hook status output = %q, want the current pre-commit hook reported as installed", output)
	}
}

func mustGetwd(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return wd
}
