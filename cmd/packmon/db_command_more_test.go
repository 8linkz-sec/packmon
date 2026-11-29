package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/8linkz-sec/packmon/internal/db/sqlite"
	"github.com/8linkz-sec/packmon/internal/ioutils"

	"github.com/8linkz-sec/packmon/internal/testutil"
	"github.com/spf13/cobra"
)

func TestDBCommandRegistersSupportedSubcommands(t *testing.T) {
	commands := newDBCmd().Commands()
	got := make(map[string]struct{}, len(commands))
	for _, command := range commands {
		got[command.Name()] = struct{}{}
	}
	want := map[string]struct{}{
		"export": {},
		"info":   {},
		"sync":   {},
	}
	if len(commands) != len(want) {
		t.Fatalf("db command count = %d, want %d: %v", len(commands), len(want), got)
	}
	if len(got) != len(want) {
		t.Fatalf("db subcommands = %v, want exactly %v", got, want)
	}
	for name := range want {
		if _, ok := got[name]; !ok {
			t.Fatalf("db subcommands = %v, missing %q", got, name)
		}
	}
}

func TestSplitCSVTrimsEmptyValues(t *testing.T) {
	t.Parallel()

	got := splitCSV(" npm, ,go,pypi ,, ")
	want := []string{"npm", "go", "pypi"}
	if len(got) != len(want) {
		t.Fatalf("splitCSV length = %d, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("splitCSV[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestDBInfoCommandJSONReportsUninitializedDatabase(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)

	cmd := newDBInfoCmd()
	cmd.SetArgs([]string{"--json"})

	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("db info: %v", err)
		}
	})

	var info localDBInfo
	if err := json.Unmarshal([]byte(output), &info); err != nil {
		t.Fatalf("decode db info: %v\n%s", err, output)
	}
	if info.Exists {
		t.Fatalf("info.Exists = true, want false")
	}
	if info.Path != filepath.Join(dbDir, "packmon.db") {
		t.Fatalf("info.Path = %q, want db path under env dir", info.Path)
	}
}

func TestDBInfoCommandTextReportsUninitializedDatabase(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)

	cmd := newDBInfoCmd()
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("db info: %v", err)
		}
	})

	if !strings.Contains(output, "local database not initialized") || !strings.Contains(output, "Initialized:     false") {
		t.Fatalf("db info text output = %q", output)
	}
}

func TestDBInfoCommandRejectsInvalidWarnAfterEnv(t *testing.T) {
	for _, value := range []string{"soon", "-1"} {
		t.Run(value, func(t *testing.T) {
			isolateCLIConfigDiscovery(t)
			t.Setenv("PACKMON_DB_PATH", t.TempDir())
			t.Setenv("PACKMON_DB_WARN_AFTER_DAYS", value)

			err := newDBInfoCmd().Execute()
			if err == nil || !strings.Contains(err.Error(), "PACKMON_DB_WARN_AFTER_DAYS") {
				t.Fatalf("db info error = %v, want invalid PACKMON_DB_WARN_AFTER_DAYS rejection", err)
			}
		})
	}
}

func TestDBInfoAndExportCommandsUseLocalDatabase(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)
	store, dbPath := newTestSQLiteStore(t, dbDir)

	_, err := store.DB().ExecContext(context.Background(), `
		INSERT INTO vulnerabilities_local(row_key, id, ecosystem, name, version_ranges, severity)
		VALUES('GHSA-cli|go|module', 'GHSA-cli', 'go', 'module', '[]', 'LOW');
		INSERT INTO malicious_local(id, ecosystem, name, risk_type, severity)
		VALUES('MAL-cli', 'npm', 'evil', 'malware', 'CRITICAL');
		INSERT INTO reputation_findings_local(id, ecosystem, name, version, type, risk_type, severity, summary)
		VALUES('REP-cli', 'npm', 'left-pad', '1.0.0', 'supply_chain_risk', 'removed_package', 'LOW', 'reputation issue');
		INSERT INTO lifecycle_releases_local(id, ecosystem, name, product_slug, product_label, cycle, is_eol, eol_from)
		VALUES('LIFE-cli', 'pypi', 'django', 'django', 'Django', '3.2', 1, '2024-04-01T00:00:00Z');
	`)
	if err != nil {
		t.Fatalf("seed local db: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close seed store: %v", err)
	}

	assertLocalDBInfoCommand(t, dbPath)
	assertLocalDBExportCommand(t)
}

func assertLocalDBInfoCommand(t *testing.T, dbPath string) {
	t.Helper()
	infoCmd := newDBInfoCmd()
	infoCmd.SetArgs([]string{"--json"})
	infoOutput := captureStdout(t, func() {
		if err := infoCmd.Execute(); err != nil {
			t.Fatalf("db info: %v", err)
		}
	})

	var info localDBInfo
	if err := json.Unmarshal([]byte(infoOutput), &info); err != nil {
		t.Fatalf("decode info: %v\n%s", err, infoOutput)
	}
	if !info.Exists || info.Path != dbPath || info.Vulnerabilities != 1 || info.Malicious != 1 {
		t.Fatalf("db info = %+v", info)
	}
	var rawInfo map[string]any
	if err := json.Unmarshal([]byte(infoOutput), &rawInfo); err != nil {
		t.Fatalf("decode raw info: %v\n%s", err, infoOutput)
	}
	if rawInfo["reputation"] != float64(1) || rawInfo["lifecycle"] != float64(1) {
		t.Fatalf("db info JSON = %s, want reputation and lifecycle counts", infoOutput)
	}

	textCmd := newDBInfoCmd()
	textOutput := captureStdout(t, func() {
		if err := textCmd.Execute(); err != nil {
			t.Fatalf("db info text: %v", err)
		}
	})
	for _, want := range []string{"Initialized:     true", "Vulnerabilities: 1", "Malicious:       1", "Reputation:      1", "Lifecycle:       1", "Last sync:       never", "DB stale:        true"} {
		if !strings.Contains(textOutput, want) {
			t.Fatalf("db info text missing %q:\n%s", want, textOutput)
		}
	}
}

func assertLocalDBExportCommand(t *testing.T) {
	t.Helper()
	exportPath := filepath.Join(t.TempDir(), "export.json")
	if err := os.WriteFile(exportPath, []byte("old export"), 0o644); err != nil { // #nosec G306 -- test seeds an intentionally broad file to verify export tightens permissions.
		t.Fatalf("seed broad export file: %v", err)
	}
	if err := os.Chmod(exportPath, 0o644); err != nil { // #nosec G302 -- test seeds an intentionally broad file to verify export tightens permissions.
		t.Fatalf("chmod broad export file: %v", err)
	}
	exportCmd := newDBExportCmd()
	exportCmd.SetArgs([]string{"--output", exportPath})
	if err := exportCmd.Execute(); err != nil {
		t.Fatalf("db export: %v", err)
	}

	data, err := os.ReadFile(exportPath) // #nosec G304 -- test reads a generated temp-file path.
	if err != nil {
		t.Fatalf("read export: %v", err)
	}
	if !strings.Contains(string(data), `"GHSA-cli"`) ||
		!strings.Contains(string(data), `"MAL-cli"`) ||
		!strings.Contains(string(data), `"REP-cli"`) ||
		!strings.Contains(string(data), `"LIFE-cli"`) {
		t.Fatalf("export does not include seeded entries:\n%s", data)
	}
}

func TestDBExportCommandWritesPrivateOutputFile(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)
	store, _ := newTestSQLiteStore(t, dbDir)
	if _, err := store.DB().ExecContext(context.Background(), `
		INSERT INTO vulnerabilities_local(row_key, id, ecosystem, name, version_ranges, severity)
		VALUES('GHSA-private|npm|pkg', 'GHSA-private', 'npm', 'pkg', '[]', 'LOW')`); err != nil {
		t.Fatalf("seed local db: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close seed store: %v", err)
	}

	exportDir := t.TempDir()
	exportPath := filepath.Join(exportDir, "export.json")
	if err := os.WriteFile(exportPath, []byte("old export"), 0o644); err != nil { // #nosec G306 -- test seeds an intentionally broad file to verify export tightens permissions.
		t.Fatalf("seed broad export file: %v", err)
	}
	if err := os.Chmod(exportPath, 0o644); err != nil { // #nosec G302 -- test seeds an intentionally broad file to verify export tightens permissions.
		t.Fatalf("chmod broad export file: %v", err)
	}

	cmd := newDBExportCmd()
	cmd.SetArgs([]string{"--output", exportPath})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("db export: %v", err)
	}

	testutil.SkipIfPOSIXModesAreNotPreserved(t, exportDir)
	info, err := os.Stat(exportPath)
	if err != nil {
		t.Fatalf("stat export: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("export permissions = %o, want 0600", got)
	}

	data, err := os.ReadFile(exportPath) // #nosec G304 -- test reads a generated temp-file path.
	if err != nil {
		t.Fatalf("read export: %v", err)
	}
	var exported localDBExport
	if err := json.Unmarshal(data, &exported); err != nil {
		t.Fatalf("decode export: %v\n%s", err, data)
	}
	if exported.Info == nil {
		t.Fatal("export info is nil")
	}
	if filepath.IsAbs(exported.Info.Path) || strings.Contains(exported.Info.Path, dbDir) {
		t.Fatalf("export info.path = %q, want path-minimized basename", exported.Info.Path)
	}
	if exported.Info.Path != "packmon.db" {
		t.Fatalf("export info.path = %q, want packmon.db", exported.Info.Path)
	}
}

type failingCloseWriter struct {
	bytes.Buffer
	err error
}

type failingExportCloseWriter struct {
	err        error
	closeErr   error
	closeCalls int
}

func (w *failingExportCloseWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func (w *failingExportCloseWriter) Close() error {
	w.closeCalls++
	return w.closeErr
}

func (w *failingCloseWriter) Close() error {
	return w.err
}

func TestWriteLocalDBExportReturnsCloseError(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	store, _ := newTestSQLiteStore(t, dbDir)
	defer ioutils.CloseSilently(store)

	writer := &failingCloseWriter{err: errors.New("delayed writeback failed")}
	err := writeLocalDBExport(context.Background(), store, writer, writer)
	if err == nil {
		t.Fatal("writeLocalDBExport() error = nil, want close error")
	}
	if !strings.Contains(err.Error(), "close export file") || !strings.Contains(err.Error(), "delayed writeback failed") {
		t.Fatalf("writeLocalDBExport() error = %v, want close context", err)
	}
}

func TestWriteLocalDBExportHandlesNilCloserAndKeepsExportError(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	store, _ := newTestSQLiteStore(t, dbDir)
	defer ioutils.CloseSilently(store)

	var output bytes.Buffer
	if err := writeLocalDBExport(context.Background(), store, &output, nil); err != nil {
		t.Fatalf("writeLocalDBExport() with nil closer: %v", err)
	}
	if output.Len() == 0 {
		t.Fatal("writeLocalDBExport() with nil closer wrote no export")
	}

	exportErr := errors.New("export write failed")
	closeErr := errors.New("close also failed")
	writer := &failingExportCloseWriter{err: exportErr, closeErr: closeErr}
	err := writeLocalDBExport(context.Background(), store, writer, writer)
	if !errors.Is(err, exportErr) {
		t.Fatalf("writeLocalDBExport() error = %v, want export error", err)
	}
	if errors.Is(err, closeErr) {
		t.Fatalf("writeLocalDBExport() error = %v, must not replace export error with close error", err)
	}
	if writer.closeCalls != 1 {
		t.Fatalf("close calls = %d, want 1", writer.closeCalls)
	}
}

func TestPrintSyncRemovalStatsReportsMixedCounters(t *testing.T) {
	stats := sqlite.SyncStats{
		FullCleared: sqlite.SyncRemovalStats{
			Vulnerabilities: 2,
			Reputation:      1,
		},
		TombstoneDeleted: sqlite.SyncRemovalStats{
			Malicious: 3,
			Lifecycle: 4,
		},
		ReputationDisabled: sqlite.SyncRemovalStats{
			Reputation: 5,
		},
	}

	output := captureStdout(t, func() {
		printSyncRemovalStats(stats)
	})
	for _, want := range []string{
		"Removed cached rows:",
		"Full sync clear: vulnerabilities=2 malicious=0 reputation=1 lifecycle=0",
		"Tombstones: vulnerabilities=0 malicious=3 reputation=0 lifecycle=4",
		"Reputation disabled on server: vulnerabilities=0 malicious=0 reputation=5 lifecycle=0",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("printSyncRemovalStats() output missing %q:\n%s", want, output)
		}
	}

	noRemovalOutput := captureStdout(t, func() {
		printSyncRemovalStats(sqlite.SyncStats{})
	})
	if noRemovalOutput != "" {
		t.Fatalf("printSyncRemovalStats() without removals = %q, want empty", noRemovalOutput)
	}
}

func TestDBInfoReportsLastSyncAgeAndExportStdout(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)
	store, _ := newTestSQLiteStore(t, dbDir)
	ctx := context.Background()
	lastSync := time.Now().UTC().Add(-25 * time.Hour).Truncate(time.Second)
	if err := store.SetSyncMeta(ctx, "last_sync_at", lastSync.Format(time.RFC3339)); err != nil {
		t.Fatalf("set last sync: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, `
		INSERT INTO vulnerabilities_local(row_key, id, ecosystem, name, version_ranges, severity)
		VALUES('GHSA-stdout|npm|pkg', 'GHSA-stdout', 'npm', 'pkg', '[]', 'LOW')`); err != nil {
		t.Fatalf("seed local db: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close seed store: %v", err)
	}

	infoOutput := captureStdout(t, func() {
		if err := newDBInfoCmd().Execute(); err != nil {
			t.Fatalf("db info text: %v", err)
		}
	})
	for _, want := range []string{"Last sync:", "DB age:          1 day", "DB stale:"} {
		if !strings.Contains(infoOutput, want) {
			t.Fatalf("db info output missing %q:\n%s", want, infoOutput)
		}
	}

	exportOutput := captureStdout(t, func() {
		if err := newDBExportCmd().Execute(); err != nil {
			t.Fatalf("db export stdout: %v", err)
		}
	})
	if !strings.Contains(exportOutput, `"GHSA-stdout"`) {
		t.Fatalf("db export stdout missing seeded advisory:\n%s", exportOutput)
	}
}

func TestDBExportCommandRejectsUninitializedDatabase(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	t.Setenv("PACKMON_DB_PATH", t.TempDir())

	err := newDBExportCmd().Execute()
	if err == nil || !strings.Contains(err.Error(), "local database does not exist yet") {
		t.Fatalf("db export uninitialized error = %v", err)
	}
}

func TestDBInfoCommandReturnsPathResolutionErrorWithoutOutput(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	if err := os.WriteFile(".packmon.yaml", []byte("db: ["), 0o600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}

	var commandErr error
	output := captureStdout(t, func() {
		commandErr = newDBInfoCmd().Execute()
	})
	if commandErr == nil || !strings.Contains(commandErr.Error(), "parse") {
		t.Fatalf("db info error = %v, want config parse error", commandErr)
	}
	if output != "" {
		t.Fatalf("db info output = %q, want no success output", output)
	}
}

func TestDBInfoCommandReturnsCorruptDatabaseErrorWithoutOutput(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dbDir, "packmon.db"), []byte("not sqlite"), 0o600); err != nil {
		t.Fatalf("write corrupt local database: %v", err)
	}
	t.Setenv("PACKMON_DB_PATH", dbDir)

	var commandErr error
	output := captureStdout(t, func() {
		commandErr = newDBInfoCmd().Execute()
	})
	if commandErr == nil || !strings.Contains(commandErr.Error(), "file is not a database") {
		t.Fatalf("db info error = %v, want corrupt-database error", commandErr)
	}
	if output != "" {
		t.Fatalf("db info output = %q, want no success output", output)
	}
}

func TestDBSyncCommandReturnsSQLiteOpenErrorWithoutSuccessOutput(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbParent := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(dbParent, []byte("file"), 0o600); err != nil {
		t.Fatalf("write invalid database parent: %v", err)
	}
	t.Setenv("PACKMON_DB_PATH", dbParent)

	cmd := newDBSyncCmd()
	cmd.SetArgs([]string{"--server", "https://server.example"})
	var commandErr error
	output := captureStdout(t, func() {
		commandErr = cmd.Execute()
	})
	if commandErr == nil || !strings.Contains(commandErr.Error(), "open local database") {
		t.Fatalf("db sync error = %v, want SQLite-open context", commandErr)
	}
	if output != "" {
		t.Fatalf("db sync output = %q, want no success output", output)
	}
}

func TestDBExportCommandReturnsOutputCreationErrorWithoutSuccessOutput(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)
	store, _ := newTestSQLiteStore(t, dbDir)
	if err := store.Close(); err != nil {
		t.Fatalf("close seed store: %v", err)
	}

	outputPath := filepath.Join(t.TempDir(), "missing", "export.json")
	cmd := newDBExportCmd()
	cmd.SetArgs([]string{"--output", outputPath})
	var commandErr error
	output := captureStdout(t, func() {
		commandErr = cmd.Execute()
	})
	if commandErr == nil || !strings.Contains(commandErr.Error(), "create export file") {
		t.Fatalf("db export error = %v, want output-create context", commandErr)
	}
	if output != "" {
		t.Fatalf("db export output = %q, want no success output", output)
	}
	if _, err := os.Stat(outputPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("export path stat error = %v, want no output file", err)
	}
}

func TestDBSyncCommandReturnsConfigLoadErrors(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	if err := os.WriteFile(".packmon.yaml", []byte("server: ["), 0o600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}

	err := newDBSyncCmd().Execute()
	if err == nil || !strings.Contains(err.Error(), "parse") {
		t.Fatalf("db sync config load error = %v", err)
	}
}

func TestDBSyncCommandRejectsUnsupportedSourceBeforeOpeningDatabase(t *testing.T) {
	isolateCLIConfigDiscovery(t)

	cmd := newDBSyncCmd()
	cmd.SetArgs([]string{"--source", "osv"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "supported: server") {
		t.Fatalf("db sync unsupported source error = %v", err)
	}
}

func TestDBSyncCommandReadsConfigSource(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	if err := os.WriteFile(defaultCLIConfigFile, []byte("db:\n  sync_source: osv\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	err := newDBSyncCmd().Execute()
	if err == nil || !strings.Contains(err.Error(), `source "osv"`) {
		t.Fatalf("db sync config source error = %v, want unsupported osv source", err)
	}
}

func TestDBSyncCommandRequiresServerURL(t *testing.T) {
	isolateCLIConfigDiscovery(t)

	cmd := newDBSyncCmd()
	cmd.SetArgs([]string{})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "missing server URL") {
		t.Fatalf("db sync missing server error = %v", err)
	}
}

func TestDBSyncCommandFetchesFromServerAndPrintsSummary(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)
	t.Setenv("PACKMON_API_KEY", "secret")

	var gotAuth, gotEco, gotLimit string
	handlerErrors := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/sync" {
			reportHandlerError(w, handlerErrors, http.StatusNotFound, "path = %q, want /api/v1/sync", r.URL.Path)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotEco = r.URL.Query().Get("ecosystem")
		gotLimit = r.URL.Query().Get("limit")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"synced_at":"` + time.Now().UTC().Format(time.RFC3339) + `",
			"vulnerabilities":[{"id":"GHSA-db-sync","ecosystem":"npm","name":"left-pad","version_ranges":"[]","severity":"LOW","summary":"synced"}],
			"malicious":[{"id":"MAL-db-sync","ecosystem":"npm","name":"evil","risk_type":"malware","severity":"CRITICAL","summary":"bad"}],
			"reputation":[{"id":"REP-db-sync","ecosystem":"npm","name":"left-pad","version":"1.0.0","type":"supply_chain_risk","risk_type":"removed_package","severity":"LOW","summary":"reputation"}],
			"lifecycle":[{"id":"LIFE-db-sync","ecosystem":"pypi","name":"django","product_slug":"django","product_label":"Django","cycle":"3.2","is_eol":true,"eol_from":"2024-04-01T00:00:00Z"}]
		}`))
	}))
	defer srv.Close()

	cmd := newDBSyncCmd()
	cmd.SetArgs([]string{"--server", srv.URL, "--ecosystems", " npm,go ", "--timeout", "3", "--insecure-allow-http"})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("db sync: %v", err)
		}
	})
	assertNoHandlerError(t, handlerErrors)

	if gotAuth != "Bearer secret" || gotEco != "npm,go" || gotLimit == "" {
		t.Fatalf("sync request auth=%q ecosystem=%q limit=%q", gotAuth, gotEco, gotLimit)
	}
	if !strings.Contains(output, "Local database synchronized") ||
		!strings.Contains(output, "Vulnerabilities: 1") ||
		!strings.Contains(output, "Malicious:       1") ||
		!strings.Contains(output, "Reputation:      1") ||
		!strings.Contains(output, "Lifecycle:       1") {
		t.Fatalf("db sync output = %q", output)
	}

	verify, _ := newTestSQLiteStore(t, dbDir)
	vulns, err := verify.FindVulnerabilities(context.Background(), "npm", "left-pad", "1.0.0")
	if err != nil {
		t.Fatalf("FindVulnerabilities() error = %v", err)
	}
	if len(vulns) != 1 || vulns[0].AdvisoryID != "GHSA-db-sync" {
		t.Fatalf("synced vulnerabilities = %+v", vulns)
	}
}

func TestDBSyncCommandPrintsRemovedRows(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)
	store, _ := newTestSQLiteStore(t, dbDir)
	if _, err := store.DB().ExecContext(context.Background(), `
		INSERT INTO vulnerabilities_local(row_key, id, ecosystem, name, version_ranges, severity)
		VALUES('GHSA-remove|npm|left-pad', 'GHSA-remove', 'npm', 'left-pad', '[]', 'LOW');
		INSERT INTO malicious_local(id, ecosystem, name, risk_type, severity)
		VALUES('MAL-remove', 'npm', 'evil', 'malware', 'CRITICAL');
		INSERT INTO reputation_findings_local(id, ecosystem, name, version, type, risk_type, severity)
		VALUES('REP-remove', 'npm', 'removed', '1.0.0', 'supply_chain_risk', 'removed_package', 'LOW');
		INSERT INTO lifecycle_releases_local(id, ecosystem, name, product_slug, product_label, cycle, is_eol)
		VALUES('LIFE-remove', 'npm', 'oldlib', 'oldlib', 'oldlib', '1.0', 1);
	`); err != nil {
		t.Fatalf("seed local db: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close seed store: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"synced_at":"` + time.Now().UTC().Format(time.RFC3339) + `","feed_status":"healthy"}`))
	}))
	defer srv.Close()

	cmd := newDBSyncCmd()
	cmd.SetArgs([]string{"--server", srv.URL, "--full", "--insecure-allow-http"})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("db sync: %v", err)
		}
	})

	for _, want := range []string{
		"Removed cached rows:",
		"Full sync clear: vulnerabilities=1 malicious=1 reputation=1 lifecycle=1",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("db sync output missing %q:\n%s", want, output)
		}
	}
}

func TestDBSyncCommandRejectsFilteredFullSync(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)

	handlerErrors := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reportHandlerError(w, handlerErrors, http.StatusBadRequest, "db sync sent filtered full sync request")
	}))
	defer srv.Close()

	cmd := newDBSyncCmd()
	cmd.SetArgs([]string{"--server", srv.URL, "--ecosystems", "npm", "--full", "--insecure-allow-http"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "filtered full sync") {
		t.Fatalf("db sync filtered full error = %v", err)
	}
	assertNoHandlerError(t, handlerErrors)
}

func TestDBSyncCommandRejectsInsecureHTTPWithoutOptIn(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)

	handlerErrors := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reportHandlerError(w, handlerErrors, http.StatusBadRequest, "db sync sent request over plain HTTP without opt-in")
	}))
	defer srv.Close()

	cmd := newDBSyncCmd()
	cmd.SetArgs([]string{"--server", srv.URL})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "refusing to use insecure server URL") {
		t.Fatalf("db sync insecure HTTP error = %v", err)
	}
	assertNoHandlerError(t, handlerErrors)
}

func TestDBSyncCommandRedactsPACKMONServerURLFromErrors(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)
	t.Setenv("PACKMON_SERVER", "http://user:server-secret@example.test/private?token=query-secret")

	cmd := newDBSyncCmd()
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "refusing to use insecure server URL") {
		t.Fatalf("db sync insecure secret server error = %v", err)
	}
	for _, leaked := range []string{"server-secret", "query-secret", "/private", "token=query-secret"} {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("db sync error leaked %q in %q", leaked, err.Error())
		}
	}
}

func TestDBSyncCommandUsesConfiguredCABundle(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"synced_at":"` + time.Now().UTC().Format(time.RFC3339) + `"}`))
	}))
	defer srv.Close()

	caFile := filepath.Join(t.TempDir(), "server-ca.pem")
	writeServerCertPEM(t, srv, caFile)

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("home: %v", err)
	}
	userCfgDir := filepath.Join(home, ".packmon", "config")
	if err := os.MkdirAll(userCfgDir, 0o750); err != nil {
		t.Fatalf("mkdir user config dir: %v", err)
	}
	config := "server: " + strconvQuoteForYAML(srv.URL) + "\n" +
		"cacert: " + strconvQuoteForYAML(caFile) + "\n" +
		"timeout: 3\n"
	if err := os.WriteFile(filepath.Join(userCfgDir, "packmon.yaml"), []byte(config), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	output := captureStdout(t, func() {
		if err := newDBSyncCmd().Execute(); err != nil {
			t.Fatalf("db sync with configured CA: %v", err)
		}
	})
	if !strings.Contains(output, "Local database synchronized") {
		t.Fatalf("db sync output = %q", output)
	}
}

func TestDBSyncCommandCACertFlagWinsOverEnvAndConfig(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"synced_at":"` + time.Now().UTC().Format(time.RFC3339) + `"}`))
	}))
	defer srv.Close()

	tempDir := t.TempDir()
	goodCA := filepath.Join(tempDir, "server-ca.pem")
	badCA := filepath.Join(tempDir, "bad-ca.pem")
	writeServerCertPEM(t, srv, goodCA)
	if err := os.WriteFile(badCA, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write bad CA: %v", err)
	}
	t.Setenv("PACKMON_CA_CERT", badCA)

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("home: %v", err)
	}
	userCfgDir := filepath.Join(home, ".packmon", "config")
	if err := os.MkdirAll(userCfgDir, 0o750); err != nil {
		t.Fatalf("mkdir user config dir: %v", err)
	}
	config := "server: " + strconvQuoteForYAML(srv.URL) + "\n" +
		"cacert: " + strconvQuoteForYAML(badCA) + "\n" +
		"timeout: 3\n"
	if err := os.WriteFile(filepath.Join(userCfgDir, "packmon.yaml"), []byte(config), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := newDBSyncCmd()
	cmd.SetArgs([]string{"--cacert", goodCA})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("db sync with flag CA: %v", err)
		}
	})
	if !strings.Contains(output, "Local database synchronized") {
		t.Fatalf("db sync output = %q", output)
	}
}

func TestDBSyncCommandRejectsInvalidBooleanEnv(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	t.Setenv("PACKMON_DB_PATH", t.TempDir())
	t.Setenv("PACKMON_INSECURE_ALLOW_HTTP", "maybe")
	t.Setenv("PACKMON_API_KEY", "secret")

	cmd := newDBSyncCmd()
	cmd.SetArgs([]string{"--server", "http://127.0.0.1:1"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "PACKMON_INSECURE_ALLOW_HTTP") {
		t.Fatalf("db sync error = %v, want invalid PACKMON_INSECURE_ALLOW_HTTP rejection", err)
	}
}

func TestDBSyncCommandRejectsInvalidTimeoutEnv(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	t.Setenv("PACKMON_DB_PATH", t.TempDir())
	t.Setenv("PACKMON_TIMEOUT", "later")
	t.Setenv("PACKMON_INSECURE_ALLOW_HTTP", "true")
	t.Setenv("PACKMON_API_KEY", "secret")

	cmd := newDBSyncCmd()
	cmd.SetArgs([]string{"--server", "http://127.0.0.1:1"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "PACKMON_TIMEOUT") {
		t.Fatalf("db sync error = %v, want invalid PACKMON_TIMEOUT rejection", err)
	}
}

func TestDBSyncCommandRejectsNonPositiveTimeoutEnv(t *testing.T) {
	for _, timeout := range []string{"0", "-1"} {
		t.Run(timeout, func(t *testing.T) {
			isolateCLIConfigDiscovery(t)
			t.Setenv("PACKMON_TIMEOUT", timeout)

			cmd := newDBSyncCmd()
			cmd.SetArgs([]string{"--server", "https://server.example"})
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), "PACKMON_TIMEOUT must be greater than zero") {
				t.Fatalf("db sync error = %v, want non-positive PACKMON_TIMEOUT rejection", err)
			}
		})
	}
}

func TestDBSyncCommandRejectsNonPositiveTimeout(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	t.Setenv("PACKMON_DB_PATH", t.TempDir())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"synced_at":"` + time.Now().UTC().Format(time.RFC3339) + `"}`))
	}))
	defer srv.Close()

	cmd := newDBSyncCmd()
	cmd.SetArgs([]string{"--server", srv.URL, "--insecure-allow-http", "--timeout=-1"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "timeout must be greater than zero") {
		t.Fatalf("db sync error = %v, want non-positive timeout rejection", err)
	}
}

// One second past the largest whole-second time.Duration (9223372036s): the
// value passes the positive check but would overflow time.Duration into a
// negative, immediately expired sync deadline.
const overflowingDBSyncTimeoutSeconds = "9223372037"

// skipUnless64BitInt skips tests whose timeout values only fit a 64-bit int;
// on 32-bit builds such values are already rejected while parsing.
func skipUnless64BitInt(t *testing.T) {
	t.Helper()
	if strconv.IntSize < 64 {
		t.Skip("timeout overflow is only reachable with a 64-bit int")
	}
}

func TestResolveDBSyncSettingsRejectsOverflowingTimeoutFlag(t *testing.T) {
	skipUnless64BitInt(t)
	t.Setenv("PACKMON_TIMEOUT", "")

	cmd := newDBSyncCmd()
	if err := cmd.Flags().Set("timeout", overflowingDBSyncTimeoutSeconds); err != nil {
		t.Fatalf("set timeout flag: %v", err)
	}
	_, err := resolveDBSyncSettings(cmd, &cliConfig{Server: "https://server.example", DB: cliDBConfig{SyncSource: "server"}})
	if err == nil || !strings.Contains(err.Error(), "timeout must be at most 9223372036 seconds") {
		t.Fatalf("resolveDBSyncSettings() error = %v, want overflowing --timeout rejection", err)
	}
}

func TestResolveDBSyncSettingsRejectsOverflowingTimeoutEnv(t *testing.T) {
	skipUnless64BitInt(t)
	t.Setenv("PACKMON_TIMEOUT", overflowingDBSyncTimeoutSeconds)

	_, err := resolveDBSyncSettings(newDBSyncCmd(), &cliConfig{Server: "https://server.example", DB: cliDBConfig{SyncSource: "server"}})
	if err == nil || !strings.Contains(err.Error(), "PACKMON_TIMEOUT must be at most 9223372036 seconds") {
		t.Fatalf("resolveDBSyncSettings() error = %v, want overflowing PACKMON_TIMEOUT rejection", err)
	}
}

func TestResolveDBSyncSettingsRejectsOverflowingTimeoutConfig(t *testing.T) {
	skipUnless64BitInt(t)
	t.Setenv("PACKMON_TIMEOUT", "")
	overflowing, err := strconv.Atoi(overflowingDBSyncTimeoutSeconds)
	if err != nil {
		t.Fatalf("parse overflowing timeout: %v", err)
	}

	_, err = resolveDBSyncSettings(newDBSyncCmd(), &cliConfig{
		Server:  "https://server.example",
		Timeout: overflowing,
		DB:      cliDBConfig{SyncSource: "server"},
	})
	if err == nil || !strings.Contains(err.Error(), "timeout must be at most 9223372036 seconds") {
		t.Fatalf("resolveDBSyncSettings() error = %v, want overflowing config timeout rejection", err)
	}
}

func TestResolveDBSyncSettingsAcceptsLargestRepresentableTimeout(t *testing.T) {
	skipUnless64BitInt(t)
	t.Setenv("PACKMON_TIMEOUT", "")

	cmd := newDBSyncCmd()
	if err := cmd.Flags().Set("timeout", "9223372036"); err != nil {
		t.Fatalf("set timeout flag: %v", err)
	}
	settings, err := resolveDBSyncSettings(cmd, &cliConfig{Server: "https://server.example", DB: cliDBConfig{SyncSource: "server"}})
	if err != nil {
		t.Fatalf("resolveDBSyncSettings() error = %v", err)
	}
	if want := 9223372036 * time.Second; settings.timeout != want {
		t.Fatalf("timeout = %s, want %s", settings.timeout, want)
	}
}

func TestResolveDBSyncSettingsRejectsUnsetConfiguredAPIKeyEnv(t *testing.T) {
	t.Setenv("PACKMON_API_KEY", "")

	_, err := resolveDBSyncSettings(newDBSyncCmd(), &cliConfig{
		Server:    "https://server.example",
		APIKeyEnv: "PACKMON_MISSING_SYNC_KEY",
		DB:        cliDBConfig{SyncSource: "server"},
	})
	if err == nil {
		t.Fatal("resolveDBSyncSettings() error = nil, want unset api_key_env rejection")
	}
	if !strings.Contains(err.Error(), `api_key_env "PACKMON_MISSING_SYNC_KEY" is not set`) {
		t.Fatalf("resolveDBSyncSettings() error = %v, want configured api_key_env context", err)
	}
}

func TestResolveDBSyncSettingsAppliesFlagEnvConfigPrecedence(t *testing.T) {
	t.Setenv("PACKMON_SERVER", "https://env.example")
	t.Setenv("PACKMON_API_KEY", "env-secret")
	t.Setenv("PACKMON_CA_CERT", "env-ca.pem")
	t.Setenv("PACKMON_INSECURE_ALLOW_HTTP", "true")
	t.Setenv("PACKMON_ECOSYSTEMS", "env-npm,env-go")
	t.Setenv("PACKMON_TIMEOUT", "5")
	t.Setenv("PACKMON_ALLOW_SECRET_FLAGS", "true")

	falseValue := false
	cfg := &cliConfig{
		Server:            "https://config.example",
		APIKey:            "config-secret",
		APIKeyEnv:         "PACKMON_MISSING_SYNC_KEY",
		CACert:            "config-ca.pem",
		InsecureAllowHTTP: &falseValue,
		Ecosystems:        []string{"config-npm"},
		Timeout:           3,
		DB:                cliDBConfig{SyncSource: "server"},
	}

	cmd := newDBSyncCmd()
	if err := cmd.Flags().Set("server", "https://flag.example"); err != nil {
		t.Fatalf("set server flag: %v", err)
	}
	if err := cmd.Flags().Set("api-key", "flag-secret"); err != nil {
		t.Fatalf("set api-key flag: %v", err)
	}
	if err := cmd.Flags().Set("cacert", "flag-ca.pem"); err != nil {
		t.Fatalf("set cacert flag: %v", err)
	}
	if err := cmd.Flags().Set("insecure-allow-http", "false"); err != nil {
		t.Fatalf("set insecure flag: %v", err)
	}
	if err := cmd.Flags().Set("ecosystems", " flag-npm,flag-go "); err != nil {
		t.Fatalf("set ecosystems flag: %v", err)
	}
	if err := cmd.Flags().Set("full", "true"); err != nil {
		t.Fatalf("set full flag: %v", err)
	}
	if err := cmd.Flags().Set("timeout", "7"); err != nil {
		t.Fatalf("set timeout flag: %v", err)
	}

	settings, err := resolveDBSyncSettings(cmd, cfg)
	if err != nil {
		t.Fatalf("resolveDBSyncSettings() error = %v", err)
	}
	assertFlagDBSyncSettings(t, settings)
}

func assertFlagDBSyncSettings(t *testing.T, settings dbSyncSettings) {
	t.Helper()
	if settings.serverURL != "https://flag.example" {
		t.Fatalf("serverURL = %q, want flag value", settings.serverURL)
	}
	if settings.apiKey != "flag-secret" {
		t.Fatalf("apiKey = %q, want flag value", settings.apiKey)
	}
	if settings.caCertFile != "flag-ca.pem" {
		t.Fatalf("caCertFile = %q, want flag value", settings.caCertFile)
	}
	if settings.allowInsecureHTTP {
		t.Fatal("allowInsecureHTTP = true, want explicit false flag to override true env")
	}
	wantEcosystems := []string{"flag-npm", "flag-go"}
	if len(settings.ecosystems) != len(wantEcosystems) {
		t.Fatalf("ecosystems = %v, want %v", settings.ecosystems, wantEcosystems)
	}
	for i := range wantEcosystems {
		if settings.ecosystems[i] != wantEcosystems[i] {
			t.Fatalf("ecosystems[%d] = %q, want %q", i, settings.ecosystems[i], wantEcosystems[i])
		}
	}
	if !settings.full {
		t.Fatal("full = false, want true")
	}
	if settings.timeout != 7*time.Second {
		t.Fatalf("timeout = %s, want 7s", settings.timeout)
	}
}

type dbSyncMalformedFlagCase struct {
	name         string
	wrongFlag    string
	wrongType    string
	setChanged   bool
	changedValue string
	wantError    string
}

func TestResolveDBSyncSettingsPropagatesFlagReaderErrors(t *testing.T) {
	tests := []dbSyncMalformedFlagCase{
		{name: "source", wrongFlag: "source", wrongType: "bool", wantError: "get string value of flag of type bool"},
		{name: "server", wrongFlag: "server", wrongType: "bool", setChanged: true, changedValue: "true", wantError: "get string value of flag of type bool"},
		{name: "cacert", wrongFlag: "cacert", wrongType: "bool", setChanged: true, changedValue: "true", wantError: "get string value of flag of type bool"},
		{name: "insecure allow HTTP", wrongFlag: "insecure-allow-http", wrongType: "string", setChanged: true, changedValue: "false", wantError: "get bool value of flag of type string"},
		{name: "ecosystems", wrongFlag: "ecosystems", wrongType: "bool", setChanged: true, changedValue: "true", wantError: "get string value of flag of type bool"},
		{name: "timeout", wrongFlag: "timeout", wrongType: "string", wantError: "get int value of flag of type string"},
		{name: "full", wrongFlag: "full", wrongType: "string", wantError: "get bool value of flag of type string"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertDBSyncMalformedFlagCase(t, tt)
		})
	}
}

func assertDBSyncMalformedFlagCase(t *testing.T, tt dbSyncMalformedFlagCase) {
	t.Helper()
	for _, key := range []string{
		"PACKMON_SERVER", "PACKMON_API_KEY", "PACKMON_CA_CERT", "PACKMON_CA_CERT_FILE",
		"PACKMON_INSECURE_ALLOW_HTTP", "PACKMON_ECOSYSTEMS", "PACKMON_TIMEOUT", "PACKMON_ALLOW_SECRET_FLAGS",
	} {
		t.Setenv(key, "")
	}
	isolateLatestRegistryEnvironment(t)

	cmd := newMalformedDBSyncCommand(t, tt)
	settings, err := resolveDBSyncSettings(cmd, &cliConfig{
		Server: "https://config.example",
		DB:     cliDBConfig{SyncSource: "server"},
	})
	if err == nil {
		t.Fatalf("resolveDBSyncSettings() = %+v, nil; want --%s type error", settings, tt.wrongFlag)
	}
	if settings.serverURL != "" || settings.apiKey != "" || settings.caCertFile != "" ||
		settings.allowInsecureHTTP || len(settings.ecosystems) != 0 || settings.full || settings.timeout != 0 {
		t.Fatalf("resolveDBSyncSettings() returned partial settings after --%s error: %+v", tt.wrongFlag, settings)
	}
	if !strings.Contains(err.Error(), tt.wantError) {
		t.Fatalf("resolveDBSyncSettings() error = %v for --%s, want substring %q", err, tt.wrongFlag, tt.wantError)
	}
}

func newMalformedDBSyncCommand(t *testing.T, tt dbSyncMalformedFlagCase) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{}
	flags := cmd.Flags()

	addBool := func(name string, value bool) {
		if tt.wrongFlag == name && tt.wrongType == "string" {
			flags.String(name, "false", "")
			return
		}
		flags.Bool(name, value, "")
	}
	addInt := func(name string, value int) {
		if tt.wrongFlag == name && tt.wrongType == "string" {
			flags.String(name, strconv.Itoa(value), "")
			return
		}
		flags.Int(name, value, "")
	}

	addMalformedDBSyncStringFlag(cmd, tt, "source", "server")
	addMalformedDBSyncStringFlag(cmd, tt, "server", "https://flag.example")
	addMalformedDBSyncStringFlag(cmd, tt, "api-key", "")
	addMalformedDBSyncStringFlag(cmd, tt, "cacert", "")
	addBool("insecure-allow-http", false)
	addMalformedDBSyncStringFlag(cmd, tt, "ecosystems", "")
	addInt("timeout", 60)
	addBool("full", false)
	if tt.setChanged {
		if err := flags.Set(tt.wrongFlag, tt.changedValue); err != nil {
			t.Fatalf("mark malformed --%s changed: %v", tt.wrongFlag, err)
		}
		if !flags.Changed(tt.wrongFlag) {
			t.Fatalf("--%s Changed = false, want true", tt.wrongFlag)
		}
	}

	return cmd
}

func addMalformedDBSyncStringFlag(cmd *cobra.Command, tt dbSyncMalformedFlagCase, name, value string) {
	if tt.wrongFlag == name && tt.wrongType == "bool" {
		cmd.Flags().Bool(name, false, "")
		return
	}
	if tt.wrongFlag == name && tt.wrongType == "string" {
		cmd.Flags().String(name, value, "")
		return
	}
	cmd.Flags().String(name, value, "")
}

func TestResolveDBSyncSettingsRejectsAPIKeyFlagByDefault(t *testing.T) {
	cmd := newDBSyncCmd()
	if err := cmd.Flags().Set("server", "https://flag.example"); err != nil {
		t.Fatalf("set server flag: %v", err)
	}
	if err := cmd.Flags().Set("api-key", "argv-sync-secret"); err != nil {
		t.Fatalf("set api-key flag: %v", err)
	}

	_, err := resolveDBSyncSettings(cmd, &cliConfig{DB: cliDBConfig{SyncSource: "server"}})
	if err == nil {
		t.Fatal("resolveDBSyncSettings() error = nil, want api-key flag rejection")
	}
	for _, want := range []string{"--api-key", "PACKMON_API_KEY", "PACKMON_ALLOW_SECRET_FLAGS"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("resolveDBSyncSettings() error = %v, want %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "argv-sync-secret") {
		t.Fatalf("resolveDBSyncSettings() error leaked secret: %v", err)
	}
}

func TestResolveDBSyncSettingsCACertFileEnvWinsOverLegacyAlias(t *testing.T) {
	t.Setenv("PACKMON_SERVER", "https://env.example")
	t.Setenv("PACKMON_CA_CERT", "legacy-ca.pem")
	t.Setenv("PACKMON_CA_CERT_FILE", "preferred-ca.pem")

	settings, err := resolveDBSyncSettings(newDBSyncCmd(), &cliConfig{
		Server: "https://config.example",
		CACert: "config-ca.pem",
		DB:     cliDBConfig{SyncSource: "server"},
	})
	if err != nil {
		t.Fatalf("resolveDBSyncSettings() error = %v", err)
	}
	if settings.caCertFile != "preferred-ca.pem" {
		t.Fatalf("caCertFile = %q, want preferred PACKMON_CA_CERT_FILE value", settings.caCertFile)
	}
}

func TestResolveDBSyncRunLoadsConfigAndAppliesEnvPrecedence(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)
	t.Setenv("PACKMON_SERVER", "https://env.example")
	t.Setenv("PACKMON_API_KEY", "env-secret")
	t.Setenv("PACKMON_CA_CERT", "legacy-ca.pem")
	t.Setenv("PACKMON_CA_CERT_FILE", "preferred-ca.pem")
	t.Setenv("PACKMON_ECOSYSTEMS", "npm,go")
	t.Setenv("PACKMON_TIMEOUT", "5")

	if err := os.WriteFile(defaultCLIConfigFile, []byte(`
server: https://config.example
api_key: config-secret
cacert: config-ca.pem
ecosystems: [pypi]
timeout: 3
db:
  sync_source: server
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	run, err := resolveDBSyncRun(newDBSyncCmd())
	if err != nil {
		t.Fatalf("resolveDBSyncRun() error = %v", err)
	}

	if run.dbPath != filepath.Join(dbDir, "packmon.db") {
		t.Fatalf("dbPath = %q, want db path under PACKMON_DB_PATH", run.dbPath)
	}
	if run.settings.serverURL != "https://env.example" {
		t.Fatalf("serverURL = %q, want environment value", run.settings.serverURL)
	}
	if run.settings.apiKey != "env-secret" {
		t.Fatalf("apiKey = %q, want environment value", run.settings.apiKey)
	}
	if run.settings.caCertFile != "preferred-ca.pem" {
		t.Fatalf("caCertFile = %q, want PACKMON_CA_CERT_FILE value", run.settings.caCertFile)
	}
	if run.settings.timeout != 5*time.Second {
		t.Fatalf("timeout = %s, want 5s", run.settings.timeout)
	}
	wantEcosystems := []string{"npm", "go"}
	if len(run.settings.ecosystems) != len(wantEcosystems) {
		t.Fatalf("ecosystems = %v, want %v", run.settings.ecosystems, wantEcosystems)
	}
	for i := range wantEcosystems {
		if run.settings.ecosystems[i] != wantEcosystems[i] {
			t.Fatalf("ecosystems[%d] = %q, want %q", i, run.settings.ecosystems[i], wantEcosystems[i])
		}
	}
}

func TestDBSyncCommandUsesConfigAndEnvironmentPrecedence(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dbDir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dbDir)
	t.Setenv("PACKMON_SYNC_KEY", "config-env-key")
	t.Setenv("PACKMON_INSECURE_ALLOW_HTTP", "true")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("home: %v", err)
	}
	userCfgDir := filepath.Join(home, ".packmon", "config")
	if err := os.MkdirAll(userCfgDir, 0o750); err != nil {
		t.Fatalf("mkdir user config dir: %v", err)
	}

	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Header.Get("Authorization")+" "+r.URL.Query().Get("ecosystem"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"synced_at":"` + time.Now().UTC().Format(time.RFC3339) + `"}`))
	}))
	defer srv.Close()

	config := "server: " + strconvQuoteForYAML(srv.URL) + "\n" +
		"api_key_env: PACKMON_SYNC_KEY\n" +
		"ecosystems: [npm, go]\n" +
		"timeout: 4\n"
	if err := os.WriteFile(filepath.Join(userCfgDir, "packmon.yaml"), []byte(config), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := newDBSyncCmd()
	if err := cmd.Execute(); err != nil {
		t.Fatalf("db sync config: %v", err)
	}

	t.Setenv("PACKMON_SERVER", srv.URL)
	t.Setenv("PACKMON_API_KEY", "env-key")
	t.Setenv("PACKMON_ECOSYSTEMS", "pypi")
	t.Setenv("PACKMON_TIMEOUT", "5")
	cmd = newDBSyncCmd()
	if err := cmd.Execute(); err != nil {
		t.Fatalf("db sync env: %v", err)
	}

	want := []string{"Bearer config-env-key npm,go", "Bearer env-key pypi"}
	if len(requests) != len(want) {
		t.Fatalf("requests = %v, want %v", requests, want)
	}
	for i := range want {
		if requests[i] != want[i] {
			t.Fatalf("request[%d] = %q, want %q", i, requests[i], want[i])
		}
	}
}
