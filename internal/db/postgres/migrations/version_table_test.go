package migrations

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
)

func TestEnsureVersionTableReportsFailedDDL(t *testing.T) {
	want := errors.New("DDL rejected")
	for _, tc := range []struct {
		name, failedStatement, label string
	}{
		{name: "schema table", failedStatement: "CREATE TABLE IF NOT EXISTS schema_migrations (", label: "ensure version table"},
		{name: "event table", failedStatement: "CREATE TABLE IF NOT EXISTS schema_migration_events (", label: "ensure migration event table"},
		{name: "event index", failedStatement: "idx_schema_migration_events_started_at", label: "ensure migration event index"},
		{name: "legacy metadata column", failedStatement: "ADD COLUMN IF NOT EXISTS checksum", label: "extend version table"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := &scriptedMigrationDB{execErrOn: tc.failedStatement, execErr: want}
			connection := sql.OpenDB(scriptedConnector{db: state})
			t.Cleanup(func() { _ = connection.Close() })
			err := ensureVersionTable(context.Background(), connection)
			if !errors.Is(err, want) || !strings.Contains(err.Error(), tc.label) {
				t.Fatalf("ensure version table error = %v", err)
			}
		})
	}

	connection := sql.OpenDB(scriptedConnector{db: &scriptedMigrationDB{}})
	t.Cleanup(func() { _ = connection.Close() })
	if err := ensureVersionTable(context.Background(), connection); err != nil {
		t.Fatalf("ensure version table: %v", err)
	}
}

type currentVersionCase struct {
	name     string
	rows     driver.Rows
	queryErr error
	version  int
	dirty    bool
	found    bool
}

func TestCurrentVersionDistinguishesEmptyDirtyAndQueryFailure(t *testing.T) {
	want := errors.New("version query failed")
	for _, tc := range []currentVersionCase{
		{name: "empty", rows: &scriptedResultRows{done: true}},
		{name: "clean", rows: scriptedRows([]any{int64(42), false}), version: 42, found: true},
		{name: "dirty", rows: scriptedRows([]any{int64(43), true}), version: 43, dirty: true, found: true},
		{name: "query failure", queryErr: want},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertCurrentVersionCase(t, tc)
		})
	}
}

func assertCurrentVersionCase(t *testing.T, tc currentVersionCase) {
	t.Helper()
	state := &scriptedMigrationDB{queryRows: func(query string) (driver.Rows, error) {
		if !strings.Contains(query, "FROM schema_migrations") {
			t.Fatalf("unexpected version query: %s", query)
		}
		return tc.rows, tc.queryErr
	}}
	connection := sql.OpenDB(scriptedConnector{db: state})
	t.Cleanup(func() { _ = connection.Close() })
	version, dirty, found, err := currentVersion(context.Background(), connection)
	if tc.queryErr != nil {
		if !errors.Is(err, tc.queryErr) {
			t.Fatalf("version error = %v", err)
		}
		return
	}
	if err != nil || version != tc.version || dirty != tc.dirty || found != tc.found {
		t.Fatalf("version = (%d, %v, %v, %v)", version, dirty, found, err)
	}
}
