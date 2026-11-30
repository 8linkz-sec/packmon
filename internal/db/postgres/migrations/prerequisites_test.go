package migrations

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
)

func TestMigrationPrerequisitesSkipWithoutDirective(t *testing.T) {
	if err := validateMigrationPrerequisites(context.Background(), nil, migrationFile{sql: "SELECT 1"}); err != nil {
		t.Fatal(err)
	}
}

type pgStatPrerequisiteCase struct {
	name, queryErrOn, computeID, schema, libraries, want string
	available, installed, superuser, usable              bool
}

func TestPGStatStatementsPrerequisiteDecisions(t *testing.T) {
	wantQueryErr := errors.New("catalog unavailable")
	for _, tc := range []pgStatPrerequisiteCase{
		{name: "installed and usable", available: true, installed: true, schema: "public", computeID: "auto", usable: true},
		{name: "extension catalog fails", queryErrOn: "pg_available_extensions", want: "check pg_stat_statements prerequisite"},
		{name: "query ID setting fails", available: true, queryErrOn: "compute_query_id", want: "check compute_query_id prerequisite"},
		{name: "query IDs disabled", available: true, computeID: "off", want: "requires compute_query_id"},
		{name: "extension unavailable", computeID: "on", want: "extension files"},
		{name: "wrong schema", available: true, installed: true, schema: "other", computeID: "on", want: "schema public"},
		{name: "installed probe fails", available: true, installed: true, schema: "public", computeID: "on", queryErrOn: "public.pg_stat_statements", want: "shared_preload_libraries"},
		{name: "non-superuser cannot install", available: true, computeID: "on", want: "database administrator"},
		{name: "preload setting fails", available: true, superuser: true, computeID: "on", queryErrOn: "shared_preload_libraries", want: "check shared_preload_libraries"},
		{name: "preload missing", available: true, superuser: true, computeID: "on", libraries: "auto_explain", want: "shared_preload_libraries"},
		{name: "preloaded superuser", available: true, superuser: true, computeID: "on", libraries: "auto_explain, pg_stat_statements"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertPGStatPrerequisiteCase(t, tc, wantQueryErr)
		})
	}
}

func assertPGStatPrerequisiteCase(t *testing.T, tc pgStatPrerequisiteCase, wantQueryErr error) {
	t.Helper()
	state := &scriptedMigrationDB{queryRows: func(query string) (driver.Rows, error) {
		return tc.prerequisiteRows(t, query, wantQueryErr)
	}}
	connection := sql.OpenDB(scriptedConnector{db: state})
	t.Cleanup(func() { _ = connection.Close() })
	migration := migrationFile{name: "048_pg_stat_statements.up.sql", sql: "-- " + pgStatStatementsDirective}
	err := validateMigrationPrerequisites(context.Background(), connection, migration)
	if tc.want == "" {
		if err != nil {
			t.Fatalf("prerequisite error = %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), tc.want) {
		t.Fatalf("prerequisite error = %v, want %q", err, tc.want)
	}
	if tc.queryErrOn != "" && !errors.Is(err, wantQueryErr) {
		t.Fatalf("prerequisite lost catalog error: %v", err)
	}
}

func (tc pgStatPrerequisiteCase) prerequisiteRows(t *testing.T, query string, wantQueryErr error) (driver.Rows, error) {
	t.Helper()
	if tc.queryErrOn != "" && strings.Contains(query, tc.queryErrOn) {
		return nil, wantQueryErr
	}
	switch {
	case strings.Contains(query, "pg_available_extensions"):
		return scriptedRows([]any{tc.available, tc.installed, tc.schema, tc.superuser}), nil
	case strings.Contains(query, "compute_query_id"):
		return scriptedRows([]any{tc.computeID}), nil
	case strings.Contains(query, "public.pg_stat_statements"):
		return scriptedRows([]any{tc.usable}), nil
	case strings.Contains(query, "shared_preload_libraries"):
		return scriptedRows([]any{tc.libraries}), nil
	default:
		t.Fatalf("unexpected prerequisite query: %s", query)
		return nil, nil
	}
}
