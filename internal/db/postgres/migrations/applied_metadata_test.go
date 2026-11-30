package migrations

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
)

type appliedMetadataCase struct {
	name, want string
	values     []any
	queryErr   error
}

func TestValidateAppliedMigrationRowRejectsInconsistentMetadata(t *testing.T) {
	migration := migrationFile{version: 1, name: "001_initial.up.sql", sql: "SELECT 1"}
	checksum := migrationChecksum(migration.sql)
	wantQueryErr := errors.New("metadata unavailable")
	for _, tc := range []appliedMetadataCase{
		{name: "valid", values: []any{migration.name, checksum, false}},
		{name: "missing row", want: "missing metadata"},
		{name: "query error", queryErr: wantQueryErr, want: "read metadata"},
		{name: "dirty", values: []any{migration.name, checksum, true}, want: "database is dirty"},
		{name: "missing name", values: []any{nil, checksum, false}, want: "missing name"},
		{name: "blank name", values: []any{" ", checksum, false}, want: "missing name"},
		{name: "wrong name", values: []any{"other.up.sql", checksum, false}, want: "name mismatch"},
		{name: "missing checksum", values: []any{migration.name, nil, false}, want: "missing checksum"},
		{name: "blank checksum", values: []any{migration.name, " ", false}, want: "missing checksum"},
		{name: "checksum mismatch", values: []any{migration.name, "wrong", false}, want: "checksum mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertAppliedMetadataCase(t, migration, tc)
		})
	}
}

func assertAppliedMetadataCase(t *testing.T, migration migrationFile, tc appliedMetadataCase) {
	t.Helper()
	state := &scriptedMigrationDB{queryRows: func(query string) (driver.Rows, error) {
		return tc.metadataRows(t, query)
	}}
	connection := sql.OpenDB(scriptedConnector{db: state})
	t.Cleanup(func() { _ = connection.Close() })
	err := validateAppliedMigrationRow(context.Background(), connection, migration)
	if tc.want == "" {
		if err != nil {
			t.Fatalf("valid metadata error = %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), tc.want) {
		t.Fatalf("metadata error = %v, want %q", err, tc.want)
	}
	if tc.queryErr != nil && !errors.Is(err, tc.queryErr) {
		t.Fatalf("metadata error lost cause: %v", err)
	}
}

func (tc appliedMetadataCase) metadataRows(t *testing.T, query string) (driver.Rows, error) {
	t.Helper()
	if !strings.Contains(query, "FROM schema_migrations") {
		t.Fatalf("unexpected metadata query: %s", query)
	}
	if tc.queryErr != nil {
		return nil, tc.queryErr
	}
	if tc.values == nil {
		return &scriptedResultRows{done: true}, nil
	}
	return scriptedRows(tc.values), nil
}
