package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type snapshotTestRow struct {
	values []any
	err    error
}

func (r snapshotTestRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i, value := range r.values {
		*dest[i].(*string) = value.(string)
	}
	return nil
}

type snapshotTestTx struct {
	pgx.Tx
	queries []string
	keys    []int64
	rows    []snapshotTestRow
	execErr error
	tag     pgconn.CommandTag
}

type snapshotStagingConn struct {
	execErr  error
	copyErr  error
	copySize int64
	queries  []string
	tables   []pgx.Identifier
	rows     [][][]any
}

func snapshotTestFinding(source string) db.MaliciousFinding {
	return db.MaliciousFinding{
		ID: "id-1", Ecosystem: "npm", Name: "example", Source: source,
		RiskType: "malware", Severity: "CRITICAL", ReferenceURLs: []byte(`[]`),
	}
}

func (conn *snapshotStagingConn) Exec(_ context.Context, query string, _ ...any) (pgconn.CommandTag, error) {
	conn.queries = append(conn.queries, query)
	return pgconn.CommandTag{}, conn.execErr
}

func (conn *snapshotStagingConn) CopyFrom(_ context.Context, table pgx.Identifier, _ []string, source pgx.CopyFromSource) (int64, error) {
	conn.tables = append(conn.tables, table)
	var rows [][]any
	for source.Next() {
		values, err := source.Values()
		if err != nil {
			return 0, err
		}
		rows = append(rows, values)
	}
	if err := source.Err(); err != nil {
		return 0, err
	}
	conn.rows = append(conn.rows, rows)
	if conn.copyErr != nil {
		return 0, conn.copyErr
	}
	if conn.copySize >= 0 {
		return conn.copySize, nil
	}
	return int64(len(rows)), nil
}

func (tx *snapshotTestTx) Exec(_ context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	tx.queries = append(tx.queries, query)
	if strings.Contains(query, "pg_advisory_xact_lock") {
		tx.keys = append(tx.keys, args[0].(int64))
	}
	return tx.tag, tx.execErr
}

func (tx *snapshotTestTx) QueryRow(_ context.Context, query string, _ ...any) pgx.Row {
	tx.queries = append(tx.queries, query)
	row := tx.rows[0]
	tx.rows = tx.rows[1:]
	return row
}

func TestMaliciousSnapshotMutationLockOrder(t *testing.T) {
	for _, tc := range []struct {
		name       string
		source     string
		allSources bool
		wantKeys   []int64
	}{
		{name: "OpenSSF", source: " OpenSSF ", wantKeys: []int64{openssfSnapshotLockKey, maliciousMutationLockKey}},
		{name: "all sources", source: "other", allSources: true, wantKeys: []int64{openssfSnapshotLockKey, maliciousMutationLockKey}},
		{name: "other source", source: "other", wantKeys: []int64{maliciousMutationLockKey}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &snapshotTestTx{}
			if err := acquireMaliciousMutationLocksTx(context.Background(), tx, tc.source, tc.allSources); err != nil {
				t.Fatal(err)
			}
			if len(tx.queries) != len(tc.wantKeys) {
				t.Fatalf("lock queries = %d, want %d", len(tx.queries), len(tc.wantKeys))
			}
			for i, query := range tx.queries {
				if !strings.Contains(query, "pg_advisory_xact_lock") {
					t.Fatalf("lock query %d = %q", i, query)
				}
				if tx.keys[i] != tc.wantKeys[i] {
					t.Fatalf("lock key %d = %d, want %d", i, tx.keys[i], tc.wantKeys[i])
				}
			}
		})
	}
}

func TestMaliciousSnapshotMutationLockFailure(t *testing.T) {
	want := errors.New("lock unavailable")
	for _, tc := range []struct {
		name   string
		source string
		label  string
	}{
		{name: "source lock", source: "openssf", label: "source lock"},
		{name: "global lock", source: "other", label: "mutation lock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := acquireMaliciousMutationLocksTx(context.Background(), &snapshotTestTx{execErr: want}, tc.source, false)
			if !errors.Is(err, want) || !strings.Contains(err.Error(), tc.label) {
				t.Fatalf("lock error = %v", err)
			}
		})
	}
}

type stagedMaliciousSnapshotCase struct {
	name string
	rows []snapshotTestRow
	want string
}

func TestValidateStagedMaliciousSnapshot(t *testing.T) {
	want := errors.New("query failed")
	for _, tc := range []stagedMaliciousSnapshotCase{
		{name: "disjoint and owned", rows: []snapshotTestRow{{err: pgx.ErrNoRows}, {err: pgx.ErrNoRows}}},
		{name: "active and withdrawn", rows: []snapshotTestRow{{values: []any{"id-1"}}}, want: "both active and withdrawn"},
		{name: "overlap lookup failure", rows: []snapshotTestRow{{err: want}}, want: "active/withdrawn sets"},
		{name: "foreign owner", rows: []snapshotTestRow{{err: pgx.ErrNoRows}, {values: []any{"id-2", "other"}}}, want: "owned by source other"},
		{name: "owner lookup failure", rows: []snapshotTestRow{{err: pgx.ErrNoRows}, {err: want}}, want: "source ownership"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertStagedMaliciousSnapshotCase(t, tc, want)
		})
	}
}

func assertStagedMaliciousSnapshotCase(t *testing.T, tc stagedMaliciousSnapshotCase, wantCause error) {
	t.Helper()
	tx := &snapshotTestTx{rows: tc.rows}
	err := validateStagedMaliciousSnapshot(context.Background(), tx, "openssf")
	if tc.want == "" {
		if err != nil || len(tx.queries) != 2 {
			t.Fatalf("validation = %v, queries = %d", err, len(tx.queries))
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), tc.want) {
		t.Fatalf("validation = %v, want %q", err, tc.want)
	}
	if strings.Contains(tc.name, "failure") && !errors.Is(err, wantCause) {
		t.Fatalf("validation lost cause: %v", err)
	}
}

func TestMaliciousSnapshotWriteResults(t *testing.T) {
	for _, tc := range []struct {
		name  string
		call  func(context.Context, pgx.Tx) (int, error)
		label string
	}{
		{name: "merge", call: mergeStagedMaliciousSnapshot, label: "merge malicious snapshot"},
		{name: "explicit withdrawal", call: func(ctx context.Context, tx pgx.Tx) (int, error) {
			return withdrawExplicitStagedMaliciousFindings(ctx, tx, "openssf")
		}, label: "withdraw explicit"},
		{name: "absent withdrawal", call: func(ctx context.Context, tx pgx.Tx) (int, error) {
			return withdrawAbsentStagedMaliciousFindings(ctx, tx, "openssf")
		}, label: "withdraw absent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &snapshotTestTx{tag: pgconn.NewCommandTag("UPDATE 3")}
			count, err := tc.call(context.Background(), tx)
			if err != nil || count != 3 || len(tx.queries) != 1 {
				t.Fatalf("write = (%d, %v), queries = %d", count, err, len(tx.queries))
			}
			want := errors.New("write failed")
			tx.execErr = want
			count, err = tc.call(context.Background(), tx)
			if count != 0 || !errors.Is(err, want) || !strings.Contains(err.Error(), tc.label) {
				t.Fatalf("failed write = (%d, %v)", count, err)
			}
		})
	}
}

func TestMaliciousSnapshotRejectsInvalidInputBeforePoolUse(t *testing.T) {
	store := &Store{}
	stream := func(func([]db.MaliciousFinding, []string) error) error { return nil }
	for _, tc := range []struct {
		name, source string
		stream       func(func([]db.MaliciousFinding, []string) error) error
		want         string
	}{
		{name: "blank source", source: "  ", stream: stream, want: "source is required"},
		{name: "unsupported source", source: "other", stream: stream, want: "unsupported"},
		{name: "missing stream", source: "openssf", want: "stream is not configured"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := store.ReplaceMaliciousFindingsSnapshot(context.Background(), tc.source, tc.stream)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("invalid input error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestMaliciousSnapshotBatchRejectsInvalidEntriesBeforeCopy(t *testing.T) {
	ctx := context.Background()
	tooMany := make([]string, db.MaliciousSnapshotBatchSize+1)
	if err := stageMaliciousSnapshotBatch(ctx, nil, "openssf", nil, tooMany); err == nil || !strings.Contains(err.Error(), "maximum") {
		t.Fatalf("oversized batch error = %v", err)
	}
	if err := stageMaliciousSnapshotBatch(ctx, nil, "openssf", nil, nil); err != nil {
		t.Fatalf("empty batch error = %v", err)
	}
	if err := stageWithdrawnMaliciousSnapshotRows(ctx, nil, []string{" \t "}); err == nil || !strings.Contains(err.Error(), "withdrawn ID is empty") {
		t.Fatalf("blank withdrawn ID error = %v", err)
	}

	finding := snapshotTestFinding("other")
	if err := stageActiveMaliciousSnapshotRows(ctx, nil, "openssf", []db.MaliciousFinding{finding}); err == nil || !strings.Contains(err.Error(), "expected \"openssf\"") {
		t.Fatalf("wrong source error = %v", err)
	}
	finding.VersionRanges = []byte(`not-json`)
	if err := stageActiveMaliciousSnapshotRows(ctx, nil, "openssf", []db.MaliciousFinding{finding}); err == nil || !strings.Contains(err.Error(), "normalize active") {
		t.Fatalf("invalid finding error = %v", err)
	}
}

func TestMaliciousSnapshotStagesActiveAndWithdrawnRows(t *testing.T) {
	conn := &snapshotStagingConn{copySize: -1}
	finding := snapshotTestFinding("openssf")
	if err := stageMaliciousSnapshotBatch(context.Background(), conn, "openssf", []db.MaliciousFinding{finding}, []string{" id-2 "}); err != nil {
		t.Fatal(err)
	}
	if len(conn.tables) != 2 || conn.tables[0][1] != maliciousSnapshotTable || conn.tables[1][1] != maliciousWithdrawnTable {
		t.Fatalf("COPY table order = %v", conn.tables)
	}
	if got := conn.rows[0][0][0]; got != "id-1" {
		t.Fatalf("active ID = %v", got)
	}
	if got := conn.rows[1][0][0]; got != "id-2" {
		t.Fatalf("withdrawn ID = %v", got)
	}
}

func TestMaliciousSnapshotStagingFailurePaths(t *testing.T) {
	want := errors.New("database failure")
	ctx := context.Background()
	if err := createMaliciousSnapshotTables(ctx, &snapshotStagingConn{execErr: want}); !errors.Is(err, want) {
		t.Fatalf("create staging tables error = %v", err)
	}
	if err := stageMaliciousSnapshot(ctx, &snapshotStagingConn{copySize: -1}, "openssf", func(func([]db.MaliciousFinding, []string) error) error {
		return want
	}, nil); !errors.Is(err, want) {
		t.Fatalf("stream error = %v", err)
	}
	if err := stageMaliciousSnapshot(ctx, &snapshotStagingConn{copySize: -1}, "openssf", func(func([]db.MaliciousFinding, []string) error) error {
		return nil
	}, nil); err == nil || !strings.Contains(err.Error(), "at least one active") {
		t.Fatalf("empty snapshot error = %v", err)
	}
	finding := snapshotTestFinding("openssf")
	stream := func(yield func([]db.MaliciousFinding, []string) error) error {
		return yield([]db.MaliciousFinding{finding}, nil)
	}
	if err := stageMaliciousSnapshot(ctx, &snapshotStagingConn{copySize: -1}, "openssf", stream, &maliciousSnapshotHooks{
		beforeFinalize: func() error { return want },
	}); !errors.Is(err, want) {
		t.Fatalf("before-finalize error = %v", err)
	}
	if err := stageMaliciousSnapshot(ctx, &snapshotStagingConn{copySize: -1}, "openssf", stream, nil); err != nil {
		t.Fatalf("valid staging: %v", err)
	}
}

func TestMaliciousSnapshotCopyFailures(t *testing.T) {
	finding := snapshotTestFinding("openssf")
	for _, tc := range []struct {
		name string
		copy func(*snapshotStagingConn) error
	}{
		{name: "active", copy: func(conn *snapshotStagingConn) error {
			return stageActiveMaliciousSnapshotRows(context.Background(), conn, "openssf", []db.MaliciousFinding{finding})
		}},
		{name: "withdrawn", copy: func(conn *snapshotStagingConn) error {
			return stageWithdrawnMaliciousSnapshotRows(context.Background(), conn, []string{"id-2"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := errors.New("COPY failed")
			if err := tc.copy(&snapshotStagingConn{copyErr: want}); !errors.Is(err, want) {
				t.Fatalf("COPY error = %v", err)
			}
			if err := tc.copy(&snapshotStagingConn{copySize: 0}); err == nil || !strings.Contains(err.Error(), "copied 0 of 1") {
				t.Fatalf("short COPY error = %v", err)
			}
		})
	}
}
