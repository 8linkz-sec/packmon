//go:build integration

package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestAuditedQueueDeleteFailuresRollBackJobsAndAudit(t *testing.T) {
	store, _ := startDockerPostgresStore(t)
	ctx := context.Background()
	prepareQueueDeleteFailure(t, store, ctx)
	for _, action := range []struct {
		name string
		run  func() (int, error)
	}{
		{name: "purge", run: func() (int, error) {
			return store.PurgeQueueWithAudit(ctx, &db.AdminAuditEntry{Action: "queue_delete_failure_purge", IP: "127.0.0.1"})
		}},
		{name: "clear", run: func() (int, error) {
			return store.ClearQueueWithAudit(ctx, []string{db.RefreshStatusPending}, &db.AdminAuditEntry{Action: "queue_delete_failure_clear", IP: "127.0.0.1"})
		}},
	} {
		t.Run(action.name, func(t *testing.T) {
			assertAuditedQueueDeleteRollback(t, store, ctx, action.name, action.run)
		})
	}
}

func prepareQueueDeleteFailure(t *testing.T, store *Store, ctx context.Context) {
	t.Helper()
	for _, status := range []string{db.RefreshStatusPending, db.RefreshStatusDone} {
		if _, err := store.pool.Exec(ctx, `
			INSERT INTO refresh_queue (ecosystem, name, source, status)
			VALUES ('npm', $1, 'queue_delete_failure', $2)`, status, status); err != nil {
			t.Fatalf("insert %s queue job: %v", status, err)
		}
	}
	if _, err := store.pool.Exec(ctx, `
		CREATE FUNCTION test_reject_queue_delete() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'queue delete rejected'; END; $$`); err != nil {
		t.Fatalf("create delete rejection: %v", err)
	}
	if _, err := store.pool.Exec(ctx, `
		CREATE TRIGGER test_reject_queue_delete BEFORE DELETE ON refresh_queue
		FOR EACH ROW EXECUTE FUNCTION test_reject_queue_delete()`); err != nil {
		t.Fatalf("attach delete rejection: %v", err)
	}
}

func assertAuditedQueueDeleteRollback(t *testing.T, store *Store, ctx context.Context, action string, run func() (int, error)) {
	t.Helper()
	count, err := run()
	if count != 0 || err == nil || !strings.Contains(err.Error(), "delete queue jobs for audit") {
		t.Fatalf("%s = %d, %v; want no count and wrapped delete failure", action, count, err)
	}
	var remaining, audits int
	if err := store.pool.QueryRow(ctx, `SELECT COUNT(*) FROM refresh_queue WHERE source = 'queue_delete_failure'`).Scan(&remaining); err != nil {
		t.Fatalf("count queue jobs: %v", err)
	}
	if err := store.pool.QueryRow(ctx, `SELECT COUNT(*) FROM admin_audit_log WHERE action IN ('queue_delete_failure_purge', 'queue_delete_failure_clear')`).Scan(&audits); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if remaining != 2 || audits != 0 {
		t.Fatalf("%s left %d queue jobs and %d audit rows; want 2 and 0", action, remaining, audits)
	}
}
