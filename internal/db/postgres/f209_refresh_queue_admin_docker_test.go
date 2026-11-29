//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestF209RefreshQueueAdminStateAndAuditContractsAgainstPostgres(t *testing.T) {
	store, _ := startDockerPostgresStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)

	insert := func(name, source, status string, priority int, requested time.Time, processed *time.Time, diagnostic *string) int {
		t.Helper()
		var id int
		if err := store.pool.QueryRow(ctx, `
			INSERT INTO refresh_queue (ecosystem, name, source, priority, status, requested_at, processed_at, error)
			VALUES ('npm', $1, $2, $3, $4, $5, $6, $7)
			RETURNING id`, name, source, priority, status, requested, processed, diagnostic).Scan(&id); err != nil {
			t.Fatalf("insert queue fixture %q: %v", name, err)
		}
		return id
	}

	pendingOld := insert("pending-old", "socket", db.RefreshStatusPending, 3, base, nil, nil)
	pendingNew := insert("pending-new", "socket", db.RefreshStatusPending, 2, base.Add(10*time.Minute), nil, nil)
	processingOld := insert("processing-old", "socket", db.RefreshStatusProcessing, 1, base.Add(-time.Minute), &base, nil)
	pausedID := insert("paused", "socket", db.RefreshStatusPaused, 2, base.Add(-2*time.Hour), &base, f209StringPtr("paused diagnostic"))
	doneAt := base.Add(20 * time.Minute)
	doneID := insert("done", "other", db.RefreshStatusDone, 1, base.Add(-3*time.Hour), &doneAt, nil)
	errorAt := base.Add(30 * time.Minute)
	errorID := insert("error", "other", db.RefreshStatusError, 1, base.Add(-4*time.Hour), &errorAt, f209StringPtr("upstream token=query-secret failed"))
	insert("empty-source", "", db.RefreshStatusPending, 1, base.Add(-5*time.Hour), nil, nil)

	fixture := f209QueueFixture{base: base, pendingOld: pendingOld, pendingNew: pendingNew, processingOld: processingOld, pausedID: pausedID, doneID: doneID, errorID: errorID}
	assertF209QueueListing(t, store, ctx, fixture)
	assertF209AuditedTransitions(t, store, ctx, fixture)
	assertF209DirectTransitionWrappers(t, store, ctx, fixture)
	assertF209RefusedTransitions(t, store, ctx, fixture)
	assertF209MalformedTransitionAudits(t, store, ctx, fixture, insert)
	assertF209MalformedClearAudit(t, store, ctx, fixture)
	assertF209EmptyClearAudit(t, store, ctx, fixture)
	assertF209MalformedPurgeAudits(t, store, ctx, fixture)
	assertF209PurgeAudit(t, store, ctx, fixture)
}

type f209QueueFixture struct {
	base                                                             time.Time
	pendingOld, pendingNew, processingOld, pausedID, doneID, errorID int
}

func assertF209QueueListing(t *testing.T, store *Store, ctx context.Context, fixture f209QueueFixture) {
	t.Helper()
	oldest, err := store.OldestQueueJobs(ctx)
	if err != nil {
		t.Fatalf("OldestQueueJobs() error = %v", err)
	}
	if got := oldest["socket"]; !got.Equal(fixture.base.Add(-time.Minute)) {
		t.Fatalf("OldestQueueJobs()[socket] = %s, want processing timestamp %s", got, fixture.base.Add(-time.Minute))
	}
	if _, ok := oldest["other"]; ok {
		t.Fatalf("OldestQueueJobs() included terminal source: %#v", oldest)
	}
	if _, ok := oldest[""]; ok {
		t.Fatalf("OldestQueueJobs() included empty source: %#v", oldest)
	}

	paused, err := store.ListQueueJobsPage(ctx, " PAUSED ", 10, -4)
	if err != nil || len(paused) != 1 || paused[0].ID != fixture.pausedID || paused[0].Error != "paused diagnostic" || paused[0].ProcessedAt == nil {
		t.Fatalf("ListQueueJobsPage(paused) = %+v, %v; want complete paused row", paused, err)
	}
	all, err := store.ListQueueJobsPage(ctx, "not-a-status", 3, 1)
	if err != nil || len(all) != 3 {
		t.Fatalf("ListQueueJobsPage(invalid status) len/error = %d/%v, want unfiltered page of 3", len(all), err)
	}

	if count, err := store.PruneRefreshQueue(ctx, 0); count != 0 || err != nil {
		t.Fatalf("PruneRefreshQueue(disabled) = %d, %v; want 0, nil", count, err)
	}
}

func assertF209AuditedTransitions(t *testing.T, store *Store, ctx context.Context, fixture f209QueueFixture) {
	t.Helper()
	if err := store.UpdateQueueJobPriorityWithAudit(ctx, fixture.pendingOld, 0, queueAuditEntry("f209_priority", fixture.pendingOld)); err != nil {
		t.Fatalf("UpdateQueueJobPriorityWithAudit() error = %v", err)
	}
	assertF209QueueAuditTransition(t, store, ctx, "f209_priority", f209QueueState{db.RefreshStatusPending, 3}, f209QueueState{db.RefreshStatusPending, 0})

	if err := store.PauseQueueJobWithAudit(ctx, fixture.pendingOld, queueAuditEntry("f209_pause", fixture.pendingOld)); err != nil {
		t.Fatalf("PauseQueueJobWithAudit() error = %v", err)
	}
	assertF209QueueAuditTransition(t, store, ctx, "f209_pause", f209QueueState{db.RefreshStatusPending, 0}, f209QueueState{db.RefreshStatusPaused, 0})

	if err := store.ResumeQueueJobWithAudit(ctx, fixture.pendingOld, queueAuditEntry("f209_resume", fixture.pendingOld)); err != nil {
		t.Fatalf("ResumeQueueJobWithAudit() error = %v", err)
	}
	assertF209QueueAuditTransition(t, store, ctx, "f209_resume", f209QueueState{db.RefreshStatusPaused, 0}, f209QueueState{db.RefreshStatusPending, 0})

	if err := store.RetryQueueJobWithAudit(ctx, fixture.pausedID, queueAuditEntry("f209_retry", fixture.pausedID)); err != nil {
		t.Fatalf("RetryQueueJobWithAudit(paused) error = %v", err)
	}
	retried := queueJobByID(t, store, ctx, fixture.pausedID)
	if retried.Status != db.RefreshStatusPending || retried.ProcessedAt != nil || retried.Error != "" || !retried.RequestedAt.After(fixture.base) {
		t.Fatalf("retried paused job = %+v, want fresh pending state", retried)
	}
	assertF209QueueAuditTransition(t, store, ctx, "f209_retry", f209QueueState{db.RefreshStatusPaused, 2}, f209QueueState{db.RefreshStatusPending, 2})
}

func assertF209DirectTransitionWrappers(t *testing.T, store *Store, ctx context.Context, fixture f209QueueFixture) {
	t.Helper()
	if err := store.UpdateQueueJobPriority(ctx, fixture.pendingNew, 1); err != nil {
		t.Fatalf("UpdateQueueJobPriority() error = %v", err)
	}
	if err := store.PauseQueueJob(ctx, fixture.pendingNew); err != nil {
		t.Fatalf("PauseQueueJob() error = %v", err)
	}
	if err := store.ResumeQueueJob(ctx, fixture.pendingNew); err != nil {
		t.Fatalf("ResumeQueueJob() error = %v", err)
	}
	if err := store.PauseQueueJob(ctx, fixture.pendingNew); err != nil {
		t.Fatalf("PauseQueueJob(retry fixture) error = %v", err)
	}
	if err := store.RetryQueueJob(ctx, fixture.pendingNew); err != nil {
		t.Fatalf("RetryQueueJob() error = %v", err)
	}
	if got := queueJobByID(t, store, ctx, fixture.pendingNew); got.Status != db.RefreshStatusPending || got.Priority != 1 || got.ProcessedAt != nil || got.Error != "" {
		t.Fatalf("direct queue transition wrappers left job in unexpected state: %+v", got)
	}
}

func assertF209RefusedTransitions(t *testing.T, store *Store, ctx context.Context, fixture f209QueueFixture) {
	t.Helper()
	failureCases := []struct {
		name string
		call func() error
	}{
		{name: "invalid priority", call: func() error {
			return store.UpdateQueueJobPriorityWithAudit(ctx, fixture.pendingOld, 4, queueAuditEntry("f209_invalid_priority", fixture.pendingOld))
		}},
		{name: "priority missing", call: func() error {
			return store.UpdateQueueJobPriorityWithAudit(ctx, 999999, 1, queueAuditEntry("f209_missing_priority", 999999))
		}},
		{name: "retry missing", call: func() error {
			return store.RetryQueueJobWithAudit(ctx, 999999, queueAuditEntry("f209_missing_retry", 999999))
		}},
		{name: "pause missing", call: func() error {
			return store.PauseQueueJobWithAudit(ctx, 999999, queueAuditEntry("f209_missing_pause", 999999))
		}},
		{name: "resume missing", call: func() error {
			return store.ResumeQueueJobWithAudit(ctx, 999999, queueAuditEntry("f209_missing_resume", 999999))
		}},
		{name: "pause terminal", call: func() error {
			return store.PauseQueueJobWithAudit(ctx, fixture.doneID, queueAuditEntry("f209_invalid_pause", fixture.doneID))
		}},
		{name: "resume pending", call: func() error {
			return store.ResumeQueueJobWithAudit(ctx, fixture.pendingOld, queueAuditEntry("f209_invalid_resume", fixture.pendingOld))
		}},
		{name: "retry pending", call: func() error {
			return store.RetryQueueJobWithAudit(ctx, fixture.pendingOld, queueAuditEntry("f209_invalid_retry", fixture.pendingOld))
		}},
	}
	for _, tc := range failureCases {
		t.Run(tc.name, func(t *testing.T) {
			before := f209QueueAuditCount(t, store, ctx)
			if err := tc.call(); err == nil {
				t.Fatalf("queue action error = nil, want refusal")
			}
			if after := f209QueueAuditCount(t, store, ctx); after != before {
				t.Fatalf("audit rows after refused action = %d, want %d", after, before)
			}
		})
	}
	if got := queueJobByID(t, store, ctx, fixture.pendingOld); got.Status != db.RefreshStatusPending || got.Priority != 0 {
		t.Fatalf("refused actions changed pending job: %+v", got)
	}
	if got := queueJobByID(t, store, ctx, fixture.doneID); got.Status != db.RefreshStatusDone {
		t.Fatalf("refused pause changed done job: %+v", got)
	}
}

func assertF209MalformedTransitionAudits(t *testing.T, store *Store, ctx context.Context, fixture f209QueueFixture, insert func(string, string, string, int, time.Time, *time.Time, *string) int) {
	t.Helper()
	malformedPriorityID := insert("malformed-priority", "audit", db.RefreshStatusPending, 3, fixture.base, nil, nil)
	malformedPauseID := insert("malformed-pause", "audit", db.RefreshStatusPending, 2, fixture.base, nil, nil)
	malformedRetryID := insert("malformed-retry", "audit", db.RefreshStatusPaused, 1, fixture.base, &fixture.base, f209StringPtr("retry failure"))
	malformedResumeID := insert("malformed-resume", "audit", db.RefreshStatusPaused, 1, fixture.base, &fixture.base, f209StringPtr("resume failure"))
	malformedTransitions := []struct {
		name       string
		jobID      int
		wantStatus string
		wantPrio   int
		call       func(*db.AdminAuditEntry) error
	}{
		{name: "priority", jobID: malformedPriorityID, wantStatus: db.RefreshStatusPending, wantPrio: 3, call: func(audit *db.AdminAuditEntry) error {
			return store.UpdateQueueJobPriorityWithAudit(ctx, malformedPriorityID, 0, audit)
		}},
		{name: "pause", jobID: malformedPauseID, wantStatus: db.RefreshStatusPending, wantPrio: 2, call: func(audit *db.AdminAuditEntry) error {
			return store.PauseQueueJobWithAudit(ctx, malformedPauseID, audit)
		}},
		{name: "retry", jobID: malformedRetryID, wantStatus: db.RefreshStatusPaused, wantPrio: 1, call: func(audit *db.AdminAuditEntry) error {
			return store.RetryQueueJobWithAudit(ctx, malformedRetryID, audit)
		}},
		{name: "resume", jobID: malformedResumeID, wantStatus: db.RefreshStatusPaused, wantPrio: 1, call: func(audit *db.AdminAuditEntry) error {
			return store.ResumeQueueJobWithAudit(ctx, malformedResumeID, audit)
		}},
	}
	for _, tc := range malformedTransitions {
		t.Run("malformed "+tc.name+" audit", func(t *testing.T) {
			beforeAudit := f209QueueAuditCount(t, store, ctx)
			audit := &db.AdminAuditEntry{Action: "f209_malformed_" + tc.name, Details: json.RawMessage(`{"broken"`), IP: "127.0.0.1"}
			err := tc.call(audit)
			if err == nil || !strings.Contains(err.Error(), "encode queue "+tc.name+" audit details") {
				t.Fatalf("malformed %s audit error = %v", tc.name, err)
			}
			if afterAudit := f209QueueAuditCount(t, store, ctx); afterAudit != beforeAudit {
				t.Fatalf("malformed %s audit appended row: before=%d after=%d", tc.name, beforeAudit, afterAudit)
			}
			job := queueJobByID(t, store, ctx, tc.jobID)
			if job.Status != tc.wantStatus || job.Priority != tc.wantPrio {
				t.Fatalf("malformed %s audit did not roll back job: %+v", tc.name, job)
			}
		})
	}
}

func assertF209MalformedClearAudit(t *testing.T, store *Store, ctx context.Context, fixture f209QueueFixture) {
	t.Helper()
	malformed := &db.AdminAuditEntry{Action: "f209_malformed_clear", Details: json.RawMessage(`{"broken"`), IP: "127.0.0.1"}
	if _, err := store.ClearQueueWithAudit(ctx, []string{"pending"}, malformed); err == nil || !strings.Contains(err.Error(), "encode queue clear audit job details") {
		t.Fatalf("ClearQueueWithAudit(malformed details) error = %v", err)
	}
	for _, id := range []int{fixture.pendingOld, fixture.pausedID} {
		if got := queueJobByID(t, store, ctx, id); got.Status != db.RefreshStatusPending {
			t.Fatalf("failed audited clear changed job %d: %+v", id, got)
		}
	}
}

func assertF209EmptyClearAudit(t *testing.T, store *Store, ctx context.Context, fixture f209QueueFixture) {
	t.Helper()
	beforeEmptyClear := f209QueueAuditCount(t, store, ctx)
	cleared, err := store.ClearQueueWithAudit(ctx, []string{"processing", "unknown"}, &db.AdminAuditEntry{Action: "f209_empty_clear", IP: "127.0.0.1"})
	if err != nil || cleared != 0 {
		t.Fatalf("ClearQueueWithAudit(non-clearable) = %d, %v; want 0, nil", cleared, err)
	}
	if got := queueJobByID(t, store, ctx, fixture.processingOld); got.Status != db.RefreshStatusProcessing {
		t.Fatalf("empty clear changed processing job: %+v", got)
	}
	if count := f209QueueAuditCount(t, store, ctx); count != beforeEmptyClear+1 {
		t.Fatalf("empty clear audit count = %d, want %d", count, beforeEmptyClear+1)
	}
	entry := f209LatestQueueAudit(t, store, ctx, "f209_empty_clear")
	details := queueAuditDetailsFromEntry(t, entry)
	if details["cleared"] != "0" || details["total_deleted"] != "0" || details["sample_count"] != "0" || details["truncated"] != "false" {
		t.Fatalf("empty clear audit details = %#v, want zero summary", details)
	}
	if jobs := queueAuditJobsFromEntry(t, entry, "cleared_jobs"); len(jobs) != 0 {
		t.Fatalf("empty clear audit jobs = %+v, want empty", jobs)
	}
}

func assertF209MalformedPurgeAudits(t *testing.T, store *Store, ctx context.Context, fixture f209QueueFixture) {
	t.Helper()
	nilAuditBefore := queueJobByID(t, store, ctx, fixture.errorID)
	malformedPurge := &db.AdminAuditEntry{Action: "f209_malformed_purge", Details: json.RawMessage(`{"broken"`), IP: "127.0.0.1"}
	if _, err := store.PurgeQueueWithAudit(ctx, malformedPurge); err == nil || !strings.Contains(err.Error(), "encode queue purge audit job details") {
		t.Fatalf("PurgeQueueWithAudit(malformed details) error = %v", err)
	}
	if afterMalformed := queueJobByID(t, store, ctx, fixture.errorID); afterMalformed.Status != nilAuditBefore.Status || afterMalformed.Error != nilAuditBefore.Error {
		t.Fatalf("failed malformed-audit purge changed job: before=%+v after=%+v", nilAuditBefore, afterMalformed)
	}
	if _, err := store.PurgeQueueWithAudit(ctx, nil); !errors.Is(err, db.ErrAdminAuditLog) {
		t.Fatalf("PurgeQueueWithAudit(nil audit) error = %v, want ErrAdminAuditLog", err)
	}
	nilAuditAfter := queueJobByID(t, store, ctx, fixture.errorID)
	if nilAuditAfter.Status != nilAuditBefore.Status || nilAuditAfter.Error != nilAuditBefore.Error || nilAuditAfter.ProcessedAt == nil {
		t.Fatalf("failed nil-audit purge changed job: before=%+v after=%+v", nilAuditBefore, nilAuditAfter)
	}
}

func assertF209PurgeAudit(t *testing.T, store *Store, ctx context.Context, fixture f209QueueFixture) {
	t.Helper()
	purged, err := store.PurgeQueueWithAudit(ctx, &db.AdminAuditEntry{Action: "f209_purge", IP: "127.0.0.1"})
	if err != nil || purged != 2 {
		t.Fatalf("PurgeQueueWithAudit() = %d, %v; want 2, nil", purged, err)
	}
	purgeEntry := f209LatestQueueAudit(t, store, ctx, "f209_purge")
	purgeDetails := queueAuditDetailsFromEntry(t, purgeEntry)
	if purgeDetails["purged"] != "2" || purgeDetails["total_deleted"] != "2" || purgeDetails["sample_count"] != "2" || purgeDetails["truncated"] != "false" {
		t.Fatalf("purge audit details = %#v, want complete two-row summary", purgeDetails)
	}
	purgedJobs := queueAuditJobsFromEntry(t, purgeEntry, "purged_jobs")
	if len(purgedJobs) != 2 {
		t.Fatalf("purged audit jobs = %+v, want two terminal jobs", purgedJobs)
	}
	for _, job := range purgedJobs {
		if strings.Contains(job.Error, "query-secret") {
			t.Fatalf("purge audit leaked diagnostic secret: %+v", job)
		}
	}
}

func TestF209RefreshQueueAdminClosedPoolErrorsReturnNoPartialResults(t *testing.T) {
	store, _ := startDockerPostgresStore(t)
	ctx := context.Background()
	if err := store.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if oldest, err := store.OldestQueueJobs(ctx); err == nil || oldest != nil || !strings.Contains(err.Error(), "oldest queue jobs") {
		t.Fatalf("OldestQueueJobs(closed) = %#v, %v; want nil wrapped error", oldest, err)
	}
	if jobs, err := store.ListQueueJobsPage(ctx, "pending", 10, 0); err == nil || jobs != nil || !strings.Contains(err.Error(), "list queue jobs") {
		t.Fatalf("ListQueueJobsPage(closed) = %#v, %v; want nil wrapped error", jobs, err)
	}
	if count, err := store.PruneRefreshQueue(ctx, time.Hour); err == nil || count != 0 || !strings.Contains(err.Error(), "prune refresh queue") {
		t.Fatalf("PruneRefreshQueue(closed) = %d, %v; want zero wrapped error", count, err)
	}
	if count, err := store.PurgeQueue(ctx); err == nil || count != 0 || !strings.Contains(err.Error(), "purge queue") {
		t.Fatalf("PurgeQueue(closed) = %d, %v; want zero wrapped error", count, err)
	}
	if count, err := store.ClearQueue(ctx, []string{"pending"}); err == nil || count != 0 || !strings.Contains(err.Error(), "clear queue") {
		t.Fatalf("ClearQueue(closed) = %d, %v; want zero wrapped error", count, err)
	}
}

// f209QueueState is the status and priority a queue audit records for a job.
type f209QueueState struct {
	status   string
	priority int
}

func assertF209QueueAuditTransition(t *testing.T, store *Store, ctx context.Context, action string, before, after f209QueueState) {
	t.Helper()
	entry := f209LatestQueueAudit(t, store, ctx, action)
	details := queueAuditDetailsFromEntry(t, entry)
	if details["previous_status"] != before.status || details["new_status"] != after.status ||
		details["previous_priority"] != strconv.Itoa(before.priority) || details["new_priority"] != strconv.Itoa(after.priority) {
		t.Fatalf("%s transition audit details = %#v", action, details)
	}
	if previous, next := queueAuditJobsFromEntry(t, entry, "previous_job"), queueAuditJobsFromEntry(t, entry, "new_job"); len(previous) != 1 || len(next) != 1 || previous[0].Status != before.status || next[0].Status != after.status {
		t.Fatalf("%s transition snapshots = %+v -> %+v", action, previous, next)
	}
}

func f209LatestQueueAudit(t *testing.T, store *Store, ctx context.Context, action string) db.AdminAuditLogEntry {
	t.Helper()
	entries, err := store.ListAdminAuditLog(ctx, 1)
	if err != nil || len(entries) != 1 || entries[0].Action != action {
		t.Fatalf("latest audit = %+v, %v; want action %q", entries, err, action)
	}
	return entries[0]
}

func f209QueueAuditCount(t *testing.T, store *Store, ctx context.Context) int {
	t.Helper()
	var count int
	if err := store.pool.QueryRow(ctx, `SELECT COUNT(*)::int FROM admin_audit_log`).Scan(&count); err != nil {
		t.Fatalf("count admin audit rows: %v", err)
	}
	return count
}
