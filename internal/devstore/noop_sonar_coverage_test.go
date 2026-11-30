package devstore

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestNoopManualVulnerabilityCanBeReadByID(t *testing.T) {
	t.Parallel()
	store := newNoopStore()
	ctx := context.Background()
	want := db.ManualAdvisory{
		ID: "manual:read-vulnerability", FindingType: "vulnerability",
		Ecosystem: "npm", Name: "read-package", Severity: "HIGH",
		Summary: "manual summary", Description: "manual details",
	}
	if err := store.UpsertManualAdvisory(ctx, &want); err != nil {
		t.Fatalf("UpsertManualAdvisory() error = %v", err)
	}
	got, err := store.GetManualAdvisory(ctx, want.ID)
	if err != nil || got == nil {
		t.Fatalf("GetManualAdvisory() = %+v, %v; want stored vulnerability", got, err)
	}
	if got.ID != want.ID || got.FindingType != want.FindingType ||
		got.Ecosystem != want.Ecosystem || got.Name != want.Name ||
		got.Severity != want.Severity || got.Summary != want.Summary ||
		got.Description != want.Description {
		t.Fatalf("GetManualAdvisory() = %+v; want %+v", got, want)
	}
}

func TestNoopFindMaliciousExcludesOtherPackages(t *testing.T) {
	t.Parallel()
	store := newNoopStore()
	ctx := context.Background()
	for _, finding := range []db.MaliciousFinding{
		{ID: "target", Ecosystem: "npm", Name: "target", Source: "openssf", Severity: "HIGH"},
		{ID: "other-name", Ecosystem: "npm", Name: "other", Source: "openssf", Severity: "HIGH"},
		{ID: "other-ecosystem", Ecosystem: "pypi", Name: "target", Source: "openssf", Severity: "HIGH"},
	} {
		if err := store.UpsertMaliciousFinding(ctx, &finding); err != nil {
			t.Fatalf("UpsertMaliciousFinding(%s) error = %v", finding.ID, err)
		}
	}
	got, err := store.FindMalicious(ctx, "npm", "target", "1.0.0")
	if err != nil || len(got) != 1 || got[0].AdvisoryID != "target" {
		t.Fatalf("FindMalicious(npm, target) = %+v, %v; want target only", got, err)
	}
}

func TestNoopAdminAuditPruneNonPositiveRetentionPreservesEntries(t *testing.T) {
	t.Parallel()
	store := newNoopStore()
	ctx := context.Background()
	if err := store.InsertAdminAuditLog(ctx, &db.AdminAuditEntry{Action: "admin.login"}); err != nil {
		t.Fatalf("InsertAdminAuditLog() error = %v", err)
	}
	for _, retention := range []time.Duration{0, -time.Hour} {
		pruned, err := store.PruneAdminAuditLogs(ctx, retention)
		if err != nil || pruned != 0 {
			t.Fatalf("PruneAdminAuditLogs(%s) = %d, %v; want no pruning", retention, pruned, err)
		}
	}
	entries, err := store.ListAdminAuditLog(ctx, 10)
	if err != nil || len(entries) != 1 || entries[0].Action != "admin.login" {
		t.Fatalf("ListAdminAuditLog() = %+v, %v; want retained entry", entries, err)
	}
}

func TestNoopRefreshPruneNonPositiveRetentionPreservesJobs(t *testing.T) {
	t.Parallel()
	store := newNoopStore()
	ctx := context.Background()
	if _, _, err := store.EnqueueRefresh(ctx, &db.RefreshJob{
		Ecosystem: "npm", Name: "terminal", Source: "socket", Status: db.RefreshStatusDone,
	}); err != nil {
		t.Fatalf("EnqueueRefresh(done) error = %v", err)
	}
	for _, retention := range []time.Duration{0, -time.Hour} {
		pruned, err := store.PruneRefreshQueue(ctx, retention)
		if err != nil || pruned != 0 {
			t.Fatalf("PruneRefreshQueue(%s) = %d, %v; want no pruning", retention, pruned, err)
		}
	}
	jobs, err := store.ListQueueJobs(ctx, "", 10)
	if err != nil || len(jobs) != 1 || jobs[0].Name != "terminal" {
		t.Fatalf("ListQueueJobs() = %+v, %v; want terminal job retained", jobs, err)
	}
}

func TestNoopCompleteClaimedRefreshLeavesOtherClaimProcessing(t *testing.T) {
	t.Parallel()
	store := newNoopStore()
	ctx := context.Background()
	for _, name := range []string{"first", "second"} {
		if _, _, err := store.EnqueueRefresh(ctx, &db.RefreshJob{Ecosystem: "npm", Name: name, Source: "socket"}); err != nil {
			t.Fatalf("EnqueueRefresh(%s) error = %v", name, err)
		}
	}
	first, err := store.DequeueRefresh(ctx, "socket")
	if err != nil || first == nil || first.Name != "first" {
		t.Fatalf("DequeueRefresh(first) = %+v, %v", first, err)
	}
	second, err := store.DequeueRefresh(ctx, "socket")
	if err != nil || second == nil || second.Name != "second" || second.ProcessedAt == nil {
		t.Fatalf("DequeueRefresh(second) = %+v, %v", second, err)
	}
	if err := store.CompleteClaimedRefresh(ctx, second.ID, second.ProcessedAt, nil); err != nil {
		t.Fatalf("CompleteClaimedRefresh(second) error = %v", err)
	}
	jobs, err := store.ListQueueJobs(ctx, "", 10)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("ListQueueJobs() = %+v, %v; want two jobs", jobs, err)
	}
	for _, job := range jobs {
		if job.ID == first.ID && job.Status != db.RefreshStatusProcessing {
			t.Fatalf("other claim changed state: %+v", job)
		}
		if job.ID == second.ID && job.Status != db.RefreshStatusDone {
			t.Fatalf("completed claim did not finish: %+v", job)
		}
	}
}

func TestNoopRetryPendingJobRejectsWithoutAudit(t *testing.T) {
	t.Parallel()
	store := newNoopStore()
	ctx := context.Background()
	if _, _, err := store.EnqueueRefresh(ctx, &db.RefreshJob{Ecosystem: "npm", Name: "pending", Source: "socket"}); err != nil {
		t.Fatalf("EnqueueRefresh() error = %v", err)
	}
	jobs, err := store.ListQueueJobs(ctx, "", 10)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("ListQueueJobs() = %+v, %v", jobs, err)
	}
	if err := store.RetryQueueJobWithAudit(ctx, jobs[0].ID, &db.AdminAuditEntry{Action: "queue.retry"}); err == nil {
		t.Fatal("RetryQueueJobWithAudit(pending) succeeded")
	}
	audit, err := store.ListAdminAuditLog(ctx, 10)
	if err != nil || len(audit) != 0 {
		t.Fatalf("ListAdminAuditLog() = %+v, %v; want no false retry audit", audit, err)
	}
}

func TestNoopQueueAuditFailurePreservesJobs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(context.Context, *Store, *db.AdminAuditEntry) (int, error)
	}{
		{
			name: "purge",
			mutate: func(ctx context.Context, store *Store, audit *db.AdminAuditEntry) (int, error) {
				return store.PurgeQueueWithAudit(ctx, audit)
			},
		},
		{
			name: "clear",
			mutate: func(ctx context.Context, store *Store, audit *db.AdminAuditEntry) (int, error) {
				return store.ClearQueueWithAudit(ctx, []string{db.RefreshStatusPending}, audit)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			assertNoopQueueAuditFailurePreservesJobs(t, test.name, test.mutate)
		})
	}
}

func assertNoopQueueAuditFailurePreservesJobs(t *testing.T, name string, mutate func(context.Context, *Store, *db.AdminAuditEntry) (int, error)) {
	t.Helper()
	store := newNoopStore()
	ctx := context.Background()
	for _, job := range []db.RefreshJob{
		{Ecosystem: "npm", Name: "queued", Source: "socket"},
		{Ecosystem: "npm", Name: "finished", Source: "socket", Status: db.RefreshStatusDone},
	} {
		if _, _, err := store.EnqueueRefresh(ctx, &job); err != nil {
			t.Fatalf("EnqueueRefresh(%s) error = %v", job.Name, err)
		}
	}
	before, err := store.ListQueueJobs(ctx, "", 10)
	if err != nil || len(before) != 2 {
		t.Fatalf("ListQueueJobs(before) = %+v, %v; want two jobs", before, err)
	}
	audit := &db.AdminAuditEntry{Action: "queue." + name, Details: json.RawMessage("{")}
	removed, err := mutate(ctx, store, audit)
	if err == nil || removed != 0 {
		t.Fatalf("%s with malformed audit = %d, %v; want failure without deletion", name, removed, err)
	}
	after, err := store.ListQueueJobs(ctx, "", 10)
	if err != nil || !reflect.DeepEqual(after, before) {
		t.Fatalf("ListQueueJobs(after) = %+v, %v; want unchanged %+v", after, err, before)
	}
	entries, err := store.ListAdminAuditLog(ctx, 10)
	if err != nil || len(entries) != 0 {
		t.Fatalf("ListAdminAuditLog() = %+v, %v; want no partial audit", entries, err)
	}
}
