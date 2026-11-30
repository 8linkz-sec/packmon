package malicious

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestMaliciousSyncRecordsCanceledCloneFailure(t *testing.T) {
	store := &maliciousTestStore{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := NewSyncer(nil, t.TempDir()).Sync(ctx, store)
	if result != nil || !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "ensure cloned") {
		t.Fatalf("Sync(canceled clone) = %+v, %v", result, err)
	}
	if len(store.statuses) != 1 || store.statuses[0].LastSyncStatus != db.FeedSyncStatusError {
		t.Fatalf("recorded statuses = %+v, want one terminal failure", store.statuses)
	}
}

func TestMaliciousSnapshotBatchSkipsEmptyInput(t *testing.T) {
	var batch maliciousSnapshotBatch
	called := false
	yield := func([]db.MaliciousFinding, []string) error { called = true; return nil }
	if err := batch.flush(yield); err != nil {
		t.Fatal(err)
	}
	if err := batch.add([]*db.MaliciousFinding{nil}, nil, yield); err != nil {
		t.Fatal(err)
	}
	if called || len(batch.active) != 0 || len(batch.withdrawn) != 0 {
		t.Fatalf("empty/nil input yielded=%t, active=%d, withdrawn=%d", called, len(batch.active), len(batch.withdrawn))
	}
}

func TestMaliciousSnapshotBatchPropagatesWithdrawFlushFailure(t *testing.T) {
	var batch maliciousSnapshotBatch
	ids := make([]string, db.MaliciousSnapshotBatchSize)
	for i := range ids {
		ids[i] = "MAL-test"
	}
	want := errors.New("snapshot write failed")
	calls := 0
	err := batch.add(nil, ids, func(active []db.MaliciousFinding, withdrawn []string) error {
		calls++
		if len(active) != 0 || len(withdrawn) != db.MaliciousSnapshotBatchSize {
			t.Errorf("batch sizes = %d/%d, want 0/%d", len(active), len(withdrawn), db.MaliciousSnapshotBatchSize)
		}
		return want
	})
	if !errors.Is(err, want) || calls != 1 {
		t.Fatalf("batch.add() = %v after %d yields, want one failed yield", err, calls)
	}
}

func TestOpenSSFWithdrawalRequiresMarkerOrWithdrawnRoot(t *testing.T) {
	t.Parallel()

	withdrawn := time.Time{}
	for _, tc := range []struct {
		path  string
		entry *malEntry
		want  bool
	}{
		{path: "withdrawn", entry: &malEntry{}, want: true},
		{path: "withdrawn/pkg/MAL-1.json", entry: &malEntry{}, want: true},
		{path: "withdrawn-old/pkg/MAL-1.json", entry: &malEntry{}, want: false},
		{path: "malicious/pkg/MAL-1.json", entry: &malEntry{Withdrawn: &withdrawn}, want: true},
	} {
		if got := isWithdrawnEntry(tc.entry, tc.path); got != tc.want {
			t.Errorf("isWithdrawnEntry(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}
