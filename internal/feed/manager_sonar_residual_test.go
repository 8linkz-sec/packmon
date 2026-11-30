package feed

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestManagerStartsEnrichmentOnlyAfterBaseFeed(t *testing.T) {
	t.Parallel()
	store := &managerStoreStub{}
	manager := NewManager(store, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Hour)
	base := &blockingSyncerStub{name: "osv", entered: make(chan struct{}, 1), release: make(chan struct{})}
	enrichment := &notifySyncerStub{name: "epss", called: make(chan struct{}, 1)}
	for _, cfg := range []FeedConfig{
		{Syncer: base, Enabled: true, Mode: FeedModeSelf},
		{Syncer: enrichment, Enabled: true, Mode: FeedModeSelf, Phase: FeedPhaseEnrichment},
	} {
		if err := manager.Register(cfg); err != nil {
			t.Fatalf("Register(%s): %v", cfg.Syncer.Name(), err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	var releaseOnce sync.Once
	releaseBase := func() { releaseOnce.Do(func() { close(base.release) }) }
	t.Cleanup(func() { releaseBase(); cancel(); manager.Wait() })
	manager.Start(ctx)

	select {
	case <-base.entered:
	case <-time.After(time.Second):
		t.Fatal("base feed did not start")
	}
	select {
	case <-enrichment.called:
		t.Fatal("enrichment started before base feed completed")
	default:
	}
	releaseBase()
	select {
	case <-enrichment.called:
	case <-time.After(time.Second):
		t.Fatal("enrichment did not start after base feed completed")
	}
}

func TestManagerRunsFeedOnIntervalWhenStartupSyncDisabled(t *testing.T) {
	t.Parallel()
	store := &managerStoreStub{}
	manager := NewManager(store, slog.New(slog.NewTextHandler(io.Discard, nil)), 10*time.Millisecond)
	manager.SetSyncOnStartup(false)
	syncer := &notifySyncerStub{name: "osv", called: make(chan struct{}, 1)}
	if err := manager.Register(FeedConfig{Syncer: syncer, Enabled: true, Mode: FeedModeSelf}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); manager.Wait() })
	manager.Start(ctx)
	select {
	case <-syncer.called:
	case <-time.After(time.Second):
		t.Fatal("feed did not sync on the configured interval")
	}
	deadline := time.After(time.Second)
	for {
		status, ok := managerStatusByName(store, "osv")
		if ok && status.LastSyncStatus == db.FeedSyncStatusSuccess {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("status after interval sync = %+v, present=%v", status, ok)
		case <-time.After(time.Millisecond):
		}
	}
}

func TestManagerRunSyncPreservesPermanentErrorWhenStatusWriteFails(t *testing.T) {
	t.Parallel()
	writeErr := errors.New("status write failed")
	store := &managerStoreStub{upsertErr: writeErr, upsertErrOnCall: 3}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := NewManager(store, logger, time.Hour)
	rf := &registeredFeed{config: FeedConfig{Syncer: &permanentSyncerStub{name: "vulncheck"}, Enabled: true, Mode: FeedModeSelf}, syncMu: &sync.Mutex{}}
	err := manager.runSync(context.Background(), rf, logger)
	if !IsPermanentError(err) || !errors.Is(err, writeErr) {
		t.Fatalf("runSync() error = %v, want permanent feed error and status write error", err)
	}
	if store.upsertCalls != 3 {
		t.Fatalf("status writes = %d, want running, skipped, permanent_error", store.upsertCalls)
	}
}

func TestManagerRunSyncLogsNonRetryableBackgroundFailure(t *testing.T) {
	t.Parallel()
	store := &managerStoreStub{}
	handler, events := newManagerLogHandler()
	logger := slog.New(handler)
	manager := NewManager(store, logger, time.Hour)
	rf := &registeredFeed{config: FeedConfig{
		Syncer:  &failingSyncerStub{name: "epss", err: NonRetryableError(errors.New("invalid feed payload"))},
		Enabled: true, Mode: FeedModeSelf,
	}, syncMu: &sync.Mutex{}}
	err := manager.runSync(context.Background(), rf, logger.With(slog.String("feed", "epss")))
	if !IsNonRetryableError(err) {
		t.Fatalf("runSync() error = %v, want nonretryable feed error", err)
	}
	if events.count("feed sync failed after all retries", "epss") != 1 {
		t.Fatal("background sync failure was not logged")
	}
	status, ok := managerStatusByName(store, "epss")
	if !ok || status.LastSyncStatus != db.FeedSyncStatusError {
		t.Fatalf("background sync status = %+v, present=%v", status, ok)
	}
}

func TestManagerExhaustedRetryPreservesStatusWriteFailure(t *testing.T) {
	// This test shortens the package-level retry schedule and must not run in parallel.
	saved := backoffSchedule
	backoffSchedule = [3]time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { backoffSchedule = saved }()

	writeErr := errors.New("status write failed")
	store := &managerStoreStub{upsertErr: writeErr, upsertErrOnCall: 2}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := NewManager(store, logger, time.Hour)
	syncer := &failingSyncerStub{name: "ghsa", err: errors.New("feed unavailable")}
	if err := manager.Register(FeedConfig{Syncer: syncer, Enabled: true, Mode: FeedModeSelf}); err != nil {
		t.Fatal(err)
	}
	err := manager.SyncOne(context.Background(), "ghsa")
	if !errors.Is(err, writeErr) || !errors.Is(err, syncer.err) {
		t.Fatalf("SyncOne() error = %v, want both feed and status write failures", err)
	}
	if syncer.calls != len(backoffSchedule)+1 {
		t.Fatalf("sync attempts = %d, want all attempts", syncer.calls)
	}
}

func TestAcquireSyncLockWaitsForPreviousSync(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	mu.Lock()
	type lockResult struct {
		locked bool
		err    error
	}
	result := make(chan lockResult, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		locked, err := acquireSyncLock(ctx, &mu, true)
		result <- lockResult{locked: locked, err: err}
	}()
	select {
	case outcome := <-result:
		t.Fatalf("acquireSyncLock() returned while previous sync held the lock: %+v", outcome)
	case <-time.After(25 * time.Millisecond):
	}
	mu.Unlock()
	select {
	case outcome := <-result:
		if outcome.err != nil || !outcome.locked {
			t.Fatalf("acquireSyncLock() = %+v; want acquired lock", outcome)
		}
		mu.Unlock()
	case <-ctx.Done():
		t.Fatal("acquireSyncLock() did not acquire the released lock")
	}
}
