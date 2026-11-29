package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/8linkz-sec/packmon/internal/ioutils"

	"github.com/8linkz-sec/packmon/internal/db"
	"github.com/8linkz-sec/packmon/internal/logsafe"
	"github.com/jackc/pgx/v5"
)

func (s *Store) GetFeedSyncStatus(ctx context.Context, feedName string) (*db.FeedSyncStatus, error) {
	const query = `
		SELECT
			feed_name,
			last_sync_at,
			EXTRACT(EPOCH FROM last_sync_duration),
			last_sync_status,
			last_error,
			entries_synced,
			entries_total,
			last_etag,
			last_commit_hash,
			metadata::text,
			updated_at
		FROM feed_sync_status
		WHERE feed_name = $1`

	var (
		status      db.FeedSyncStatus
		lastSyncAt  *time.Time
		durationSec *float64
		lastError   *string
		lastETag    *string
		lastCommit  *string
		metadataRaw *string
	)

	err := s.pool.QueryRow(ctx, query, feedName).Scan(
		&status.FeedName,
		&lastSyncAt,
		&durationSec,
		&status.LastSyncStatus,
		&lastError,
		&status.EntriesSynced,
		&status.EntriesTotal,
		&lastETag,
		&lastCommit,
		&metadataRaw,
		&status.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("postgres: get feed sync status %s: %w", feedName, err)
	}

	status.LastSyncAt = lastSyncAt
	if durationSec != nil {
		d := time.Duration(*durationSec * float64(time.Second))
		status.LastSyncDuration = &d
	}
	if lastError != nil {
		status.LastError = *lastError
	}
	if lastETag != nil {
		status.LastETag = *lastETag
	}
	if lastCommit != nil {
		status.LastCommitHash = *lastCommit
	}
	if metadataRaw != nil {
		status.Metadata = []byte(*metadataRaw)
	}

	return &status, nil
}

func (s *Store) UpsertFeedSyncStatus(ctx context.Context, status *db.FeedSyncStatus) error {
	return upsertFeedSyncStatusTx(ctx, s.pool, status)
}

func validateFeedSyncStatus(status *db.FeedSyncStatus) error {
	if status == nil {
		return fmt.Errorf("feed sync status is required")
	}
	status.LastSyncStatus = db.NormalizeFeedSyncStatus(status.LastSyncStatus)
	if !db.IsValidFeedSyncStatus(status.LastSyncStatus) {
		return fmt.Errorf("unsupported feed sync status %q", status.LastSyncStatus)
	}
	if status.EntriesSynced < 0 {
		return fmt.Errorf("feed sync entries_synced must be non-negative")
	}
	if status.EntriesTotal < 0 {
		return fmt.Errorf("feed sync entries_total must be non-negative")
	}
	if status.EntriesSynced > status.EntriesTotal {
		return fmt.Errorf("feed sync entries_synced cannot exceed entries_total")
	}
	if status.LastSyncDuration != nil && *status.LastSyncDuration < 0 {
		return fmt.Errorf("feed sync duration must be non-negative")
	}
	return nil
}

func upsertFeedSyncStatusTx(ctx context.Context, execer postgresExecer, status *db.FeedSyncStatus) error {
	if err := validateFeedSyncStatus(status); err != nil {
		return err
	}
	const query = `
		INSERT INTO feed_sync_status (
			feed_name, last_sync_at, last_sync_duration, last_sync_status, last_error,
			entries_synced, entries_total, last_etag, last_commit_hash, metadata
		) VALUES (
			$1, $2, ($3 * interval '1 microsecond'), $4, $5,
			$6, $7, $8, $9, $10
		)
		ON CONFLICT (feed_name) DO UPDATE SET
			last_sync_at = COALESCE(EXCLUDED.last_sync_at, feed_sync_status.last_sync_at),
			last_sync_duration = COALESCE(EXCLUDED.last_sync_duration, feed_sync_status.last_sync_duration),
			last_sync_status = EXCLUDED.last_sync_status,
			last_error = EXCLUDED.last_error,
			entries_synced = EXCLUDED.entries_synced,
			entries_total = EXCLUDED.entries_total,
			last_etag = COALESCE(NULLIF(EXCLUDED.last_etag, ''), feed_sync_status.last_etag),
			last_commit_hash = COALESCE(NULLIF(EXCLUDED.last_commit_hash, ''), feed_sync_status.last_commit_hash),
			metadata = CASE
				WHEN EXCLUDED.metadata IS NULL OR EXCLUDED.metadata = '{}'::jsonb THEN feed_sync_status.metadata
				ELSE EXCLUDED.metadata
			END,
			updated_at = NOW()`

	var durationMicros any
	if status.LastSyncDuration != nil {
		durationMicros = status.LastSyncDuration.Microseconds()
	}

	_, err := execer.Exec(ctx, query,
		status.FeedName,
		status.LastSyncAt,
		durationMicros,
		status.LastSyncStatus,
		nullableString(status.LastError),
		status.EntriesSynced,
		status.EntriesTotal,
		nullableString(status.LastETag),
		nullableString(status.LastCommitHash),
		normalizeJSON(status.Metadata, []byte("{}")),
	)
	if err != nil {
		return fmt.Errorf("postgres: upsert feed sync status %s: %w", status.FeedName, err)
	}
	return nil
}

func (s *Store) ListFeedSyncStatuses(ctx context.Context) ([]db.FeedSyncStatus, error) {
	const query = `
		SELECT
			feed_name,
			last_sync_at,
			EXTRACT(EPOCH FROM last_sync_duration),
			last_sync_status,
			last_error,
			entries_synced,
			entries_total,
			last_etag,
			last_commit_hash,
			metadata::text,
			updated_at
		FROM feed_sync_status
		ORDER BY feed_name`

	rows, err := s.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("postgres: list feed sync statuses: %w", err)
	}
	defer ioutils.CloseSilently(rows)

	out := make([]db.FeedSyncStatus, 0)
	for rows.Next() {
		var (
			status      db.FeedSyncStatus
			lastSyncAt  *time.Time
			durationSec *float64
			lastError   *string
			lastETag    *string
			lastCommit  *string
			metadataRaw *string
		)

		if err := rows.Scan(
			&status.FeedName,
			&lastSyncAt,
			&durationSec,
			&status.LastSyncStatus,
			&lastError,
			&status.EntriesSynced,
			&status.EntriesTotal,
			&lastETag,
			&lastCommit,
			&metadataRaw,
			&status.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("postgres: scan feed sync status row: %w", err)
		}

		status.LastSyncAt = lastSyncAt
		if durationSec != nil {
			d := time.Duration(*durationSec * float64(time.Second))
			status.LastSyncDuration = &d
		}
		if lastError != nil {
			status.LastError = *lastError
		}
		if lastETag != nil {
			status.LastETag = *lastETag
		}
		if lastCommit != nil {
			status.LastCommitHash = *lastCommit
		}
		if metadataRaw != nil {
			status.Metadata = []byte(*metadataRaw)
		}

		out = append(out, status)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: iterate feed sync statuses: %w", err)
	}

	return out, nil
}

func (s *Store) EnqueueRefresh(ctx context.Context, job *db.RefreshJob) (bool, int, error) {
	return s.enqueueRefresh(ctx, job, nil, true)
}

func (s *Store) EnqueueRefreshWithAudit(ctx context.Context, job *db.RefreshJob, audit db.RefreshEnqueueAuditBuilder) (bool, int, error) {
	return s.enqueueRefresh(ctx, job, audit, true)
}

func (s *Store) EnqueueRefreshNoPosition(ctx context.Context, job *db.RefreshJob) (bool, error) {
	created, _, err := s.enqueueRefresh(ctx, job, nil, false)
	return created, err
}

func (s *Store) enqueueRefresh(ctx context.Context, job *db.RefreshJob, audit db.RefreshEnqueueAuditBuilder, countPosition bool) (bool, int, error) {
	ecosystem, err := normalizeStoredEcosystem(job.Ecosystem)
	if err != nil {
		return false, 0, err
	}
	priority, err := normalizeRefreshQueuePriority(job.Priority)
	if err != nil {
		return false, 0, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, 0, fmt.Errorf("postgres: begin enqueue refresh tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	jobID, created, err := settleRefreshJob(ctx, tx, ecosystem, job, priority)
	if err != nil {
		return false, 0, err
	}

	position := 0
	if countPosition {
		position, err = queuePosition(ctx, tx, jobID, job.Source)
		if err != nil {
			return false, 0, err
		}
	}

	if audit != nil {
		entry := audit(created, position)
		if err := insertAdminAuditLogTx(ctx, tx, &entry); err != nil {
			return false, 0, fmt.Errorf("%w: %v", db.ErrAdminAuditLog, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return false, 0, fmt.Errorf("postgres: commit enqueue refresh tx: %w", err)
	}
	return created, position, nil
}

// The dedup index covers pending/processing/paused. Under READ COMMITTED the
// INSERT, UPDATE and SELECT each take a fresh snapshot, so a conflicting job
// can transition to done/error between statements. Retry the INSERT when the
// row leaves the partial index; bound retries to avoid pathological churn.
func settleRefreshJob(ctx context.Context, tx pgx.Tx, ecosystem string, job *db.RefreshJob, priority int) (int, bool, error) {
	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		jobID, created, settled, err := trySettleRefreshJob(ctx, tx, ecosystem, job, priority)
		if err != nil {
			return 0, false, err
		}
		if settled {
			return jobID, created, nil
		}
	}
	return 0, false, fmt.Errorf("postgres: enqueue refresh job: no row settled after %d attempts", maxAttempts)
}

func trySettleRefreshJob(ctx context.Context, tx pgx.Tx, ecosystem string, job *db.RefreshJob, priority int) (jobID int, created, settled bool, err error) {
	const insertQuery = `
		INSERT INTO refresh_queue (ecosystem, name, source, priority, status)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT DO NOTHING
		RETURNING id`
	if err := tx.QueryRow(ctx, insertQuery, ecosystem, job.Name, job.Source, priority, db.RefreshStatusPending).Scan(&jobID); err == nil {
		return jobID, true, true, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, false, fmt.Errorf("postgres: insert refresh job: %w", err)
	}

	// Raise the priority of an already-active job without changing its state.
	const updateQuery = `
		UPDATE refresh_queue
		SET priority = LEAST(priority, $4),
		    error = CASE WHEN status = $5 THEN NULL ELSE error END
		WHERE ecosystem = $1 AND name = $2 AND source = $3
		  AND status = ANY($6::text[])
		RETURNING id`
	if err := tx.QueryRow(ctx, updateQuery, ecosystem, job.Name, job.Source, priority, db.RefreshStatusPending, db.DrainableRefreshStatuses()).Scan(&jobID); err == nil {
		return jobID, false, true, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, false, fmt.Errorf("postgres: update existing refresh job: %w", err)
	}

	// A job an admin has explicitly paused must never be resurrected; locate it
	// so we can report its position without changing its state.
	const selectPausedQuery = `
		SELECT id
		FROM refresh_queue
		WHERE ecosystem = $1 AND name = $2 AND source = $3
		  AND status = $4
		ORDER BY id ASC
		LIMIT 1`
	if err := tx.QueryRow(ctx, selectPausedQuery, ecosystem, job.Name, job.Source, db.RefreshStatusPaused).Scan(&jobID); err == nil {
		return jobID, false, true, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, false, fmt.Errorf("postgres: locate existing refresh job: %w", err)
	}
	// The conflicting job left the dedup index; retry the insert.
	return 0, false, false, nil
}

func (s *Store) DequeueRefresh(ctx context.Context, source string) (*db.RefreshJob, error) {
	const query = `
		WITH next_job AS (
			SELECT id
			FROM refresh_queue
			WHERE source = $1 AND status = $2
			ORDER BY priority ASC, requested_at ASC, id ASC
			FOR UPDATE SKIP LOCKED
			LIMIT 1
		)
		UPDATE refresh_queue q
		SET status = $3, processed_at = NOW(), error = NULL
		FROM next_job
		WHERE q.id = next_job.id
		RETURNING q.id, q.ecosystem, q.name, q.source, q.priority, q.status, q.requested_at, q.processed_at, q.error`

	var (
		job         db.RefreshJob
		processedAt *time.Time
		errorText   *string
	)

	err := s.pool.QueryRow(ctx, query, source, db.RefreshStatusPending, db.RefreshStatusProcessing).Scan(
		&job.ID,
		&job.Ecosystem,
		&job.Name,
		&job.Source,
		&job.Priority,
		&job.Status,
		&job.RequestedAt,
		&processedAt,
		&errorText,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("postgres: dequeue refresh: %w", err)
	}

	job.ProcessedAt = processedAt
	if errorText != nil {
		job.Error = *errorText
	}
	return &job, nil
}

func (s *Store) CompleteRefresh(ctx context.Context, jobID int, jobErr error) error {
	status := db.RefreshStatusDone
	var errorText any
	if jobErr != nil {
		status = db.RefreshStatusError
		errorText = refreshQueueErrorText(jobErr)
	}

	_, err := s.pool.Exec(ctx,
		`UPDATE refresh_queue SET status = $2, processed_at = NOW(), error = $3 WHERE id = $1`,
		jobID, status, errorText,
	)
	if err != nil {
		return fmt.Errorf("postgres: complete refresh job %d: %w", jobID, err)
	}
	return nil
}

func (s *Store) CompleteClaimedRefresh(ctx context.Context, jobID int, claimedAt *time.Time, jobErr error) error {
	if claimedAt == nil {
		return fmt.Errorf("postgres: complete claimed refresh job %d: missing claim timestamp", jobID)
	}

	status := db.RefreshStatusDone
	var errorText any
	if jobErr != nil {
		status = db.RefreshStatusError
		errorText = refreshQueueErrorText(jobErr)
	}

	_, err := s.pool.Exec(ctx,
		`UPDATE refresh_queue
		 SET status = $2, processed_at = NOW(), error = $3
		 WHERE id = $1
		   AND status = $5
		   AND processed_at = $4`,
		jobID, status, errorText, *claimedAt, db.RefreshStatusProcessing,
	)
	if err != nil {
		return fmt.Errorf("postgres: complete claimed refresh job %d: %w", jobID, err)
	}
	return nil
}

func refreshQueueErrorText(jobErr error) string {
	if jobErr == nil {
		return ""
	}
	return logsafe.BoundedDiagnosticValue(jobErr.Error(), 512)
}

func (s *Store) ResetStuckJobs(ctx context.Context, source string, stuckThreshold time.Duration) (int, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE refresh_queue
		SET status = $3, processed_at = NULL, error = NULL
		WHERE source = $1
		  AND status = $4
		  AND processed_at IS NOT NULL
		  AND processed_at < NOW() - ($2 * interval '1 microsecond')`,
		source,
		stuckThreshold.Microseconds(),
		db.RefreshStatusPending,
		db.RefreshStatusProcessing,
	)
	if err != nil {
		return 0, fmt.Errorf("postgres: reset stuck jobs for %s: %w", source, err)
	}
	return int(tag.RowsAffected()), nil
}

func (s *Store) GetPackageCheckStatus(ctx context.Context, ecosystem, name, source string) (*db.PackageCheckStatus, error) {
	const query = `
		SELECT ecosystem, name, source, last_checked_at, next_check_at, check_count, last_result::text
		FROM package_check_status
		WHERE ecosystem = $1 AND name = $2 AND source = $3`

	var (
		status        db.PackageCheckStatus
		lastCheckedAt *time.Time
		nextCheckAt   *time.Time
		lastResultRaw *string
	)

	err := s.pool.QueryRow(ctx, query, ecosystem, name, source).Scan(
		&status.Ecosystem,
		&status.Name,
		&status.Source,
		&lastCheckedAt,
		&nextCheckAt,
		&status.CheckCount,
		&lastResultRaw,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("postgres: get package check status: %w", err)
	}

	status.LastCheckedAt = lastCheckedAt
	status.NextCheckAt = nextCheckAt
	if lastResultRaw != nil {
		status.LastResult = []byte(*lastResultRaw)
	}
	return &status, nil
}

func (s *Store) UpsertPackageCheckStatus(ctx context.Context, status *db.PackageCheckStatus) error {
	ecosystem, err := normalizeStoredEcosystem(status.Ecosystem)
	if err != nil {
		return err
	}
	increment := status.CheckCount
	if increment <= 0 {
		increment = 1
	}

	const query = `
		INSERT INTO package_check_status (
			ecosystem, name, source, last_checked_at, next_check_at, check_count, last_result
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (ecosystem, name, source) DO UPDATE SET
			last_checked_at = EXCLUDED.last_checked_at,
			next_check_at = EXCLUDED.next_check_at,
			check_count = package_check_status.check_count + $6,
			last_result = EXCLUDED.last_result,
			updated_at = NOW()`

	_, err = s.pool.Exec(ctx, query,
		ecosystem,
		status.Name,
		status.Source,
		status.LastCheckedAt,
		status.NextCheckAt,
		increment,
		normalizeJSON(status.LastResult, nil),
	)
	if err != nil {
		return fmt.Errorf("postgres: upsert package check status: %w", err)
	}
	return nil
}

func (s *Store) PrunePackageCheckStatus(ctx context.Context, retention time.Duration) (int, error) {
	if retention <= 0 {
		return 0, nil
	}
	cutoff := time.Now().UTC().Add(-retention)
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM package_check_status
		WHERE source = 'socket'
		  AND updated_at < $1`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("postgres: prune package check status: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func queuePosition(ctx context.Context, tx pgx.Tx, jobID int, source string) (int, error) {
	const query = `
		WITH selected AS (
			SELECT priority, requested_at, id
			FROM refresh_queue
			WHERE id = $1
		)
		SELECT COUNT(*)::int
		FROM refresh_queue q
		CROSS JOIN selected s
		WHERE q.source = $2
		  AND q.status = ANY($3::text[])
		  AND (
			q.priority < s.priority OR
			(q.priority = s.priority AND q.requested_at < s.requested_at) OR
			(q.priority = s.priority AND q.requested_at = s.requested_at AND q.id <= s.id)
		  )`

	var position int
	if err := tx.QueryRow(ctx, query, jobID, source, db.DrainableRefreshStatuses()).Scan(&position); err != nil {
		return 0, fmt.Errorf("postgres: queue position for job %d: %w", jobID, err)
	}
	return position, nil
}
