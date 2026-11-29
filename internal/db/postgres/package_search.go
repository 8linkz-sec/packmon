package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/8linkz-sec/packmon/internal/db"
	"github.com/8linkz-sec/packmon/internal/ioutils"
	lifecyclepolicy "github.com/8linkz-sec/packmon/internal/lifecycle"
)

type packageSearchCollector string

const (
	packageSearchCollectorVulnerability         packageSearchCollector = "vulnerability"
	packageSearchCollectorMalicious             packageSearchCollector = "malicious"
	packageSearchCollectorReputationMalicious   packageSearchCollector = "reputation_malicious"
	packageSearchCollectorReputationSupplyChain packageSearchCollector = "reputation_supply_chain"
	packageSearchCollectorLifecycleEOL          packageSearchCollector = "lifecycle_eol"
	packageSearchCollectorLifecycleWarning      packageSearchCollector = "lifecycle_warning"
)

func packageSearchCollectorPlan(findingType string) []packageSearchCollector {
	switch findingType {
	case "":
		return []packageSearchCollector{
			packageSearchCollectorVulnerability,
			packageSearchCollectorMalicious,
			packageSearchCollectorReputationMalicious,
			packageSearchCollectorReputationSupplyChain,
			packageSearchCollectorLifecycleEOL,
			packageSearchCollectorLifecycleWarning,
		}
	case "vulnerability":
		return []packageSearchCollector{packageSearchCollectorVulnerability}
	case "malicious":
		return []packageSearchCollector{
			packageSearchCollectorMalicious,
			packageSearchCollectorReputationMalicious,
		}
	case "supply_chain_risk":
		return []packageSearchCollector{
			packageSearchCollectorReputationSupplyChain,
			packageSearchCollectorLifecycleEOL,
		}
	case "lifecycle":
		return []packageSearchCollector{packageSearchCollectorLifecycleWarning}
	default:
		return nil
	}
}

type packageSearchTask struct {
	collector packageSearchCollector
	run       func(context.Context) (map[string]*db.PackageSearchResult, error)
}

const maliciousPackageSearchUnfilteredSQL = `
	SELECT
		ecosystem,
		name,
		''::text AS version,
		COUNT(*)::int,
		0::int,
		''::text,
		COALESCE(string_agg(DISTINCT source, ', ' ORDER BY source), ''),
		'malicious'::text
	FROM malicious_findings
	WHERE removed_at IS NULL
	GROUP BY name, ecosystem
	ORDER BY name ASC, ecosystem ASC
	LIMIT $1`

const maliciousPackageSearchNameSQL = `
	SELECT
		ecosystem,
		name,
		''::text AS version,
		COUNT(*)::int,
		0::int,
		''::text,
		COALESCE(string_agg(DISTINCT source, ', ' ORDER BY source), ''),
		'malicious'::text
	FROM malicious_findings
	WHERE name ILIKE $1
	  AND removed_at IS NULL
	GROUP BY name, ecosystem
	ORDER BY name ASC, ecosystem ASC
	LIMIT $2`

const maliciousPackageSearchSeveritySQL = `
	SELECT
		ecosystem,
		name,
		''::text AS version,
		COUNT(*)::int,
		0::int,
		''::text,
		COALESCE(string_agg(DISTINCT source, ', ' ORDER BY source), ''),
		'malicious'::text
	FROM malicious_findings
	WHERE severity = $1
	  AND removed_at IS NULL
	GROUP BY name, ecosystem
	ORDER BY name ASC, ecosystem ASC
	LIMIT $2`

const maliciousPackageSearchNameSeveritySQL = `
	SELECT
		ecosystem,
		name,
		''::text AS version,
		COUNT(*)::int,
		0::int,
		''::text,
		COALESCE(string_agg(DISTINCT source, ', ' ORDER BY source), ''),
		'malicious'::text
	FROM malicious_findings
	WHERE name ILIKE $1
	  AND severity = $2
	  AND removed_at IS NULL
	GROUP BY name, ecosystem
	ORDER BY name ASC, ecosystem ASC
	LIMIT $3`

func (s *Store) SearchPackages(ctx context.Context, params db.PackageSearchParams) ([]db.PackageSearchResult, error) {
	query := strings.TrimSpace(params.Query)
	severity := strings.ToUpper(strings.TrimSpace(params.Severity))
	if severity != "" {
		severity = normalizeSeverity(severity)
	}
	findingType := strings.ToLower(strings.TrimSpace(params.FindingType))
	limit := clampLimit(params.Limit, 50, 200)
	offset := params.Offset
	if offset < 0 {
		offset = 0
	}
	collectorLimit := packageSearchCollectorLimit(limit, offset)
	if query == "" && severity == "" && findingType == "" {
		return []db.PackageSearchResult{}, nil
	}

	like := ""
	if query != "" {
		like = "%" + query + "%"
	}

	tasks := s.packageSearchTasks(packageSearchCollectorPlan(findingType), like, severity, collectorLimit)
	results, err := runPackageSearchCollectors(ctx, tasks, findingType == "")
	if err != nil {
		return nil, err
	}

	return finishPackageSearchResults(results, limit, offset), nil
}

func (s *Store) packageSearchTasks(collectors []packageSearchCollector, like, severity string, limit int) []packageSearchTask {
	tasks := make([]packageSearchTask, 0, len(collectors))
	for _, collector := range collectors {
		collector := collector
		var collect func(context.Context, map[string]*db.PackageSearchResult) error
		switch collector {
		case packageSearchCollectorVulnerability:
			collect = func(ctx context.Context, results map[string]*db.PackageSearchResult) error {
				return s.collectVulnerabilityPackageSearch(ctx, results, like, severity, limit)
			}
		case packageSearchCollectorMalicious:
			collect = func(ctx context.Context, results map[string]*db.PackageSearchResult) error {
				return s.collectMaliciousPackageSearch(ctx, results, like, severity, limit)
			}
		case packageSearchCollectorReputationMalicious:
			collect = func(ctx context.Context, results map[string]*db.PackageSearchResult) error {
				return s.collectReputationMaliciousPackageSearch(ctx, results, like, severity, limit)
			}
		case packageSearchCollectorReputationSupplyChain:
			collect = func(ctx context.Context, results map[string]*db.PackageSearchResult) error {
				return s.collectReputationSupplyChainPackageSearch(ctx, results, like, severity, limit)
			}
		case packageSearchCollectorLifecycleEOL:
			collect = func(ctx context.Context, results map[string]*db.PackageSearchResult) error {
				return s.collectLifecycleEOLPackageSearch(ctx, results, like, severity, limit)
			}
		case packageSearchCollectorLifecycleWarning:
			collect = func(ctx context.Context, results map[string]*db.PackageSearchResult) error {
				return s.collectLifecycleWarningPackageSearch(ctx, results, like, severity, limit)
			}
		default:
			continue
		}
		tasks = append(tasks, packageSearchTask{
			collector: collector,
			run: func(ctx context.Context) (map[string]*db.PackageSearchResult, error) {
				results := make(map[string]*db.PackageSearchResult)
				if err := collect(ctx, results); err != nil {
					return nil, err
				}
				return results, nil
			},
		})
	}
	return tasks
}

func runPackageSearchCollectors(ctx context.Context, tasks []packageSearchTask, concurrent bool) (map[string]*db.PackageSearchResult, error) {
	if len(tasks) == 0 {
		return make(map[string]*db.PackageSearchResult), nil
	}
	if !concurrent || len(tasks) == 1 {
		return runSequentialPackageSearchCollectors(ctx, tasks)
	}
	return runConcurrentPackageSearchCollectors(ctx, tasks)
}

func runSequentialPackageSearchCollectors(ctx context.Context, tasks []packageSearchTask) (map[string]*db.PackageSearchResult, error) {
	results := make(map[string]*db.PackageSearchResult)
	for _, task := range tasks {
		partial, err := task.run(ctx)
		if err != nil {
			return nil, err
		}
		mergePackageSearchResultMaps(results, partial)
	}
	return results, nil
}

type packageSearchTaskResult struct {
	order   int
	results map[string]*db.PackageSearchResult
	err     error
}

func runConcurrentPackageSearchCollectors(ctx context.Context, tasks []packageSearchTask) (map[string]*db.PackageSearchResult, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	resultCh := make(chan packageSearchTaskResult, len(tasks))
	for i, task := range tasks {
		i, task := i, task
		wg.Add(1)
		go func() {
			defer wg.Done()
			partial, err := task.run(runCtx)
			if err != nil {
				cancel()
			}
			resultCh <- packageSearchTaskResult{order: i, results: partial, err: err}
		}()
	}

	wg.Wait()
	close(resultCh)

	partials := make([]map[string]*db.PackageSearchResult, len(tasks))
	priority := packageSearchErrorPriority{firstErrOrder: len(tasks), firstNonContextErrOrder: len(tasks)}
	for result := range resultCh {
		partials[result.order] = result.results
		priority.consider(result)
	}
	if err := priority.result(); err != nil {
		return nil, err
	}

	results := make(map[string]*db.PackageSearchResult)
	for _, partial := range partials {
		mergePackageSearchResultMaps(results, partial)
	}
	return results, nil
}

type packageSearchErrorPriority struct {
	firstErrOrder           int
	firstErr                error
	firstNonContextErrOrder int
	firstNonContextErr      error
}

func (p *packageSearchErrorPriority) consider(result packageSearchTaskResult) {
	if result.err == nil {
		return
	}
	if result.order < p.firstErrOrder {
		p.firstErrOrder = result.order
		p.firstErr = result.err
	}
	if !isContextCancellationError(result.err) && result.order < p.firstNonContextErrOrder {
		p.firstNonContextErrOrder = result.order
		p.firstNonContextErr = result.err
	}
}

func (p packageSearchErrorPriority) result() error {
	if p.firstNonContextErr != nil {
		return p.firstNonContextErr
	}
	return p.firstErr
}

func isContextCancellationError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func mergePackageSearchResultMaps(dst, src map[string]*db.PackageSearchResult) {
	for key, result := range src {
		if result == nil {
			continue
		}
		if existing, ok := dst[key]; ok {
			existing.FindingsCount += result.FindingsCount
			existing.VulnerabilityCount += result.VulnerabilityCount
			existing.VulnerabilityIDs = mergeCSV(existing.VulnerabilityIDs, result.VulnerabilityIDs)
			existing.Sources = mergeCSV(existing.Sources, result.Sources)
			existing.FindingTypes = mergeCSV(existing.FindingTypes, result.FindingTypes)
			continue
		}
		cloned := *result
		dst[key] = &cloned
	}
}

func (s *Store) collectVulnerabilityPackageSearch(ctx context.Context, results map[string]*db.PackageSearchResult, like, severity string, limit int) error {
	const vulnerabilityQuery = `
		SELECT
			ap.ecosystem,
			ap.name,
			''::text AS version,
			COUNT(DISTINCT ap.vulnerability_id)::int,
			COUNT(DISTINCT ap.vulnerability_id)::int,
			COALESCE((
				SELECT string_agg(preview_id, ', ' ORDER BY preview_id)
				FROM (
					SELECT DISTINCT v_preview.id AS preview_id
					FROM affected_packages ap_preview
					INNER JOIN vulnerabilities v_preview ON v_preview.id = ap_preview.vulnerability_id
					WHERE ap_preview.ecosystem = ap.ecosystem
					  AND ap_preview.name = ap.name
					  AND ($1 = '' OR ap_preview.name ILIKE $1)
					  AND ($2 = '' OR UPPER(COALESCE(v_preview.severity, 'UNKNOWN')) = $2)
					  AND v_preview.withdrawn IS NULL
					ORDER BY v_preview.id
					LIMIT $4
				) preview
			), ''),
			COALESCE(string_agg(DISTINCT COALESCE(vs.source, 'unknown'), ', ' ORDER BY COALESCE(vs.source, 'unknown')), ''),
			'vulnerability'::text
		FROM affected_packages ap
		INNER JOIN vulnerabilities v ON v.id = ap.vulnerability_id
		LEFT JOIN vulnerability_sources vs ON vs.vulnerability_id = ap.vulnerability_id
		WHERE ($1 = '' OR ap.name ILIKE $1)
		  AND ($2 = '' OR UPPER(COALESCE(v.severity, 'UNKNOWN')) = $2)
		  AND v.withdrawn IS NULL
		GROUP BY ap.ecosystem, ap.name
		ORDER BY ap.name ASC, ap.ecosystem ASC
		LIMIT $3`

	return s.collectSearchResults(ctx, results, vulnerabilityQuery, like, severity, limit, db.SearchVulnerabilityIDPreviewLimit)
}

func (s *Store) collectMaliciousPackageSearch(ctx context.Context, results map[string]*db.PackageSearchResult, like, severity string, limit int) error {
	query, args := maliciousPackageSearchQuery(like, severity, limit)
	return s.collectSearchResults(ctx, results, query, args...)
}

func maliciousPackageSearchQuery(like, severity string, limit int) (string, []any) {
	switch {
	case like != "" && severity != "":
		return maliciousPackageSearchNameSeveritySQL, []any{like, severity, limit}
	case like != "":
		return maliciousPackageSearchNameSQL, []any{like, limit}
	case severity != "":
		return maliciousPackageSearchSeveritySQL, []any{severity, limit}
	default:
		return maliciousPackageSearchUnfilteredSQL, []any{limit}
	}
}

func (s *Store) collectReputationMaliciousPackageSearch(ctx context.Context, results map[string]*db.PackageSearchResult, like, severity string, limit int) error {
	const reputationMaliciousQuery = `
		SELECT
			ecosystem,
			name,
			version,
			COUNT(*)::int,
			0::int,
			''::text,
			COALESCE(string_agg(DISTINCT source, ', ' ORDER BY source), ''),
			'malicious'::text
		FROM package_reputation_cache
		WHERE status = 'malicious'
		  AND ($1 = '' OR name ILIKE $1)
		  AND ($2 = '' OR UPPER(COALESCE(severity, 'UNKNOWN')) = $2)
		GROUP BY ecosystem, name, version
		ORDER BY name ASC, ecosystem ASC
		LIMIT $3`

	return s.collectSearchResults(ctx, results, reputationMaliciousQuery, like, severity, limit)
}

func (s *Store) collectReputationSupplyChainPackageSearch(ctx context.Context, results map[string]*db.PackageSearchResult, like, severity string, limit int) error {
	const supplyChainQuery = `
		SELECT
			ecosystem,
			name,
			version,
			COUNT(*)::int,
			0::int,
			''::text,
			COALESCE(string_agg(DISTINCT source, ', ' ORDER BY source), ''),
			'supply_chain_risk'::text
		FROM package_reputation_cache
		WHERE status IN ('removed', 'risk')
		  AND ($1 = '' OR name ILIKE $1)
		  AND ($2 = '' OR UPPER(COALESCE(severity, 'UNKNOWN')) = $2)
		GROUP BY ecosystem, name, version
		ORDER BY name ASC, ecosystem ASC
		LIMIT $3`

	return s.collectSearchResults(ctx, results, supplyChainQuery, like, severity, limit)
}

func (s *Store) collectLifecycleEOLPackageSearch(ctx context.Context, results map[string]*db.PackageSearchResult, like, severity string, limit int) error {
	const lifecycleSupplyChainQuery = `
		WITH lifecycle_findings AS (
			SELECT
				m.ecosystem,
				m.name,
				COALESCE(NULLIF(r.latest, ''), r.cycle) AS version,
				$4::text AS severity
			FROM lifecycle_package_map m
			INNER JOIN lifecycle_releases r ON r.product_slug = m.product_slug
			WHERE r.is_eol OR (r.eol_from IS NOT NULL AND r.eol_from <= CURRENT_DATE)
		)
		SELECT
			ecosystem,
			name,
			version,
			COUNT(*)::int,
			0::int,
			''::text,
			'endoflife.date'::text,
			'supply_chain_risk'::text
		FROM lifecycle_findings
		WHERE ($1 = '' OR name ILIKE $1)
		  AND ($2 = '' OR severity = $2)
		GROUP BY ecosystem, name, version
		ORDER BY name ASC, ecosystem ASC
		LIMIT $3`

	return s.collectSearchResults(ctx, results, lifecycleSupplyChainQuery,
		like, severity, limit, string(lifecyclepolicy.SeverityEOL))
}

func (s *Store) collectLifecycleWarningPackageSearch(ctx context.Context, results map[string]*db.PackageSearchResult, like, severity string, limit int) error {
	const lifecycleQuery = `
		WITH lifecycle_findings AS (
			SELECT
				m.ecosystem,
				m.name,
				COALESCE(NULLIF(r.latest, ''), r.cycle) AS version,
				CASE
					WHEN r.eol_from IS NOT NULL AND r.eol_from > CURRENT_DATE AND r.eol_from <= CURRENT_DATE + ($4::int * INTERVAL '1 day') THEN $5::text
					WHEN r.is_eoas OR (r.eoas_from IS NOT NULL AND r.eoas_from <= CURRENT_DATE) THEN $6::text
					ELSE ''
				END AS severity
			FROM lifecycle_package_map m
			INNER JOIN lifecycle_releases r ON r.product_slug = m.product_slug
			WHERE NOT (r.is_eol OR (r.eol_from IS NOT NULL AND r.eol_from <= CURRENT_DATE))
		)
		SELECT
			ecosystem,
			name,
			version,
			COUNT(*)::int,
			0::int,
			''::text,
			'endoflife.date'::text,
			'lifecycle'::text
		FROM lifecycle_findings
		WHERE severity <> ''
		  AND ($1 = '' OR name ILIKE $1)
		  AND ($2 = '' OR severity = $2)
		GROUP BY ecosystem, name, version
		ORDER BY name ASC, ecosystem ASC
		LIMIT $3`

	return s.collectSearchResults(ctx, results, lifecycleQuery,
		like, severity, limit,
		lifecyclepolicy.EOLSoonDays,
		string(lifecyclepolicy.SeverityEOLSoon),
		string(lifecyclepolicy.SeveritySecuritySupportOnly))
}

func finishPackageSearchResults(results map[string]*db.PackageSearchResult, limit, offset int) []db.PackageSearchResult {
	out := make([]db.PackageSearchResult, 0, len(results))
	for _, result := range results {
		result.VulnerabilityIDs = joinSortedCSV(result.VulnerabilityIDs)
		result.VulnerabilityIDs = db.FormatSearchVulnerabilityIDPreview(result.VulnerabilityIDs, result.VulnerabilityCount)
		result.Sources = joinSortedCSV(result.Sources)
		result.FindingTypes = joinSortedCSV(result.FindingTypes)
		out = append(out, *result)
	}
	sortSearchResults(out)
	if offset < 0 {
		offset = 0
	}
	if offset >= len(out) {
		return []db.PackageSearchResult{}
	}
	if offset > 0 {
		out = out[offset:]
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func packageSearchCollectorLimit(limit, offset int) int {
	if offset <= 0 {
		return limit
	}
	maxInt := int(^uint(0) >> 1)
	if limit > maxInt-offset {
		return maxInt
	}
	return limit + offset
}

func (s *Store) collectSearchResults(ctx context.Context, acc map[string]*db.PackageSearchResult, query string, args ...any) error {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("postgres: search packages: %w", err)
	}
	defer ioutils.CloseSilently(rows)

	for rows.Next() {
		var (
			ecosystem          string
			name               string
			version            string
			findingsCount      int
			vulnerabilityCount int
			vulnerabilityIDs   string
			sources            string
			findingTypes       string
		)
		if err := rows.Scan(&ecosystem, &name, &version, &findingsCount, &vulnerabilityCount, &vulnerabilityIDs, &sources, &findingTypes); err != nil {
			return fmt.Errorf("postgres: scan package search row: %w", err)
		}

		key := ecosystem + "\x00" + name + "\x00" + version
		if existing, ok := acc[key]; ok {
			existing.FindingsCount += findingsCount
			existing.VulnerabilityCount += vulnerabilityCount
			existing.VulnerabilityIDs = mergeCSV(existing.VulnerabilityIDs, vulnerabilityIDs)
			existing.Sources = mergeCSV(existing.Sources, sources)
			existing.FindingTypes = mergeCSV(existing.FindingTypes, findingTypes)
			continue
		}
		acc[key] = &db.PackageSearchResult{
			Ecosystem:          ecosystem,
			Name:               name,
			Version:            version,
			FindingsCount:      findingsCount,
			VulnerabilityCount: vulnerabilityCount,
			VulnerabilityIDs:   vulnerabilityIDs,
			Sources:            sources,
			FindingTypes:       findingTypes,
		}
	}

	if err := rows.Err(); err != nil {
		return fmt.Errorf("postgres: iterate package search rows: %w", err)
	}
	return nil
}
