package ci

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

func TestTrackedMarkdownDoesNotReferenceIgnoredLocalDocs(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	skipFiles := map[string]struct{}{
		"CLAUDE.md":   {},
		"TESTING.md":  {},
		"WORKFLOW.md": {},
		"Todo.txt":    {},
	}
	skipDirs := map[string]struct{}{
		".build":       {},
		".git":         {},
		".gotmp":       {},
		".claude":      {},
		".openai":      {},
		".superpowers": {},
		"docs":         {},
		"node_modules": {},
	}
	forbidden := []string{"CLAUDE.md"}

	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if _, skip := skipDirs[name]; skip {
				return filepath.SkipDir
			}
			return nil
		}
		if _, skip := skipFiles[name]; skip {
			return nil
		}
		if !strings.HasSuffix(name, ".md") {
			return nil
		}
		data, err := os.ReadFile(path) //nolint:gosec // repository markdown fixture path
		if err != nil {
			return err
		}
		text := string(data)
		for _, marker := range forbidden {
			if strings.Contains(text, marker) {
				rel, relErr := filepath.Rel(root, path)
				if relErr != nil {
					rel = path
				}
				t.Fatalf("%s references ignored local documentation marker %q", filepath.ToSlash(rel), marker)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk markdown files: %v", err)
	}
}

func ignorePatternContains(text, pattern string) bool {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == pattern {
			return true
		}
	}
	return false
}

func TestContributingGuideIsTrackedDocumentation(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	gitignoreData, err := os.ReadFile(filepath.Join(root, ".gitignore")) //nolint:gosec // static repository fixture path.
	if err != nil {
		t.Fatalf("read .gitignore: %v", err)
	}
	if ignorePatternContains(string(gitignoreData), "CONTRIBUTING.md") {
		t.Fatal(".gitignore must not hide CONTRIBUTING.md")
	}
	if _, err := os.Stat(filepath.Join(root, "CONTRIBUTING.md")); err != nil {
		t.Fatalf("CONTRIBUTING.md is not present: %v", err)
	}
}

func TestCanonicalDocsAreNotIgnoredAndExist(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	gitignoreData, err := os.ReadFile(filepath.Join(root, ".gitignore")) //nolint:gosec // static repository fixture path.
	if err != nil {
		t.Fatalf("read .gitignore: %v", err)
	}
	gitignore := string(gitignoreData)
	for _, pattern := range []string{"Audit.md", "docs/"} {
		if ignorePatternContains(gitignore, pattern) {
			t.Fatalf(".gitignore must not hide canonical documentation pattern %q", pattern)
		}
	}
	for _, rel := range []string{
		"DESIGN.md",
		"ARCHITECTURE.md",
		"SECURITY.md",
		"README.md",
		filepath.Join("docs", "runbook.md"),
		filepath.Join("docs", "adr", "ADR-0028-backup-restore.md"),
		filepath.Join("docs", "adr", "ADR-0030-observability-metrics.md"),
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Fatalf("canonical documentation %s is not present: %v", rel, err)
		}
	}
}

func TestHistoricalSuperpowersPlansStayUntracked(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	gitignoreData, err := os.ReadFile(filepath.Join(root, ".gitignore")) //nolint:gosec // static repository fixture path.
	if err != nil {
		t.Fatalf("read .gitignore: %v", err)
	}
	gitignore := string(gitignoreData)
	for _, pattern := range []string{"docs/superpowers/plans/", "docs/superpowers/specs/"} {
		if !ignorePatternContains(gitignore, pattern) {
			t.Fatalf(".gitignore must keep historical Superpowers notes untracked via %q", pattern)
		}
	}
}

func TestRunbookListsAlertWorthyMetricFamilies(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbook.md"))
	if err != nil {
		t.Fatalf("read docs/runbook.md: %v", err)
	}
	text := string(data)
	for _, metric := range []string{
		"packmon_http_requests_total",
		"packmon_http_request_duration_seconds_count",
		"packmon_http_request_duration_seconds_sum",
		"packmon_auth_login_failures_total",
		"packmon_degraded_responses_total",
		"packmon_db_migration_version",
		"packmon_db_pool_connections",
		"packmon_packages_total",
		"packmon_packages_scanned_total",
		"packmon_scan_findings_total",
		"packmon_findings_total",
		"packmon_findings_by_severity",
		"packmon_feed_last_sync_timestamp",
		"packmon_feed_sync_status",
		"packmon_feed_entries_age_seconds",
		"packmon_feed_sync_timeout_total",
		"packmon_queue_size",
		"packmon_queue_oldest_job_seconds",
		"packmon_queue_error_total",
		"packmon_queue_stuck_jobs_recovered_total",
	} {
		if !strings.Contains(text, "`"+metric+"`") {
			t.Fatalf("docs/runbook.md missing alert metric family %s", metric)
		}
	}
	for _, want := range []string{
		"page the on-call owner",
		"ticketing or incident channel",
		"Alertmanager",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("docs/runbook.md missing alert escalation marker %q", want)
		}
	}
}

func TestPrometheusStarterAlertsCoverPackmonHealthSignals(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	rel := filepath.Join("docs", "monitoring", "packmon-alerts.yml")
	data, err := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // static repository documentation fixture path.
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}

	var rules prometheusRulesFile
	if err := yaml.Unmarshal(data, &rules); err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	if len(rules.Groups) == 0 {
		t.Fatalf("%s must define at least one Prometheus rule group", rel)
	}

	alerts := starterAlertsFromRules(t, rel, rules)

	requiredAlerts := map[string][]string{
		"PackmonDBPoolSaturation":        {"packmon_db_pool_connections"},
		"PackmonDegradedResponses":       {"packmon_degraded_responses_total"},
		"PackmonFeedStale":               {"packmon_feed_last_sync_timestamp"},
		"PackmonFeedSyncDegraded":        {"packmon_feed_sync_status"},
		"PackmonMetricsScrapeDown":       {"up"},
		"PackmonMetricsStoreReadFailure": {"packmon_metrics_store_read_failures_total"},
		"PackmonQueueErrors":             {"packmon_queue_error_total"},
		"PackmonQueueStalled":            {"packmon_queue_oldest_job_seconds"},
	}
	for alertName, metricMarkers := range requiredAlerts {
		rule, ok := alerts[alertName]
		if !ok {
			t.Fatalf("%s missing starter alert %s", rel, alertName)
		}
		assertStarterAlertHealthSignal(t, rel, alertName, rule, metricMarkers)
	}

	runbookData, err := os.ReadFile(filepath.Join(root, "docs", "runbook.md")) //nolint:gosec // static repository documentation path.
	if err != nil {
		t.Fatalf("read docs/runbook.md: %v", err)
	}
	if !strings.Contains(string(runbookData), "docs/monitoring/packmon-alerts.yml") {
		t.Fatal("docs/runbook.md must link the versioned Packmon Prometheus starter alert rules")
	}
}

func starterAlertsFromRules(t *testing.T, rel string, rules prometheusRulesFile) map[string]prometheusAlertRule {
	t.Helper()
	alerts := map[string]prometheusAlertRule{}
	for _, group := range rules.Groups {
		if strings.TrimSpace(group.Name) == "" {
			t.Fatalf("%s contains a rule group without a name", rel)
		}
		for _, rule := range group.Rules {
			if rule.Alert == "" {
				continue
			}
			alerts[rule.Alert] = rule
		}
	}
	return alerts
}

func assertStarterAlertHealthSignal(t *testing.T, rel, alertName string, rule prometheusAlertRule, metricMarkers []string) {
	t.Helper()
	if strings.TrimSpace(rule.For) == "" {
		t.Fatalf("%s alert %s missing sustained threshold duration", rel, alertName)
	}
	if got := rule.Labels["service"]; got != "packmon" {
		t.Fatalf("%s alert %s service label = %q, want packmon", rel, alertName, got)
	}
	if got := strings.TrimSpace(rule.Labels["severity"]); got == "" {
		t.Fatalf("%s alert %s missing severity label", rel, alertName)
	}
	for _, annotation := range []string{"summary", "description", "runbook_url"} {
		if strings.TrimSpace(rule.Annotations[annotation]) == "" {
			t.Fatalf("%s alert %s missing %s annotation", rel, alertName, annotation)
		}
	}
	if runbook := rule.Annotations["runbook_url"]; !strings.HasPrefix(runbook, "docs/runbook.md#") {
		t.Fatalf("%s alert %s runbook_url = %q, want docs/runbook.md anchor", rel, alertName, runbook)
	}
	for _, marker := range metricMarkers {
		if !strings.Contains(rule.Expr, marker) {
			t.Fatalf("%s alert %s expression missing metric %s", rel, alertName, marker)
		}
	}
}

type alertMetadata struct {
	severity string
	anchor   string
}

func TestPrometheusStarterAlertsHaveUniqueValidMetadataAndRunbookAnchors(t *testing.T) {
	t.Parallel()

	expected := map[string]alertMetadata{
		"PackmonDBPoolSaturation":        {severity: "warning", anchor: "database-pool-saturation"},
		"PackmonDegradedResponses":       {severity: "warning", anchor: "server-reports-degraded-feed-status"},
		"PackmonFeedStale":               {severity: "warning", anchor: "feed-scheduler-controls"},
		"PackmonFeedSyncDegraded":        {severity: "warning", anchor: "server-reports-degraded-feed-status"},
		"PackmonMetricsScrapeDown":       {severity: "critical", anchor: "metrics-are-unreachable-remotely"},
		"PackmonMetricsStoreReadFailure": {severity: "warning", anchor: "database-pool-saturation"},
		"PackmonQueueErrors":             {severity: "warning", anchor: "queue-is-not-draining"},
		"PackmonQueueStalled":            {severity: "warning", anchor: "queue-is-not-draining"},
	}

	root := filepath.Join("..", "..")
	rulesRel := filepath.Join("docs", "monitoring", "packmon-alerts.yml")
	rulesData, err := os.ReadFile(filepath.Join(root, rulesRel)) //nolint:gosec // static repository documentation fixture path.
	if err != nil {
		t.Fatalf("read %s: %v", rulesRel, err)
	}
	var rules prometheusRulesFile
	if err := yaml.Unmarshal(rulesData, &rules); err != nil {
		t.Fatalf("parse %s: %v", rulesRel, err)
	}

	runbookData, err := os.ReadFile(filepath.Join(root, "docs", "runbook.md")) //nolint:gosec // static repository documentation fixture path.
	if err != nil {
		t.Fatalf("read docs/runbook.md: %v", err)
	}
	runbookAnchors := markdownHeadingAnchors(string(runbookData))
	assertStarterAlertGroups(t, rulesRel, rules, expected, runbookAnchors)
}

func assertStarterAlertGroups(t *testing.T, rulesRel string, rules prometheusRulesFile, expected map[string]alertMetadata, runbookAnchors map[string]int) {
	t.Helper()
	groupNames := make(map[string]struct{}, len(rules.Groups))
	alertNames := make(map[string]struct{}, len(expected))
	for _, group := range rules.Groups {
		groupName := strings.TrimSpace(group.Name)
		if groupName == "" {
			t.Fatalf("%s contains an unnamed rule group", rulesRel)
		}
		if _, duplicate := groupNames[groupName]; duplicate {
			t.Fatalf("%s contains duplicate rule group name %q", rulesRel, groupName)
		}
		groupNames[groupName] = struct{}{}

		for _, rule := range group.Rules {
			assertStarterAlertRule(t, rulesRel, rule, expected, runbookAnchors, alertNames)
		}
	}

	if len(alertNames) != len(expected) {
		for name := range expected {
			if _, found := alertNames[name]; !found {
				t.Errorf("%s missing starter alert %s", rulesRel, name)
			}
		}
		t.Fatalf("%s contains %d unique starter alerts, want exactly %d", rulesRel, len(alertNames), len(expected))
	}
}

func assertStarterAlertRule(t *testing.T, rulesRel string, rule prometheusAlertRule, expected map[string]alertMetadata, runbookAnchors map[string]int, alertNames map[string]struct{}) {
	t.Helper()
	name := strings.TrimSpace(rule.Alert)
	metadata, known := expected[name]
	if !known {
		t.Fatalf("%s contains unexpected alert %q; starter rules must remain the exact documented set", rulesRel, name)
	}
	if _, duplicate := alertNames[name]; duplicate {
		t.Fatalf("%s contains duplicate alert %q", rulesRel, name)
	}
	alertNames[name] = struct{}{}
	if got := rule.Labels["service"]; got != "packmon" {
		t.Fatalf("%s alert %s service label = %q, want packmon", rulesRel, name, got)
	}
	if got := rule.Labels["severity"]; got != metadata.severity {
		t.Fatalf("%s alert %s severity label = %q, want %q", rulesRel, name, got, metadata.severity)
	}
	for _, annotation := range []string{"summary", "description"} {
		if strings.TrimSpace(rule.Annotations[annotation]) == "" {
			t.Fatalf("%s alert %s missing %s annotation", rulesRel, name, annotation)
		}
	}
	wantRunbook := "docs/runbook.md#" + metadata.anchor
	if got := rule.Annotations["runbook_url"]; got != wantRunbook {
		t.Fatalf("%s alert %s runbook_url = %q, want %q", rulesRel, name, got, wantRunbook)
	}
	if count := runbookAnchors[metadata.anchor]; count != 1 {
		t.Fatalf("%s alert %s runbook anchor %q resolves to %d headings, want exactly one", rulesRel, name, metadata.anchor, count)
	}
}

func markdownHeadingAnchors(markdown string) map[string]int {
	anchors := make(map[string]int)
	for _, line := range strings.Split(markdown, "\n") {
		value := markdownHeadingAnchor(line)
		if value != "" {
			anchors[value]++
		}
	}
	return anchors
}

func markdownHeadingAnchor(line string) string {
	heading := strings.TrimSpace(line)
	heading = strings.TrimLeft(heading, "#")
	if heading == strings.TrimSpace(line) {
		return ""
	}
	heading = strings.TrimSpace(heading)
	var anchor strings.Builder
	previousHyphen := false
	for _, r := range strings.ToLower(heading) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			anchor.WriteRune(r)
			previousHyphen = false
		case r == ' ' || r == '-':
			if anchor.Len() > 0 && !previousHyphen {
				anchor.WriteByte('-')
				previousHyphen = true
			}
		}
	}
	return strings.TrimSuffix(anchor.String(), "-")
}

type prometheusRulesFile struct {
	Groups []prometheusRuleGroup `yaml:"groups"`
}

type prometheusRuleGroup struct {
	Name  string                `yaml:"name"`
	Rules []prometheusAlertRule `yaml:"rules"`
}

type prometheusAlertRule struct {
	Alert       string            `yaml:"alert"`
	Expr        string            `yaml:"expr"`
	For         string            `yaml:"for"`
	Labels      map[string]string `yaml:"labels"`
	Annotations map[string]string `yaml:"annotations"`
}

func TestRunbookRestoreUsesCleanDatabase(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbook.md"))
	if err != nil {
		t.Fatalf("read docs/runbook.md: %v", err)
	}
	text := string(data)
	restoreIndex := strings.Index(text, "## Restore")
	if restoreIndex < 0 {
		t.Fatal("docs/runbook.md missing Restore section")
	}
	restoreText := text[restoreIndex:]
	for _, want := range []string{
		"dropdb --if-exists packmon",
		"createdb --owner packmon packmon",
		"pg_restore --single-transaction --no-owner --no-privileges --role",
		"clean target database",
		"Do not use `/healthz` alone",
		"/readyz",
	} {
		if !strings.Contains(restoreText, want) {
			t.Fatalf("Restore runbook missing clean-restore marker %q", want)
		}
	}
}

func TestRunbookDocumentsBackupDataProtectionControls(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbook.md"))
	if err != nil {
		t.Fatalf("read docs/runbook.md: %v", err)
	}
	text := string(data)
	backupIndex := strings.Index(text, "## Backup")
	if backupIndex < 0 {
		t.Fatal("docs/runbook.md missing Backup section")
	}
	backupText := text[backupIndex:]
	for _, want := range []string{
		"install -d -m 0700",
		"encrypt dumps at rest",
		"age, GPG, or storage-managed encryption",
		"restrict restore access",
		"personal data",
		"scan logs",
		"admin audit logs",
		"off-host",
		"PACKMON_ENCRYPTION_KEY",
		"run --rm packmon-backup",
	} {
		if !strings.Contains(backupText, want) {
			t.Fatalf("Backup runbook missing data-protection marker %q", want)
		}
	}
}

func TestRunbookDocumentsIncidentClassificationAndNotifications(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbook.md"))
	if err != nil {
		t.Fatalf("read docs/runbook.md: %v", err)
	}
	text := string(data)
	incidentIndex := strings.Index(text, "## Incident Response")
	if incidentIndex < 0 {
		t.Fatal("docs/runbook.md missing Incident Response section")
	}
	incidentText := text[incidentIndex:]
	for _, want := range []string{
		"NIS2",
		"24 hours",
		"72 hours",
		"personal-data breach",
		"security incident",
		"availability incident",
		"operator legal/compliance owner",
		"notification decision",
	} {
		if !strings.Contains(incidentText, want) {
			t.Fatalf("Incident Response runbook missing marker %q", want)
		}
	}
}

func TestRunbookDocumentsDeploymentRollback(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbook.md"))
	if err != nil {
		t.Fatalf("read docs/runbook.md: %v", err)
	}
	text := string(data)
	rollbackIndex := strings.Index(text, "## Upgrade And Rollback")
	if rollbackIndex < 0 {
		t.Fatal("docs/runbook.md missing Upgrade And Rollback section")
	}
	rollbackText := text[rollbackIndex:]
	for _, want := range []string{
		"previous known-good Packmon binary or container image",
		"pre-upgrade dump",
		"clean database",
		"/healthz",
		"/readyz",
		"/version",
		"/metrics",
		"operator change log",
	} {
		if !strings.Contains(rollbackText, want) {
			t.Fatalf("Upgrade And Rollback runbook missing marker %q", want)
		}
	}

	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	if !strings.Contains(string(readme), "docs/runbook.md") || !strings.Contains(string(readme), "rollback") {
		t.Fatal("README.md must point deployment operators to the rollback runbook")
	}
}

func TestSecurityPolicyDocumentsReportingAndSupportedVersions(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	rootSecurity, err := os.ReadFile(filepath.Join(root, "SECURITY.md")) //nolint:gosec // static repository documentation path.
	if err != nil {
		t.Fatalf("read SECURITY.md: %v", err)
	}
	githubSecurity, err := os.ReadFile(filepath.Join(root, ".github", "SECURITY.md")) //nolint:gosec // static repository documentation path.
	if err != nil {
		t.Fatalf("read .github/SECURITY.md: %v", err)
	}
	readme, err := os.ReadFile(filepath.Join(root, "README.md")) //nolint:gosec // static repository documentation path.
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}

	rootText := string(rootSecurity)
	for _, want := range []string{
		"## Reporting a Vulnerability",
		"GitHub Private Vulnerability Reporting",
		"Do not file public issues",
		"## Supported Versions",
		"latest released Packmon version",
		"24 hours",
		"72 hours",
		"final report",
		"good-faith",
		"## Remediation Targets and Security Updates",
		"Critical or active exploitation",
		"7 calendar days",
		"High severity",
		"14 calendar days",
		"Medium severity",
		"30 calendar days",
		"Low severity",
		"90 calendar days",
		"GitHub Security Advisories",
		"private advisories",
		"release notes",
		"watch repository releases",
		"subscribe to repository security advisories",
		"## Triage and Disclosure",
		"CVSS",
		"CVE",
		"embargo",
		"reporter credit",
		"attribution",
	} {
		if !strings.Contains(rootText, want) {
			t.Fatalf("SECURITY.md missing security policy marker %q", want)
		}
	}
	if !strings.Contains(string(githubSecurity), "GitHub Private Vulnerability Reporting") ||
		!strings.Contains(string(githubSecurity), "SECURITY.md") ||
		!strings.Contains(string(githubSecurity), "GitHub Security Advisories") ||
		!strings.Contains(string(githubSecurity), "release notes") {
		t.Fatal(".github/SECURITY.md must point reporters and operators to the private reporting and update policy")
	}
	if !strings.Contains(string(readme), ".github/SECURITY.md") {
		t.Fatal("README.md must link the repository security reporting policy")
	}
}

func TestReadmeContainsNVDApiAttributionNotice(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	const want = "This product uses the NVD API but is not endorsed or certified by the NVD."
	if !strings.Contains(string(data), want) {
		t.Fatalf("README.md missing NVD API attribution notice %q", want)
	}
}

func TestSystemSettingsDocsDescribeLiveApply(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	files := []string{
		filepath.Join("docs", "runbook.md"),
		filepath.Join("internal", "web", "templates", "admin", "settings.html"),
	}
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // static repository documentation/template path.
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		text := string(data)
		if !strings.Contains(text, "applied immediately") && !strings.Contains(text, "apply immediately") {
			t.Fatalf("%s must say saved system settings apply immediately", rel)
		}
		if !strings.Contains(text, "future server starts") && !strings.Contains(text, "startup reload") {
			t.Fatalf("%s must say saved system settings are persisted for future starts", rel)
		}
		for _, forbidden := range []string{
			"saved system settings do NOT take effect until restart",
			"read during server startup, so restart",
			"loaded on server start.",
		} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("%s still contains stale restart/startup-only wording %q", rel, forbidden)
			}
		}
	}
}

func TestRunbookStaleDBSyncHTTPCommandUsesExplicitOptIn(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbook.md"))
	if err != nil {
		t.Fatalf("read docs/runbook.md: %v", err)
	}
	text := string(data)
	sectionIndex := strings.Index(text, "### CLI warns that the local DB is stale")
	if sectionIndex < 0 {
		t.Fatal("docs/runbook.md missing stale local DB troubleshooting section")
	}
	section := text[sectionIndex:]
	if nextSection := strings.Index(section[len("### "):], "\n### "); nextSection >= 0 {
		section = section[:len("### ")+nextSection]
	}
	if strings.Contains(section, "packmon db sync --server http://") &&
		!strings.Contains(section, "--insecure-allow-http") {
		t.Fatal("stale local DB sync command uses http:// without --insecure-allow-http")
	}
	if !strings.Contains(section, "plain HTTP") || !strings.Contains(section, "local-only") {
		t.Fatal("stale local DB sync section must label plain HTTP as local-only")
	}
}

func TestRunbookFeedStatusTroubleshootingShowsProductionAuthHeaders(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbook.md"))
	if err != nil {
		t.Fatalf("read docs/runbook.md: %v", err)
	}
	text := string(data)
	sectionIndex := strings.Index(text, "### Server reports degraded feed status")
	if sectionIndex < 0 {
		t.Fatal("docs/runbook.md missing degraded feed status troubleshooting section")
	}
	section := text[sectionIndex:]
	if nextSection := strings.Index(section[len("### "):], "\n### "); nextSection >= 0 {
		section = section[:len("### ")+nextSection]
	}
	for _, want := range []string{
		"/api/v1/feeds/status",
		"Authorization: Bearer",
		"User-Agent:",
		"packmon-cli/",
	} {
		if !strings.Contains(section, want) {
			t.Fatalf("degraded feed status runbook section missing %q", want)
		}
	}
}
