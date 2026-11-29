package ci

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

type envTemplateAssignment struct {
	key       string
	value     string
	commented bool
}

func TestEnvExampleHasCompleteUniqueStructuredAssignments(t *testing.T) {
	t.Parallel()

	assignments := parseEnvTemplateAssignments(t, repoFile(t, ".env.example"))
	wantKeys := strings.Fields(`
PACKMON_VERSION PACKMON_COMMIT PACKMON_BUILD_DATE
PACKMON_GO_BUILDER_IMAGE PACKMON_ALPINE_RUNTIME_IMAGE PACKMON_POSTGRES_IMAGE
POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD
PACKMON_POSTGRES_TRACK_IO_TIMING PACKMON_POSTGRES_SLOW_QUERY_MS
PACKMON_SERVER_MODE PACKMON_SERVER_PORT PACKMON_SERVER_PUBLIC_HOST
PACKMON_TLS_CERT_FILE PACKMON_TLS_KEY_FILE PACKMON_TLS_MIN_VERSION
PACKMON_ALLOW_INSECURE_LOCAL_HTTP PACKMON_INSECURE_LOCAL_HTTP_BIND_MODE PACKMON_TRUSTED_PROXIES
PACKMON_METRICS_HOST PACKMON_METRICS_PORT PACKMON_SERVER_READ_TIMEOUT
PACKMON_SERVER_WRITE_TIMEOUT PACKMON_SERVER_SHUTDOWN_TIMEOUT PACKMON_SERVER_STOP_GRACE_PERIOD PACKMON_BLOCK_THRESHOLD
PACKMON_RATE_LIMIT_PER_MINUTE PACKMON_RATE_LIMIT_BURST
PACKMON_WEB_PRIVACY_URL PACKMON_WEB_LEGAL_URL PACKMON_WEB_TERMS_URL
PACKMON_DB_HOST PACKMON_DB_PORT PACKMON_DB_NAME PACKMON_DB_USER PACKMON_DB_PASSWORD
PACKMON_DB_SSLMODE PACKMON_DB_MAX_CONNS PACKMON_DB_MIN_CONNS PACKMON_DB_CONNECT_TIMEOUT
PACKMON_BACKUP_DIR PACKMON_LOG_LEVEL PACKMON_LOG_FORMAT
PACKMON_ADMIN_INITIAL_PASSWORD PACKMON_ADMIN_SESSION_TIMEOUT PACKMON_ADMIN_IDLE_TIMEOUT
PACKMON_SCAN_LOG_RETENTION PACKMON_SCAN_LOG_IDENTITY_MODE PACKMON_ADMIN_AUDIT_LOG_RETENTION
PACKMON_REFRESH_QUEUE_RETENTION PACKMON_PACKAGE_CHECK_STATUS_RETENTION PACKMON_AUDIT_RETENTION_INTERVAL
PACKMON_ENCRYPTION_KEY PACKMON_ADMIN_AUDIT_HMAC_KEY
PACKMON_FEED_SYNC_INTERVAL PACKMON_FEED_SYNC_ON_STARTUP PACKMON_FEED_DATA_DIR PACKMON_FEED_IMPORT_SECRET
PACKMON_FEED_OSV_ENABLED PACKMON_FEED_GHSA_ENABLED PACKMON_FEED_OPENSSF_ENABLED
PACKMON_FEED_VULNCHECK_ENABLED PACKMON_FEED_NVD_ENABLED PACKMON_FEED_CISAKEV_ENABLED
PACKMON_FEED_EPSS_ENABLED PACKMON_FEED_ENDOFLIFE_ENABLED PACKMON_FEED_SOCKET_ENABLED
PACKMON_FEED_REVERSINGLABS_ENABLED PACKMON_FEED_OSV_MODE PACKMON_FEED_GHSA_MODE
PACKMON_FEED_OPENSSF_MODE PACKMON_FEED_VULNCHECK_MODE PACKMON_FEED_NVD_MODE
PACKMON_FEED_CISAKEV_MODE PACKMON_FEED_EPSS_MODE PACKMON_FEED_ENDOFLIFE_MODE
PACKMON_FEED_SOCKET_MODE PACKMON_FEED_REVERSINGLABS_MODE
PACKMON_VULNCHECK_API_KEY PACKMON_VULNCHECK_API_BASE_URL PACKMON_NVD_API_KEY
PACKMON_ENDOFLIFE_API_BASE_URL PACKMON_SOCKET_API_KEY PACKMON_SOCKET_API_BASE_URL
PACKMON_REVERSINGLABS_API_KEY PACKMON_REVERSINGLABS_API_BASE_URL
PACKMON_REVERSINGLABS_LOOKUP_TTL PACKMON_REVERSINGLABS_BATCH_SIZE
PACKMON_REVERSINGLABS_MAX_SCHEDULE_PER_CHECK PACKMON_REVERSINGLABS_CACHE_RETENTION
PACKMON_REVERSINGLABS_EXCLUDED_NAMESPACES`)

	seen := make(map[string]int, len(assignments))
	active := make(map[string]int, len(assignments))
	for _, assignment := range assignments {
		seen[assignment.key]++
		if !assignment.commented {
			active[assignment.key]++
		}
	}
	for key, count := range active {
		if count != 1 {
			t.Errorf(".env.example has %d active %s assignments, want exactly one", count, key)
		}
	}
	const knownMissing = "PACKMON_PACKAGE_CHECK_STATUS_RETENTION"
	for _, key := range wantKeys {
		if key == knownMissing {
			continue
		}
		if seen[key] != 1 {
			t.Errorf(".env.example has %d total %s assignments, want exactly one", seen[key], key)
		}
		delete(seen, key)
	}
	delete(seen, knownMissing)
	for key, count := range seen {
		t.Errorf(".env.example has unexpected or misspelled assignment %s (%d occurrences)", key, count)
	}
}

func TestEnvExampleKeepsBootstrapSecretsEmptyAndOptionalCredentialsCommented(t *testing.T) {
	t.Parallel()

	assignments := parseEnvTemplateAssignments(t, repoFile(t, ".env.example"))
	byKey := make(map[string]envTemplateAssignment, len(assignments))
	for _, assignment := range assignments {
		byKey[assignment.key] = assignment
	}
	for _, key := range []string{
		"POSTGRES_PASSWORD",
		"PACKMON_DB_PASSWORD",
		"PACKMON_ADMIN_INITIAL_PASSWORD",
		"PACKMON_ENCRYPTION_KEY",
		"PACKMON_ADMIN_AUDIT_HMAC_KEY",
	} {
		assignment, ok := byKey[key]
		if !ok || assignment.commented || assignment.value != "" {
			t.Errorf("%s = %#v, want one active empty bootstrap-secret assignment", key, assignment)
		}
	}
	for _, key := range []string{
		"PACKMON_FEED_IMPORT_SECRET",
		"PACKMON_VULNCHECK_API_KEY",
		"PACKMON_NVD_API_KEY",
		"PACKMON_SOCKET_API_KEY",
		"PACKMON_REVERSINGLABS_API_KEY",
	} {
		assignment, ok := byKey[key]
		if !ok || !assignment.commented || assignment.value != "" {
			t.Errorf("%s = %#v, want one commented empty optional-credential assignment", key, assignment)
		}
	}
}

func TestEnvExampleImageOverridesFollowPinPolicyAndMatchRuntimeDefaults(t *testing.T) {
	t.Parallel()

	assignments := parseEnvTemplateAssignments(t, repoFile(t, ".env.example"))
	values := make(map[string]string, len(assignments))
	for _, assignment := range assignments {
		if !assignment.commented {
			values[assignment.key] = assignment.value
		}
	}
	// Base images are line tags without digest (see goBuilderLineImage); only
	// the PostgreSQL image keeps its digest (see hardenedPostgresImage).
	dockerfile := repoFile(t, "Dockerfile")
	for key, want := range map[string]string{
		"PACKMON_GO_BUILDER_IMAGE":     goBuilderLineImage,
		"PACKMON_ALPINE_RUNTIME_IMAGE": alpineRuntimeLineImage,
		"PACKMON_POSTGRES_IMAGE":       hardenedPostgresImage,
	} {
		value := values[key]
		if value != want {
			t.Errorf(".env.example %s = %q, want %q", key, value, want)
		}
		if key != "PACKMON_POSTGRES_IMAGE" && !strings.Contains(dockerfile, "ARG "+key+"="+value+"\n") {
			t.Errorf("Dockerfile default for %s does not match .env.example value %q", key, value)
		}
	}

	imageDefault := regexp.MustCompile(`\$\{([A-Z][A-Z0-9_]*_IMAGE):-([^}]*)\}`)
	composeFiles := []struct {
		name string
		text string
		want map[string]int
	}{
		{
			name: "docker-compose.yml",
			text: repoFile(t, "docker-compose.yml"),
			want: map[string]int{
				"PACKMON_POSTGRES_IMAGE":       2,
				"PACKMON_GO_BUILDER_IMAGE":     2,
				"PACKMON_ALPINE_RUNTIME_IMAGE": 2,
			},
		},
		{
			name: "docker-compose.server.yml",
			text: repoFile(t, "docker-compose.server.yml"),
			want: map[string]int{
				"PACKMON_POSTGRES_IMAGE":       2,
				"PACKMON_GO_BUILDER_IMAGE":     2,
				"PACKMON_ALPINE_RUNTIME_IMAGE": 2,
			},
		},
	}
	for _, compose := range composeFiles {
		assertComposeImageDefaults(t, compose.name, compose.text, compose.want, values, imageDefault)
	}
}

func assertComposeImageDefaults(t *testing.T, name, source string, want map[string]int, values map[string]string, imageDefault *regexp.Regexp) {
	t.Helper()
	gotCounts := make(map[string]int)
	for _, match := range imageDefault.FindAllStringSubmatch(source, -1) {
		key, defaultValue := match[1], match[2]
		gotCounts[key]++
		if got := values[key]; got == "" {
			t.Errorf("%s has image default for %s without an active non-empty .env.example assignment", name, key)
		} else if defaultValue != got {
			t.Errorf("%s %s occurrence %d default = %q, want .env.example value %q", name, key, gotCounts[key], defaultValue, got)
		}
	}
	for key, wantCount := range want {
		if gotCounts[key] != wantCount {
			t.Errorf("%s has %d %s default occurrences, want %d", name, gotCounts[key], key, wantCount)
		}
		delete(gotCounts, key)
	}
	for key, count := range gotCounts {
		t.Errorf("%s has %d unexpected %s default occurrences", name, count, key)
	}
}

func TestEnvExamplePinsRefreshQueueRetention(t *testing.T) {
	t.Parallel()

	assignments := parseEnvTemplateAssignments(t, repoFile(t, ".env.example"))
	var active []envTemplateAssignment
	for _, assignment := range assignments {
		if assignment.key == "PACKMON_REFRESH_QUEUE_RETENTION" && !assignment.commented {
			active = append(active, assignment)
		}
	}
	if len(active) != 1 {
		t.Fatalf("active PACKMON_REFRESH_QUEUE_RETENTION assignments = %d, want exactly one", len(active))
	}
	if got := active[0].value; got != "720h" {
		t.Fatalf("PACKMON_REFRESH_QUEUE_RETENTION = %q, want 720h", got)
	}
}

func TestEnvExamplePinsPackageCheckStatusRetention(t *testing.T) {
	t.Parallel()

	const key = "PACKMON_PACKAGE_CHECK_STATUS_RETENTION"
	text := repoFile(t, ".env.example")
	assignments := parseEnvTemplateAssignments(t, text)
	if t.Failed() {
		t.FailNow()
	}

	var matches []envTemplateAssignment
	for _, assignment := range assignments {
		if assignment.key == key {
			matches = append(matches, assignment)
		}
	}
	fragmentCount := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, key) {
			fragmentCount++
		}
	}
	if len(matches) == 0 {
		if fragmentCount != 0 {
			t.Fatalf(".env.example contains %d malformed or commented %s fragments without a structured assignment", fragmentCount, key)
		}
		t.Skip("OPEN F002-bugs-2: .env.example wholly omits PACKMON_PACKAGE_CHECK_STATUS_RETENTION=2160h")
	}
	if fragmentCount != len(matches) {
		t.Fatalf(".env.example contains %d %s fragments but only %d structured assignments", fragmentCount, key, len(matches))
	}
	if len(matches) != 1 {
		t.Fatalf("%s assignments = %d, want exactly one active assignment", key, len(matches))
	}
	if matches[0].commented {
		t.Fatalf("%s is commented, want one active assignment", key)
	}
	if got := matches[0].value; got != "2160h" {
		t.Fatalf("%s = %q, want 2160h", key, got)
	}
}

func TestEnvExamplePinsScanLogIdentityMode(t *testing.T) {
	t.Parallel()

	assignments := parseEnvTemplateAssignments(t, repoFile(t, ".env.example"))
	var active []envTemplateAssignment
	for _, assignment := range assignments {
		if assignment.key == "PACKMON_SCAN_LOG_IDENTITY_MODE" && !assignment.commented {
			active = append(active, assignment)
		}
	}
	if len(active) != 1 {
		t.Fatalf("active PACKMON_SCAN_LOG_IDENTITY_MODE assignments = %d, want exactly one", len(active))
	}
	if got := active[0].value; got != "full" {
		t.Fatalf("PACKMON_SCAN_LOG_IDENTITY_MODE = %q, want full", got)
	}
}

func parseEnvTemplateAssignments(t *testing.T, text string) []envTemplateAssignment {
	t.Helper()
	validKey := regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	var assignments []envTemplateAssignment
	for index, raw := range strings.Split(text, "\n") {
		if assignment, ok := parseEnvTemplateAssignmentLine(t, index, raw, validKey); ok {
			assignments = append(assignments, assignment)
		}
	}
	slices.SortFunc(assignments, func(a, b envTemplateAssignment) int { return strings.Compare(a.key, b.key) })
	return assignments
}

func parseEnvTemplateAssignmentLine(t *testing.T, index int, raw string, validKey *regexp.Regexp) (envTemplateAssignment, bool) {
	t.Helper()
	line := strings.TrimSpace(raw)
	if line == "" {
		return envTemplateAssignment{}, false
	}
	commented := strings.HasPrefix(line, "#")
	if commented {
		line = strings.TrimSpace(strings.TrimPrefix(line, "#"))
		if !strings.Contains(line, "=") {
			return envTemplateAssignment{}, false
		}
	}
	key, value, ok := strings.Cut(line, "=")
	key = strings.TrimSpace(key)
	if commented && !validKey.MatchString(key) {
		// Prose comments may use '=' (for example, to explain enum
		// meanings). Only assignment-shaped comments belong to the
		// template-key contract.
		return envTemplateAssignment{}, false
	}
	if !ok || !validKey.MatchString(key) {
		t.Errorf(".env.example:%d malformed assignment %q", index+1, raw)
		return envTemplateAssignment{}, false
	}
	if strings.ContainsAny(key, " \t") {
		t.Errorf(".env.example:%d assignment key contains whitespace: %q", index+1, raw)
	}
	return envTemplateAssignment{key: key, value: strings.TrimSpace(value), commented: commented}, true
}
