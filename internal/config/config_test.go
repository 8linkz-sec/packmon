package config

import (
	"encoding/base64"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestF089LoadRejectsLateSectionValuesWithoutSecretDisclosure(t *testing.T) {
	for _, tt := range []struct {
		name  string
		key   string
		value string
	}{
		{name: "invalid insecure local HTTP boolean", key: "PACKMON_ALLOW_INSECURE_LOCAL_HTTP", value: "boolean-secret-marker"},
		{name: "invalid database connection timeout", key: "PACKMON_DB_CONNECT_TIMEOUT", value: "timeout-secret-marker"},
		{name: "invalid admin audit retention", key: "PACKMON_ADMIN_AUDIT_LOG_RETENTION", value: "retention-secret-marker"},
		{name: "invalid retention cadence", key: "PACKMON_AUDIT_RETENTION_INTERVAL", value: "cadence-secret-marker"},
		{name: "invalid database maximum connections integer", key: "PACKMON_DB_MAX_CONNS", value: "max-connections-secret-marker"},
		{name: "invalid ReversingLabs schedule cap integer", key: "PACKMON_REVERSINGLABS_MAX_SCHEDULE_PER_CHECK", value: "schedule-cap-secret-marker"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv(tt.key, tt.value)

			_, err := Load()
			if err == nil {
				t.Fatalf("Load() error = nil, want rejection for %s", tt.key)
			}
			message := err.Error()
			if !strings.Contains(message, tt.key) {
				t.Fatalf("Load() error = %q, want label %s", message, tt.key)
			}
			if strings.Contains(message, tt.value) {
				t.Fatalf("Load() error disclosed configured value %q: %q", tt.value, message)
			}
		})
	}
}

func TestF089LoadRejectsEveryInvalidFeedEnabledValue(t *testing.T) {
	keys := []string{
		"PACKMON_FEED_OSV_ENABLED",
		"PACKMON_FEED_GHSA_ENABLED",
		"PACKMON_FEED_OPENSSF_ENABLED",
		"PACKMON_FEED_VULNCHECK_ENABLED",
		"PACKMON_FEED_SOCKET_ENABLED",
		"PACKMON_FEED_REVERSINGLABS_ENABLED",
		"PACKMON_FEED_CISAKEV_ENABLED",
		"PACKMON_FEED_EPSS_ENABLED",
		"PACKMON_FEED_NVD_ENABLED",
		"PACKMON_FEED_ENDOFLIFE_ENABLED",
	}
	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv(key, "invalid-secret-marker")

			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("Load() error = %v, want invalid %s rejection", err, key)
			}
			if strings.Contains(err.Error(), "invalid-secret-marker") {
				t.Fatalf("Load() error disclosed configured value: %q", err)
			}
		})
	}
}

func TestF089LoadRejectsEveryInvalidFeedModeValue(t *testing.T) {
	keys := []string{
		"PACKMON_FEED_REVERSINGLABS_MODE",
		"PACKMON_FEED_ENDOFLIFE_MODE",
		"PACKMON_FEED_OSV_MODE",
		"PACKMON_FEED_GHSA_MODE",
		"PACKMON_FEED_OPENSSF_MODE",
		"PACKMON_FEED_VULNCHECK_MODE",
		"PACKMON_FEED_CISAKEV_MODE",
		"PACKMON_FEED_EPSS_MODE",
		"PACKMON_FEED_NVD_MODE",
		"PACKMON_FEED_SOCKET_MODE",
	}
	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv(key, "invalid-secret-marker")

			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("Load() error = %v, want invalid %s rejection", err, key)
			}
			if strings.Contains(err.Error(), "invalid-secret-marker") {
				t.Fatalf("Load() error disclosed configured value: %q", err)
			}
		})
	}

	t.Run("endoflife external mode", func(t *testing.T) {
		clearPackmonEnv(t)
		t.Setenv("PACKMON_FEED_ENDOFLIFE_MODE", "external")

		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "PACKMON_FEED_ENDOFLIFE_MODE") || !strings.Contains(err.Error(), "does not support external") {
			t.Fatalf("Load() error = %v, want unsupported endoflife external-mode rejection", err)
		}
	})
}

func TestF089LoadContainerRetentionHMACAndMirrorBoundaries(t *testing.T) {
	t.Run("container HTTP override and zero retention", assertF089ContainerHTTPAndZeroRetention)

	for _, size := range []int{31, 33} {
		t.Run("HMAC key wrong length "+strconv.Itoa(size), func(t *testing.T) {
			assertF089BadHMACLength(t, size)
		})
	}

	for _, tt := range []struct {
		name string
		key  string
	}{
		{name: "malformed endoflife URL", key: "PACKMON_ENDOFLIFE_API_BASE_URL"},
		{name: "malformed general mirror URL", key: "PACKMON_FEED_OSV_BASE_URL"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv(tt.key, "http://%zz")

			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tt.key) {
				t.Fatalf("Load() error = %v, want malformed %s rejection", err, tt.key)
			}
		})
	}

	for _, raw := range []string{
		"http://localhost:8080/mirror",
		"http://127.0.0.1:8080/mirror",
		"http://[::1]:8080/mirror",
	} {
		t.Run("loopback mirror "+raw, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv("PACKMON_FEED_OSV_BASE_URL", raw)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() error = %v, want loopback HTTP mirror accepted", err)
			}
			if cfg.Feeds.OSVBaseURL != raw {
				t.Fatalf("OSVBaseURL = %q, want %q", cfg.Feeds.OSVBaseURL, raw)
			}
		})
	}
}

func assertF089ContainerHTTPAndZeroRetention(t *testing.T) {
	t.Helper()
	clearPackmonEnv(t)
	t.Setenv("PACKMON_ALLOW_INSECURE_LOCAL_HTTP", "true")
	t.Setenv("PACKMON_INSECURE_LOCAL_HTTP_BIND_MODE", "container")
	for _, key := range []string{
		"PACKMON_SCAN_LOG_RETENTION",
		"PACKMON_ADMIN_AUDIT_LOG_RETENTION",
		"PACKMON_REFRESH_QUEUE_RETENTION",
		"PACKMON_PACKAGE_CHECK_STATUS_RETENTION",
	} {
		t.Setenv(key, "0")
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got := cfg.Server.Addr(); got != ":8080" {
		t.Fatalf("Server.Addr() = %q, want container-wide :8080", got)
	}
	if cfg.Retention.ScanLog != 0 || cfg.Retention.AdminAuditLog != 0 || cfg.Retention.RefreshQueue != 0 || cfg.Retention.PackageCheckStatus != 0 {
		t.Fatalf("retention = %+v, want all datasets disabled", cfg.Retention)
	}
}

func assertF089BadHMACLength(t *testing.T, size int) {
	t.Helper()
	clearPackmonEnv(t)
	t.Setenv("PACKMON_ADMIN_AUDIT_HMAC_KEY", base64.StdEncoding.EncodeToString(make([]byte, size)))

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "PACKMON_ADMIN_AUDIT_HMAC_KEY") || !strings.Contains(err.Error(), "32 random bytes") {
		t.Fatalf("Load() error = %v, want exact-length HMAC rejection", err)
	}
}

// clearPackmonEnv unsets all PACKMON_* environment variables so tests start
// from a clean state. t.Setenv cannot unset vars, but we can set them to ""
// which envOrDefault treats identically to unset.
func clearPackmonEnv(t *testing.T) {
	t.Helper()
	// Collect all existing PACKMON_ vars and blank them.
	for _, kv := range os.Environ() {
		if len(kv) > 8 && kv[:8] == "PACKMON_" {
			key := kv[:indexOf(kv, '=')]
			t.Setenv(key, "")
		}
	}
}

func indexOf(s string, c byte) int {
	for i := range len(s) {
		if s[i] == c {
			return i
		}
	}
	return len(s)
}

func TestLoadWithNoEnvVarsReturnsDefaults(t *testing.T) {
	// Use a sub-test with Setenv to isolate env changes.
	clearPackmonEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	assertDefaultServerConfig(t, cfg)

	assertDefaultDBConfig(t, cfg)

	// Log defaults (production mode).
	if cfg.Log.Level != "info" {
		t.Errorf("Log.Level = %q, want info", cfg.Log.Level)
	}
	if cfg.Log.Format != "json" {
		t.Errorf("Log.Format = %q, want json", cfg.Log.Format)
	}

	// Metrics defaults.
	if cfg.Metrics.Port != 9090 {
		t.Errorf("Metrics.Port = %d, want 9090", cfg.Metrics.Port)
	}

	if cfg.Web.PrivacyURL != "/privacy" {
		t.Errorf("Web.PrivacyURL = %q, want /privacy", cfg.Web.PrivacyURL)
	}
	if cfg.Web.LegalURL != "" {
		t.Errorf("Web.LegalURL = %q, want empty", cfg.Web.LegalURL)
	}

	// Admin defaults.
	if cfg.Admin.InitialPassword != "" {
		t.Errorf("Admin.InitialPassword = %q, want empty", cfg.Admin.InitialPassword)
	}
	if cfg.Admin.SessionTimeout != 8*time.Hour {
		t.Errorf("Admin.SessionTimeout = %v, want 8h", cfg.Admin.SessionTimeout)
	}
	if cfg.Admin.IdleTimeout != 15*time.Minute {
		t.Errorf("Admin.IdleTimeout = %v, want 15m", cfg.Admin.IdleTimeout)
	}

	assertDefaultRetentionConfig(t, cfg)

	// Feed sync defaults.
	if cfg.FeedSync.Interval != 8*time.Hour {
		t.Errorf("FeedSync.Interval = %v, want 8h", cfg.FeedSync.Interval)
	}
	if cfg.FeedSync.OnStartup {
		t.Error("FeedSync.OnStartup = true, want false")
	}

	assertDefaultFeedEnablement(t, cfg)

	// Feed modes default to "self".
	if cfg.Feeds.OSVMode != FeedModeSelf {
		t.Errorf("Feeds.OSVMode = %q, want self", cfg.Feeds.OSVMode)
	}

	// DataDir default.
	wantDataDir := filepath.Join(os.TempDir(), "packmon-feeds")
	if cfg.Feeds.DataDir != wantDataDir {
		t.Errorf("Feeds.DataDir = %q, want %q", cfg.Feeds.DataDir, wantDataDir)
	}
}

func assertDefaultServerConfig(t *testing.T, cfg *Config) {
	t.Helper()
	// Server defaults.
	if cfg.Server.Port != 8080 {
		t.Errorf("Server.Port = %d, want 8080", cfg.Server.Port)
	}
	if cfg.Server.Mode != ModeProduction {
		t.Errorf("Server.Mode = %q, want %q", cfg.Server.Mode, ModeProduction)
	}
	if cfg.Server.ReadTimeout != 30*time.Second {
		t.Errorf("Server.ReadTimeout = %v, want 30s", cfg.Server.ReadTimeout)
	}
	if cfg.Server.WriteTimeout != 30*time.Second {
		t.Errorf("Server.WriteTimeout = %v, want 30s", cfg.Server.WriteTimeout)
	}
	if cfg.Server.ShutdownTimeout != 5*time.Second {
		t.Errorf("Server.ShutdownTimeout = %v, want 5s", cfg.Server.ShutdownTimeout)
	}
	if cfg.Server.StopGracePeriod != 0 {
		t.Errorf("Server.StopGracePeriod = %v, want unset", cfg.Server.StopGracePeriod)
	}
	if cfg.Server.BlockThreshold != "CRITICAL" {
		t.Errorf("Server.BlockThreshold = %q, want CRITICAL", cfg.Server.BlockThreshold)
	}
	if cfg.Server.RateLimitPerMinute != 60 {
		t.Errorf("Server.RateLimitPerMinute = %d, want 60", cfg.Server.RateLimitPerMinute)
	}
	if cfg.Server.RateLimitBurst != 60 {
		t.Errorf("Server.RateLimitBurst = %d, want 60", cfg.Server.RateLimitBurst)
	}
	if cfg.Server.ScanLogIdentityMode != ScanLogIdentityModeFull {
		t.Errorf("Server.ScanLogIdentityMode = %q, want %q", cfg.Server.ScanLogIdentityMode, ScanLogIdentityModeFull)
	}
}

func assertDefaultDBConfig(t *testing.T, cfg *Config) {
	t.Helper()
	// DB defaults.
	if cfg.DB.Host != "localhost" {
		t.Errorf("DB.Host = %q, want localhost", cfg.DB.Host)
	}
	if cfg.DB.Port != 5432 {
		t.Errorf("DB.Port = %d, want 5432", cfg.DB.Port)
	}
	if cfg.DB.Name != "packmon" {
		t.Errorf("DB.Name = %q, want packmon", cfg.DB.Name)
	}
	if cfg.DB.User != "packmon" {
		t.Errorf("DB.User = %q, want packmon", cfg.DB.User)
	}
	if cfg.DB.Password != "" {
		t.Errorf("DB.Password = %q, want empty", cfg.DB.Password)
	}
	// Production default SSL mode verifies both encryption and server identity.
	if cfg.DB.SSLMode != "verify-full" {
		t.Errorf("DB.SSLMode = %q, want verify-full", cfg.DB.SSLMode)
	}
	if cfg.DB.ConnectTimeout != 10*time.Second {
		t.Errorf("DB.ConnectTimeout = %v, want 10s", cfg.DB.ConnectTimeout)
	}
}

func assertDefaultRetentionConfig(t *testing.T, cfg *Config) {
	t.Helper()
	// Audit retention defaults.
	if cfg.Retention.ScanLog != 30*24*time.Hour {
		t.Errorf("Retention.ScanLog = %v, want 720h", cfg.Retention.ScanLog)
	}
	if cfg.Retention.AdminAuditLog != 30*24*time.Hour {
		t.Errorf("Retention.AdminAuditLog = %v, want 720h", cfg.Retention.AdminAuditLog)
	}
	if cfg.Retention.RefreshQueue != 30*24*time.Hour {
		t.Errorf("Retention.RefreshQueue = %v, want 720h", cfg.Retention.RefreshQueue)
	}
	if cfg.Retention.PackageCheckStatus != 90*24*time.Hour {
		t.Errorf("Retention.PackageCheckStatus = %v, want 2160h", cfg.Retention.PackageCheckStatus)
	}
	if cfg.Retention.Interval != 24*time.Hour {
		t.Errorf("Retention.Interval = %v, want 24h", cfg.Retention.Interval)
	}
}

func assertDefaultFeedEnablement(t *testing.T, cfg *Config) {
	t.Helper()
	// Feed enabled defaults.
	if !cfg.Feeds.OSVEnabled {
		t.Error("Feeds.OSVEnabled = false, want true")
	}
	if !cfg.Feeds.GHSAEnabled {
		t.Error("Feeds.GHSAEnabled = false, want true")
	}
	if !cfg.Feeds.OpenSSFEnabled {
		t.Error("Feeds.OpenSSFEnabled = false, want true")
	}
	if cfg.Feeds.VulnCheckEnabled {
		t.Error("Feeds.VulnCheckEnabled = true, want false")
	}
	if cfg.Feeds.SocketEnabled {
		t.Error("Feeds.SocketEnabled = true, want false (default)")
	}
	if !cfg.Feeds.CISAKEVEnabled {
		t.Error("Feeds.CISAKEVEnabled = false, want true")
	}
	if !cfg.Feeds.EPSSEnabled {
		t.Error("Feeds.EPSSEnabled = false, want true")
	}
	if !cfg.Feeds.EndOfLifeEnabled {
		t.Error("Feeds.EndOfLifeEnabled = false, want true")
	}
	if cfg.Feeds.EndOfLifeBaseURL != "https://endoflife.date/api/v1" {
		t.Errorf("Feeds.EndOfLifeBaseURL = %q, want default endoflife API URL", cfg.Feeds.EndOfLifeBaseURL)
	}
}

func TestLoadDelegatesToSectionLoadersSourceGuard(t *testing.T) {
	calls := functionCalls(t, "config.go", "Load")
	for _, want := range []string{
		"loadServerMode",
		"loadServerConfig",
		"loadDBConfig",
		"loadMetricsConfig",
		"loadLogConfig",
		"loadWebConfig",
		"loadAdminConfig",
		"loadRetentionConfig",
		"loadFeedSyncConfig",
		"loadFeedsConfig",
	} {
		if calls[want] == 0 {
			t.Fatalf("Load() should delegate to %s", want)
		}
	}
	for _, forbidden := range envParsingCalls() {
		if calls[forbidden] > 0 {
			t.Fatalf("Load() should not parse env directly via %s", forbidden)
		}
	}

	feedCalls := functionCalls(t, "config.go", "loadFeedsConfig")
	for _, want := range []string{
		"loadFeedEnabledConfig",
		"loadFeedModeConfig",
		"loadFeedProviderConfig",
	} {
		if feedCalls[want] == 0 {
			t.Fatalf("loadFeedsConfig() should delegate to %s", want)
		}
	}
	for _, forbidden := range envParsingCalls() {
		if feedCalls[forbidden] > 0 {
			t.Fatalf("loadFeedsConfig() should not parse env directly via %s", forbidden)
		}
	}
}

func functionCalls(t *testing.T, filename, funcName string) map[string]int {
	t.Helper()

	file, err := parser.ParseFile(token.NewFileSet(), filename, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", filename, err)
	}

	var body *ast.BlockStmt
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Name.Name == funcName {
			body = fn.Body
			break
		}
	}
	if body == nil {
		t.Fatalf("function %s not found in %s", funcName, filename)
	}

	calls := make(map[string]int)
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			calls[fn.Name]++
		case *ast.SelectorExpr:
			if ident, ok := fn.X.(*ast.Ident); ok {
				calls[ident.Name+"."+fn.Sel.Name]++
			}
			calls[fn.Sel.Name]++
		}
		return true
	})
	return calls
}

func envParsingCalls() []string {
	return []string{
		"os.Getenv",
		"envOrDefault",
		"envIntOrDefault",
		"envInt32OrDefault",
		"envPositiveIntOrDefault",
		"envPortOrDefault",
		"envListenPortOrDefault",
		"envPublicHostOrDefault",
		"envDurationOrDefault",
		"envNonNegativeDurationOrDefault",
		"envPositiveDurationOrDefault",
		"envBoolOrDefault",
		"envFeedModeOrDefault",
	}
}

func TestSubsystemLoadersPreserveDefaults(t *testing.T) {
	clearPackmonEnv(t)

	mode, err := loadServerMode()
	if err != nil {
		t.Fatalf("loadServerMode() error = %v", err)
	}
	if mode != ModeProduction {
		t.Fatalf("loadServerMode() = %q, want production", mode)
	}

	assertDefaultTLSAndServerSettings(t, mode)

	assertDefaultDBAndLogSettings(t, mode)

	assertDefaultMetricsWebAndAdminSettings(t)

	assertDefaultRetentionAndFeedSettings(t)
}

func assertDefaultTLSAndServerSettings(t *testing.T, mode ServerMode) {
	t.Helper()
	tlsCfg, err := loadTLSConfig()
	if err != nil {
		t.Fatalf("loadTLSConfig() error = %v", err)
	}
	if tlsCfg.MinVersion != "1.2" {
		t.Fatalf("TLS.MinVersion = %q, want 1.2", tlsCfg.MinVersion)
	}

	server, err := loadServerConfig(mode)
	if err != nil {
		t.Fatalf("loadServerConfig() error = %v", err)
	}
	if server.Port != 8080 || server.BlockThreshold != "CRITICAL" || server.TLS.MinVersion != "1.2" {
		t.Fatalf("server defaults = %#v, want port 8080, CRITICAL threshold, TLS 1.2", server)
	}
}

func assertDefaultDBAndLogSettings(t *testing.T, mode ServerMode) {
	t.Helper()
	db, err := loadDBConfig(mode)
	if err != nil {
		t.Fatalf("loadDBConfig() error = %v", err)
	}
	if db.Host != "localhost" || db.SSLMode != "verify-full" || db.ConnectTimeout != 10*time.Second {
		t.Fatalf("db defaults = %#v, want localhost, verify-full, 10s", db)
	}

	logCfg, err := loadLogConfig(mode)
	if err != nil {
		t.Fatalf("loadLogConfig() error = %v", err)
	}
	if logCfg.Level != "info" || logCfg.Format != "json" {
		t.Fatalf("log defaults = %#v, want info/json", logCfg)
	}
}

func assertDefaultMetricsWebAndAdminSettings(t *testing.T) {
	t.Helper()
	metrics, err := loadMetricsConfig()
	if err != nil {
		t.Fatalf("loadMetricsConfig() error = %v", err)
	}
	if metrics.Host != "127.0.0.1" || metrics.Port != 9090 {
		t.Fatalf("metrics defaults = %#v, want 127.0.0.1:9090", metrics)
	}

	web, err := loadWebConfig()
	if err != nil {
		t.Fatalf("loadWebConfig() error = %v", err)
	}
	if web.PrivacyURL != "/privacy" || web.LegalURL != "" {
		t.Fatalf("web defaults = %#v, want /privacy and empty legal URL", web)
	}

	admin, err := loadAdminConfig()
	if err != nil {
		t.Fatalf("loadAdminConfig() error = %v", err)
	}
	if admin.SessionTimeout != 8*time.Hour || admin.IdleTimeout != 15*time.Minute {
		t.Fatalf("admin defaults = %#v, want 8h session and 15m idle timeout", admin)
	}
	if admin.AdminAuditHMACKey != "" {
		t.Fatalf("admin audit HMAC key default = %q, want empty", admin.AdminAuditHMACKey)
	}
}

func assertDefaultRetentionAndFeedSettings(t *testing.T) {
	t.Helper()
	retention, err := loadRetentionConfig()
	if err != nil {
		t.Fatalf("loadRetentionConfig() error = %v", err)
	}
	if retention.ScanLog != 30*24*time.Hour || retention.AdminAuditLog != 30*24*time.Hour {
		t.Fatalf("retention metadata defaults = scan %s admin %s, want 720h/720h", retention.ScanLog, retention.AdminAuditLog)
	}
	if retention.PackageCheckStatus != 90*24*time.Hour || retention.Interval != 24*time.Hour {
		t.Fatalf("retention defaults = %#v, want package status 2160h and interval 24h", retention)
	}

	feedSync, err := loadFeedSyncConfig()
	if err != nil {
		t.Fatalf("loadFeedSyncConfig() error = %v", err)
	}
	if feedSync.Interval != 8*time.Hour || feedSync.OnStartup {
		t.Fatalf("feed sync defaults = %#v, want 8h and no startup sync", feedSync)
	}

	feeds, err := loadFeedsConfig()
	if err != nil {
		t.Fatalf("loadFeedsConfig() error = %v", err)
	}
	if !feeds.OSVEnabled || feeds.OSVMode != FeedModeSelf || feeds.OSVBaseURL != "https://osv-vulnerabilities.storage.googleapis.com" {
		t.Fatalf("OSV feed defaults = enabled %v mode %q url %q", feeds.OSVEnabled, feeds.OSVMode, feeds.OSVBaseURL)
	}
	if feeds.ReversingLabsBatchSize != 5 || feeds.ReversingLabsCacheRetention != 7*24*time.Hour {
		t.Fatalf("ReversingLabs defaults = batch %d retention %v, want 5 and 168h", feeds.ReversingLabsBatchSize, feeds.ReversingLabsCacheRetention)
	}
}

func TestLoadFeedsConfigReadsMovedFeedProviderVariable(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_NVD_API_URL", "https://mirror.example.test/nvd/v2")

	feeds, err := loadFeedsConfig()
	if err != nil {
		t.Fatalf("loadFeedsConfig() error = %v", err)
	}
	if feeds.NVDAPIURL != "https://mirror.example.test/nvd/v2" {
		t.Fatalf("NVDAPIURL = %q, want custom mirror URL", feeds.NVDAPIURL)
	}
}

func TestSubsystemLoadersPreserveValidationErrors(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
		call  func() error
		want  string
	}{
		{
			name:  "server mode",
			key:   "PACKMON_SERVER_MODE",
			value: "staging",
			call: func() error {
				_, err := loadServerMode()
				return err
			},
			want: "config: invalid PACKMON_SERVER_MODE (want production or development)",
		},
		{
			name:  "server port",
			key:   "PACKMON_SERVER_PORT",
			value: "not-a-number",
			call: func() error {
				_, err := loadServerConfig(ModeProduction)
				return err
			},
			want: "config: invalid PACKMON_SERVER_PORT (want integer)",
		},
		{
			name:  "db port",
			key:   "PACKMON_DB_PORT",
			value: "abc",
			call: func() error {
				_, err := loadDBConfig(ModeProduction)
				return err
			},
			want: "config: invalid PACKMON_DB_PORT (want integer)",
		},
		{
			name:  "metrics port",
			key:   "PACKMON_METRICS_PORT",
			value: "xyz",
			call: func() error {
				_, err := loadMetricsConfig()
				return err
			},
			want: "config: invalid PACKMON_METRICS_PORT (want integer)",
		},
		{
			name:  "log level",
			key:   "PACKMON_LOG_LEVEL",
			value: "verbose",
			call: func() error {
				_, err := loadLogConfig(ModeProduction)
				return err
			},
			want: "config: invalid PACKMON_LOG_LEVEL (want debug, info, warn, or error)",
		},
		{
			name:  "log format",
			key:   "PACKMON_LOG_FORMAT",
			value: "xml",
			call: func() error {
				_, err := loadLogConfig(ModeProduction)
				return err
			},
			want: "config: invalid PACKMON_LOG_FORMAT (want json or console)",
		},
		{
			name:  "tls min version",
			key:   "PACKMON_TLS_MIN_VERSION",
			value: "1.1",
			call: func() error {
				_, err := loadTLSConfig()
				return err
			},
			want: "config: invalid PACKMON_TLS_MIN_VERSION (want 1.2 or 1.3)",
		},
		{
			name:  "admin idle timeout",
			key:   "PACKMON_ADMIN_IDLE_TIMEOUT",
			value: "0s",
			call: func() error {
				_, err := loadAdminConfig()
				return err
			},
			want: "config: PACKMON_ADMIN_IDLE_TIMEOUT must be greater than zero",
		},
		{
			name:  "admin audit HMAC key",
			key:   "PACKMON_ADMIN_AUDIT_HMAC_KEY",
			value: "not-base64!",
			call: func() error {
				_, err := loadAdminConfig()
				return err
			},
			want: "config: PACKMON_ADMIN_AUDIT_HMAC_KEY must be base64-encoded 32 random bytes",
		},
		{
			name:  "retention duration",
			key:   "PACKMON_PACKAGE_CHECK_STATUS_RETENTION",
			value: "-1h",
			call: func() error {
				_, err := loadRetentionConfig()
				return err
			},
			want: "config: PACKMON_PACKAGE_CHECK_STATUS_RETENTION must be zero or greater",
		},
		{
			name:  "feed sync boolean",
			key:   "PACKMON_FEED_SYNC_ON_STARTUP",
			value: "maybe",
			call: func() error {
				_, err := loadFeedSyncConfig()
				return err
			},
			want: "config: invalid PACKMON_FEED_SYNC_ON_STARTUP (want true or false)",
		},
		{
			name:  "web notice URL",
			key:   "PACKMON_WEB_PRIVACY_URL",
			value: "//example.test/privacy",
			call: func() error {
				_, err := loadWebConfig()
				return err
			},
			want: "config: PACKMON_WEB_PRIVACY_URL must be a root-relative path or absolute http(s) URL",
		},
		{
			name:  "feed mode",
			key:   "PACKMON_FEED_GHSA_MODE",
			value: "externl",
			call: func() error {
				_, err := loadFeedsConfig()
				return err
			},
			want: "config: invalid PACKMON_FEED_GHSA_MODE (want self or external)",
		},
		{
			name:  "feed mirror URL",
			key:   "PACKMON_FEED_OSV_BASE_URL",
			value: "http://mirror.example/osv",
			call: func() error {
				_, err := loadFeedsConfig()
				return err
			},
			want: "config: PACKMON_FEED_OSV_BASE_URL must use https; http is allowed only for loopback test endpoints",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv(tc.key, tc.value)

			err := tc.call()
			if err == nil {
				t.Fatalf("%s loader error = nil, want %q", tc.name, tc.want)
			}
			if err.Error() != tc.want {
				t.Fatalf("%s loader error = %q, want %q", tc.name, err.Error(), tc.want)
			}
		})
	}
}

func TestLoadReadsAdminAuditHMACKey(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_ADMIN_AUDIT_HMAC_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Admin.AdminAuditHMACKey != "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" {
		t.Fatalf("Admin.AdminAuditHMACKey = %q, want configured key", cfg.Admin.AdminAuditHMACKey)
	}
}

func TestLoadAuditRetentionConfigFromEnv(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SCAN_LOG_RETENTION", "48h")
	t.Setenv("PACKMON_ADMIN_AUDIT_LOG_RETENTION", "72h")
	t.Setenv("PACKMON_REFRESH_QUEUE_RETENTION", "96h")
	t.Setenv("PACKMON_PACKAGE_CHECK_STATUS_RETENTION", "120h")
	t.Setenv("PACKMON_AUDIT_RETENTION_INTERVAL", "6h")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Retention.ScanLog != 48*time.Hour {
		t.Errorf("Retention.ScanLog = %v, want 48h", cfg.Retention.ScanLog)
	}
	if cfg.Retention.AdminAuditLog != 72*time.Hour {
		t.Errorf("Retention.AdminAuditLog = %v, want 72h", cfg.Retention.AdminAuditLog)
	}
	if cfg.Retention.RefreshQueue != 96*time.Hour {
		t.Errorf("Retention.RefreshQueue = %v, want 96h", cfg.Retention.RefreshQueue)
	}
	if cfg.Retention.PackageCheckStatus != 120*time.Hour {
		t.Errorf("Retention.PackageCheckStatus = %v, want 120h", cfg.Retention.PackageCheckStatus)
	}
	if cfg.Retention.Interval != 6*time.Hour {
		t.Errorf("Retention.Interval = %v, want 6h", cfg.Retention.Interval)
	}
}

func TestLoadScanLogIdentityModeFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want ScanLogIdentityMode
	}{
		{name: "full", raw: "full", want: ScanLogIdentityModeFull},
		{name: "minimal", raw: " minimal ", want: ScanLogIdentityModeMinimal},
		{name: "none", raw: "NONE", want: ScanLogIdentityModeNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv("PACKMON_SCAN_LOG_IDENTITY_MODE", tc.raw)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load returned error: %v", err)
			}
			if cfg.Server.ScanLogIdentityMode != tc.want {
				t.Fatalf("Server.ScanLogIdentityMode = %q, want %q", cfg.Server.ScanLogIdentityMode, tc.want)
			}
		})
	}
}

func TestLoadRejectsInvalidScanLogIdentityMode(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SCAN_LOG_IDENTITY_MODE", "employee")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want scan-log identity mode rejection")
	}
	want := "config: invalid PACKMON_SCAN_LOG_IDENTITY_MODE (want full, minimal, or none)"
	if err.Error() != want {
		t.Fatalf("Load() error = %q, want %q", err.Error(), want)
	}
}

func TestLoadDBConnectTimeoutFromEnv(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_DB_CONNECT_TIMEOUT", "7s")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.DB.ConnectTimeout != 7*time.Second {
		t.Fatalf("DB.ConnectTimeout = %v, want 7s", cfg.DB.ConnectTimeout)
	}
}

func TestLoadValidatesDBPoolConnectionBounds(t *testing.T) {
	for _, tc := range []struct {
		name string
		max  string
		min  string
		want string
	}{
		{
			name: "negative max",
			max:  "-1",
			want: "config: PACKMON_DB_MAX_CONNS must be zero or greater",
		},
		{
			name: "negative min",
			min:  "-1",
			want: "config: PACKMON_DB_MIN_CONNS must be zero or greater",
		},
		{
			name: "min greater than max",
			max:  "2",
			min:  "3",
			want: "config: PACKMON_DB_MIN_CONNS cannot exceed PACKMON_DB_MAX_CONNS when both are greater than zero",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearPackmonEnv(t)
			if tc.max != "" {
				t.Setenv("PACKMON_DB_MAX_CONNS", tc.max)
			}
			if tc.min != "" {
				t.Setenv("PACKMON_DB_MIN_CONNS", tc.min)
			}

			_, err := Load()
			if err == nil {
				t.Fatalf("Load() error = nil, want %q", tc.want)
			}
			if err.Error() != tc.want {
				t.Fatalf("Load() error = %q, want %q", err.Error(), tc.want)
			}
		})
	}
}

func TestLoadAllowsZeroDBPoolConnectionBounds(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_DB_MAX_CONNS", "0")
	t.Setenv("PACKMON_DB_MIN_CONNS", "0")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v, want zero pool bounds accepted", err)
	}
	if cfg.DB.MaxConns != 0 || cfg.DB.MinConns != 0 {
		t.Fatalf("DB pool bounds = max %d min %d, want both zero", cfg.DB.MaxConns, cfg.DB.MinConns)
	}
}

func TestLoadRejectsNegativeAuditRetention(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SCAN_LOG_RETENTION", "-1h")

	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PACKMON_SCAN_LOG_RETENTION must be zero or greater") {
		t.Fatalf("Load() error = %v, want negative retention rejection", err)
	}

	clearPackmonEnv(t)
	t.Setenv("PACKMON_REFRESH_QUEUE_RETENTION", "-1h")

	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PACKMON_REFRESH_QUEUE_RETENTION must be zero or greater") {
		t.Fatalf("Load() error = %v, want refresh queue retention rejection", err)
	}

	clearPackmonEnv(t)
	t.Setenv("PACKMON_PACKAGE_CHECK_STATUS_RETENTION", "-1h")

	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PACKMON_PACKAGE_CHECK_STATUS_RETENTION must be zero or greater") {
		t.Fatalf("Load() error = %v, want package check status retention rejection", err)
	}
}

func TestLoadWithDevelopmentModeSetsDevDefaults(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_MODE", "development")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Server.Mode != ModeDevelopment {
		t.Errorf("Server.Mode = %q, want development", cfg.Server.Mode)
	}

	// Development mode changes SSL default.
	if cfg.DB.SSLMode != "disable" {
		t.Errorf("DB.SSLMode = %q, want disable (dev mode)", cfg.DB.SSLMode)
	}

	// Development mode changes log level default.
	if cfg.Log.Level != "debug" {
		t.Errorf("Log.Level = %q, want debug (dev mode)", cfg.Log.Level)
	}

	if !cfg.IsDevelopment() {
		t.Error("IsDevelopment() = false, want true")
	}
}

func TestLoadProductionDBSSLModeDefaultsToVerifyFull(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_MODE", "production")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.DB.SSLMode != "verify-full" {
		t.Fatalf("DB.SSLMode = %q, want verify-full", cfg.DB.SSLMode)
	}
	if got := cfg.DB.DSN(); !strings.Contains(got, "sslmode=verify-full") {
		t.Fatalf("DB.DSN() = %q, want sslmode=verify-full", got)
	}
}

func TestLoadExplicitDBSSLModeOverridesProductionDefault(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_MODE", "production")
	t.Setenv("PACKMON_DB_SSLMODE", "require")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.DB.SSLMode != "require" {
		t.Fatalf("DB.SSLMode = %q, want explicit require override", cfg.DB.SSLMode)
	}
}

func TestLoadRejectsProductionDBSSLModeDisableForRemoteHost(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_MODE", "production")
	t.Setenv("PACKMON_DB_HOST", "db.example.com")
	t.Setenv("PACKMON_DB_SSLMODE", "disable")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want remote production sslmode disable rejection")
	}
	want := "PACKMON_DB_SSLMODE=disable is only allowed for the bundled local database"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("Load() error = %q, want %q", err.Error(), want)
	}
}

func TestLoadAllowsProductionDBSSLModeDisableForLocalComposeHost(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_MODE", "production")
	t.Setenv("PACKMON_DB_HOST", "postgres")
	t.Setenv("PACKMON_DB_SSLMODE", "disable")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.DB.SSLMode != "disable" || cfg.DB.Host != "postgres" {
		t.Fatalf("DB config = %#v, want local compose host with disable sslmode", cfg.DB)
	}
}

func TestLoadRejectsInvalidDBSSLMode(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_MODE", "production")
	t.Setenv("PACKMON_DB_SSLMODE", "plain")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want invalid sslmode rejection")
	}
	want := "config: invalid PACKMON_DB_SSLMODE"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("Load() error = %q, want %q", err.Error(), want)
	}
}

func TestLoadWithInvalidServerModeReturnsError(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_MODE", "staging")

	_, err := Load()
	if err == nil {
		t.Fatal("Load with invalid PACKMON_SERVER_MODE should return error")
	}
}

func TestLoadWithCustomServerPort(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_PORT", "9999")
	t.Setenv("PACKMON_TRUSTED_PROXIES", "10.0.0.0/8, 192.168.10.10")
	t.Setenv("PACKMON_BLOCK_THRESHOLD", "HIGH")
	t.Setenv("PACKMON_RATE_LIMIT_PER_MINUTE", "120")
	t.Setenv("PACKMON_RATE_LIMIT_BURST", "25")
	t.Setenv("PACKMON_SERVER_PUBLIC_HOST", "packmon.example.test:8443")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Server.Port != 9999 {
		t.Errorf("Server.Port = %d, want 9999", cfg.Server.Port)
	}
	if got := cfg.Server.TrustedProxies; len(got) != 2 || got[0] != "10.0.0.0/8" || got[1] != "192.168.10.10" {
		t.Errorf("Server.TrustedProxies = %#v, want configured proxy list", got)
	}
	if cfg.Server.BlockThreshold != "HIGH" {
		t.Errorf("Server.BlockThreshold = %q, want HIGH", cfg.Server.BlockThreshold)
	}
	if cfg.Server.RateLimitPerMinute != 120 {
		t.Errorf("Server.RateLimitPerMinute = %d, want 120", cfg.Server.RateLimitPerMinute)
	}
	if cfg.Server.RateLimitBurst != 25 {
		t.Errorf("Server.RateLimitBurst = %d, want 25", cfg.Server.RateLimitBurst)
	}
	if cfg.Server.PublicHost != "packmon.example.test:8443" {
		t.Errorf("Server.PublicHost = %q, want packmon.example.test:8443", cfg.Server.PublicHost)
	}
}

func TestLoadRejectsInvalidPublicHostForms(t *testing.T) {
	tests := []string{
		"https://packmon.example.test",
		"packmon.example.test/base",
		"user@example.test",
		"packmon.example.test:0",
		"packmon.example.test:70000",
		"packmon.internal#fragment",
		"packmon.internal?next=/admin",
	}
	for _, raw := range tests {
		t.Run(raw, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv("PACKMON_SERVER_PUBLIC_HOST", raw)

			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), "config: invalid PACKMON_SERVER_PUBLIC_HOST") {
				t.Fatalf("Load() error = %v, want invalid public host rejection", err)
			}
		})
	}
}

func TestLoadWebNoticeURLsFromEnv(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_WEB_PRIVACY_URL", "https://privacy.example.test/packmon")
	t.Setenv("PACKMON_WEB_LEGAL_URL", "/legal-notice")
	t.Setenv("PACKMON_WEB_TERMS_URL", "/terms")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Web.PrivacyURL != "https://privacy.example.test/packmon" {
		t.Fatalf("Web.PrivacyURL = %q", cfg.Web.PrivacyURL)
	}
	if cfg.Web.LegalURL != "/legal-notice" {
		t.Fatalf("Web.LegalURL = %q", cfg.Web.LegalURL)
	}
	if cfg.Web.TermsURL != "/terms" {
		t.Fatalf("Web.TermsURL = %q", cfg.Web.TermsURL)
	}
}

func TestLoadRejectsUnsafeWebNoticeURLs(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  string
		val  string
	}{
		{name: "privacy javascript", key: "PACKMON_WEB_PRIVACY_URL", val: "javascript:alert(1)"},
		{name: "privacy protocol-relative", key: "PACKMON_WEB_PRIVACY_URL", val: "//example.test/privacy"},
		{name: "legal ftp", key: "PACKMON_WEB_LEGAL_URL", val: "ftp://example.test/legal"},
		{name: "legal relative", key: "PACKMON_WEB_LEGAL_URL", val: "legal"},
		{name: "terms javascript", key: "PACKMON_WEB_TERMS_URL", val: "javascript:alert(1)"},
		{name: "terms relative", key: "PACKMON_WEB_TERMS_URL", val: "terms"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv(tc.key, tc.val)

			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("Load() error = %v, want %s validation error", err, tc.key)
			}
		})
	}
}

func TestLoadWithInvalidPortReturnsError(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_PORT", "not-a-number")

	_, err := Load()
	if err == nil {
		t.Fatal("Load with invalid PACKMON_SERVER_PORT should return error")
	}
}

func TestLoadWithInvalidDBPortReturnsError(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_DB_PORT", "abc")

	_, err := Load()
	if err == nil {
		t.Fatal("Load with invalid PACKMON_DB_PORT should return error")
	}
}

func TestLoadWithDBPoolSizeOverflowReturnsError(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_DB_MAX_CONNS", "2147483648")

	_, err := Load()
	if err == nil {
		t.Fatal("Load with overflowing PACKMON_DB_MAX_CONNS should return error")
	}
}

func TestLoadWithInvalidDurationReturnsError(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_READ_TIMEOUT", "not-a-duration")

	_, err := Load()
	if err == nil {
		t.Fatal("Load with invalid duration should return error")
	}
}

func TestLoadReadsDBVars(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_DB_HOST", "db.internal")
	t.Setenv("PACKMON_DB_PORT", "15432")
	t.Setenv("PACKMON_DB_NAME", "mydb")
	t.Setenv("PACKMON_DB_USER", "myuser")
	t.Setenv("PACKMON_DB_PASSWORD", "s3cret")
	t.Setenv("PACKMON_DB_SSLMODE", "verify-full")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.DB.Host != "db.internal" {
		t.Errorf("DB.Host = %q, want db.internal", cfg.DB.Host)
	}
	if cfg.DB.Port != 15432 {
		t.Errorf("DB.Port = %d, want 15432", cfg.DB.Port)
	}
	if cfg.DB.Name != "mydb" {
		t.Errorf("DB.Name = %q, want mydb", cfg.DB.Name)
	}
	if cfg.DB.User != "myuser" {
		t.Errorf("DB.User = %q, want myuser", cfg.DB.User)
	}
	if cfg.DB.Password != "s3cret" {
		t.Errorf("DB.Password = %q, want s3cret", cfg.DB.Password)
	}
	if cfg.DB.SSLMode != "verify-full" {
		t.Errorf("DB.SSLMode = %q, want verify-full", cfg.DB.SSLMode)
	}

	// Verify DSN composition.
	wantDSN := "postgres://myuser:s3cret@db.internal:15432/mydb?sslmode=verify-full" // #nosec G101 -- test fixture, not a real credential
	if cfg.DB.DSN() != wantDSN {
		t.Errorf("DB.DSN() = %q, want %q", cfg.DB.DSN(), wantDSN)
	}
}

func TestDBConfigDSNEscapesCredentials(t *testing.T) {
	const (
		wantUser     = "user:name@example"
		wantPassword = `pa:ss/word@secret?x=1&y=2` // #nosec G101 -- fake password fixture verifies DSN escaping.
	)

	dsn := DBConfig{
		Host:     "db.internal",
		Port:     15432,
		Name:     "mydb",
		User:     wantUser,
		Password: wantPassword,
		SSLMode:  "verify-full",
	}.DSN()

	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("url.Parse(%q) error = %v", dsn, err)
	}
	if got := parsed.User.Username(); got != wantUser {
		t.Fatalf("DSN username = %q, want %q; dsn=%q", got, wantUser, dsn)
	}
	gotPassword, ok := parsed.User.Password()
	if !ok {
		t.Fatalf("DSN did not contain a password; dsn=%q", dsn)
	}
	if gotPassword != wantPassword {
		t.Fatalf("DSN password = %q, want %q; dsn=%q", gotPassword, wantPassword, dsn)
	}
	if parsed.Host != "db.internal:15432" {
		t.Fatalf("DSN host = %q, want db.internal:15432; dsn=%q", parsed.Host, dsn)
	}
	if parsed.Query().Get("sslmode") != "verify-full" {
		t.Fatalf("DSN sslmode = %q, want verify-full; dsn=%q", parsed.Query().Get("sslmode"), dsn)
	}
}

func TestPortEnvValuesMustBeValidTCPPorts(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
		call  func() error
		want  string
	}{
		{
			name:  "server negative",
			key:   "PACKMON_SERVER_PORT",
			value: "-1",
			call: func() error {
				_, err := loadServerConfig(ModeDevelopment)
				return err
			},
			want: "config: PACKMON_SERVER_PORT must be between 0 and 65535",
		},
		{
			name:  "metrics above max",
			key:   "PACKMON_METRICS_PORT",
			value: "65536",
			call: func() error {
				_, err := loadMetricsConfig()
				return err
			},
			want: "config: PACKMON_METRICS_PORT must be between 0 and 65535",
		},
		{
			name:  "db above max",
			key:   "PACKMON_DB_PORT",
			value: "70000",
			call: func() error {
				_, err := loadDBConfig(ModeDevelopment)
				return err
			},
			want: "config: PACKMON_DB_PORT must be between 1 and 65535",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv(tc.key, tc.value)

			err := tc.call()
			if err == nil {
				t.Fatalf("%s=%s error = nil, want port range validation", tc.key, tc.value)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want %q", err.Error(), tc.want)
			}
		})
	}
}

func TestLoadAcceptsEphemeralListenerPorts(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_MODE", "development")
	t.Setenv("PACKMON_SERVER_PORT", "0")
	t.Setenv("PACKMON_METRICS_PORT", "0")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() with listener port 0 error = %v", err)
	}
	if cfg.Server.Port != 0 {
		t.Fatalf("Server.Port = %d, want 0", cfg.Server.Port)
	}
	if cfg.Metrics.Port != 0 {
		t.Fatalf("Metrics.Port = %d, want 0", cfg.Metrics.Port)
	}
}

func TestLoadAcceptsValidTCPPortOverrides(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_MODE", "development")
	t.Setenv("PACKMON_SERVER_PORT", "8443")
	t.Setenv("PACKMON_METRICS_PORT", "9443")
	t.Setenv("PACKMON_DB_PORT", "15432")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Port != 8443 || cfg.Metrics.Port != 9443 || cfg.DB.Port != 15432 {
		t.Fatalf("ports = server %d metrics %d db %d, want 8443/9443/15432", cfg.Server.Port, cfg.Metrics.Port, cfg.DB.Port)
	}
}

func TestLoadConfigErrorsDoNotIncludeRawEnvValues(t *testing.T) {
	tests := []struct {
		name      string
		key       string
		value     string
		setup     func(*testing.T)
		wantLabel string
	}{
		{
			name:      "server mode",
			key:       "PACKMON_SERVER_MODE",
			value:     "production-secret",
			wantLabel: "PACKMON_SERVER_MODE",
		},
		{
			name:      "integer",
			key:       "PACKMON_DB_PORT",
			value:     "5432-secret",
			wantLabel: "PACKMON_DB_PORT",
		},
		{
			name:      "duration",
			key:       "PACKMON_SERVER_READ_TIMEOUT",
			value:     "duration-secret",
			wantLabel: "PACKMON_SERVER_READ_TIMEOUT",
		},
		{
			name:      "boolean",
			key:       "PACKMON_FEED_SYNC_ON_STARTUP",
			value:     "boolean-secret",
			wantLabel: "PACKMON_FEED_SYNC_ON_STARTUP",
		},
		{
			name:      "feed mode",
			key:       "PACKMON_FEED_GHSA_MODE",
			value:     "feed-mode-secret",
			wantLabel: "PACKMON_FEED_GHSA_MODE",
		},
		{
			name:      "tls min version",
			key:       "PACKMON_TLS_MIN_VERSION",
			value:     "tls-secret",
			wantLabel: "PACKMON_TLS_MIN_VERSION",
		},
		{
			name:      "local http bind mode",
			key:       "PACKMON_INSECURE_LOCAL_HTTP_BIND_MODE",
			value:     "bind-secret",
			wantLabel: "PACKMON_INSECURE_LOCAL_HTTP_BIND_MODE",
		},
		{
			name:      "block threshold",
			key:       "PACKMON_BLOCK_THRESHOLD",
			value:     "threshold-secret",
			wantLabel: "PACKMON_BLOCK_THRESHOLD",
		},
		{
			name:  "reversinglabs base url",
			key:   "PACKMON_REVERSINGLABS_API_BASE_URL",
			value: "base-url-secret",
			setup: func(t *testing.T) {
				t.Setenv("PACKMON_REVERSINGLABS_API_KEY", "configured")
			},
			wantLabel: "PACKMON_REVERSINGLABS_API_BASE_URL",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearPackmonEnv(t)
			if tc.setup != nil {
				tc.setup(t)
			}
			t.Setenv(tc.key, tc.value)

			_, err := Load()
			if err == nil {
				t.Fatal("Load() error = nil, want validation error")
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.wantLabel) {
				t.Fatalf("Load() error = %q, want key label %q", msg, tc.wantLabel)
			}
			if strings.Contains(msg, tc.value) {
				t.Fatalf("Load() error leaked raw environment value %q: %q", tc.value, msg)
			}
		})
	}
}

func TestLoadReadsFeedEnabledFlags(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_OSV_ENABLED", "false")
	t.Setenv("PACKMON_FEED_GHSA_ENABLED", "false")
	t.Setenv("PACKMON_FEED_OPENSSF_ENABLED", "false")
	t.Setenv("PACKMON_FEED_VULNCHECK_ENABLED", "false")
	t.Setenv("PACKMON_FEED_SOCKET_ENABLED", "true")
	t.Setenv("PACKMON_FEED_CISAKEV_ENABLED", "false")
	t.Setenv("PACKMON_FEED_EPSS_ENABLED", "false")
	t.Setenv("PACKMON_FEED_ENDOFLIFE_ENABLED", "false")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Feeds.OSVEnabled {
		t.Error("Feeds.OSVEnabled = true, want false")
	}
	if cfg.Feeds.GHSAEnabled {
		t.Error("Feeds.GHSAEnabled = true, want false")
	}
	if cfg.Feeds.OpenSSFEnabled {
		t.Error("Feeds.OpenSSFEnabled = true, want false")
	}
	if cfg.Feeds.VulnCheckEnabled {
		t.Error("Feeds.VulnCheckEnabled = true, want false")
	}
	if !cfg.Feeds.SocketEnabled {
		t.Error("Feeds.SocketEnabled = false, want true")
	}
	if cfg.Feeds.CISAKEVEnabled {
		t.Error("Feeds.CISAKEVEnabled = true, want false")
	}
	if cfg.Feeds.EPSSEnabled {
		t.Error("Feeds.EPSSEnabled = true, want false")
	}
	if cfg.Feeds.EndOfLifeEnabled {
		t.Error("Feeds.EndOfLifeEnabled = true, want false")
	}
}

func TestEndOfLifeEnv(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_ENDOFLIFE_ENABLED", "true")
	t.Setenv("PACKMON_FEED_ENDOFLIFE_MODE", "self")
	t.Setenv("PACKMON_ENDOFLIFE_API_BASE_URL", "https://eol.example/api/v1")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.Feeds.EndOfLifeEnabled {
		t.Fatal("EndOfLifeEnabled = false, want true")
	}
	if cfg.Feeds.EndOfLifeMode != FeedModeSelf {
		t.Fatalf("EndOfLifeMode = %q, want self", cfg.Feeds.EndOfLifeMode)
	}
	if cfg.Feeds.EndOfLifeBaseURL != "https://eol.example/api/v1" {
		t.Fatalf("EndOfLifeBaseURL = %q", cfg.Feeds.EndOfLifeBaseURL)
	}
}

func TestFeedMirrorURLEnv(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_OSV_BASE_URL", "https://mirror.example/osv")
	t.Setenv("PACKMON_FEED_GHSA_REPO_URL", "https://mirror.example/github/advisory-database.git")
	t.Setenv("PACKMON_FEED_OPENSSF_REPO_URL", "https://mirror.example/ossf/malicious-packages.git")
	t.Setenv("PACKMON_FEED_CISAKEV_CATALOG_URL", "https://mirror.example/cisa/kev.json")
	t.Setenv("PACKMON_FEED_EPSS_SCORES_URL", "https://mirror.example/epss/current.csv.gz")
	t.Setenv("PACKMON_FEED_NVD_API_URL", "https://mirror.example/nvd/rest/json/cves/2.0")
	t.Setenv("PACKMON_VULNCHECK_API_BASE_URL", "https://mirror.example/vulncheck")
	t.Setenv("PACKMON_SOCKET_API_BASE_URL", "https://mirror.example/socket/api/v1")
	t.Setenv("PACKMON_SOCKET_EXCLUDED_NAMESPACES", "npm/@internal/,maven/com.acme:")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Feeds.OSVBaseURL != "https://mirror.example/osv" {
		t.Fatalf("OSVBaseURL = %q", cfg.Feeds.OSVBaseURL)
	}
	if cfg.Feeds.GHSARepoURL != "https://mirror.example/github/advisory-database.git" {
		t.Fatalf("GHSARepoURL = %q", cfg.Feeds.GHSARepoURL)
	}
	if cfg.Feeds.OpenSSFRepoURL != "https://mirror.example/ossf/malicious-packages.git" {
		t.Fatalf("OpenSSFRepoURL = %q", cfg.Feeds.OpenSSFRepoURL)
	}
	if cfg.Feeds.CISAKEVCatalogURL != "https://mirror.example/cisa/kev.json" {
		t.Fatalf("CISAKEVCatalogURL = %q", cfg.Feeds.CISAKEVCatalogURL)
	}
	if cfg.Feeds.EPSSScoresURL != "https://mirror.example/epss/current.csv.gz" {
		t.Fatalf("EPSSScoresURL = %q", cfg.Feeds.EPSSScoresURL)
	}
	if cfg.Feeds.NVDAPIURL != "https://mirror.example/nvd/rest/json/cves/2.0" {
		t.Fatalf("NVDAPIURL = %q", cfg.Feeds.NVDAPIURL)
	}
	if cfg.Feeds.VulnCheckBaseURL != "https://mirror.example/vulncheck" {
		t.Fatalf("VulnCheckBaseURL = %q", cfg.Feeds.VulnCheckBaseURL)
	}
	if cfg.Feeds.SocketBaseURL != "https://mirror.example/socket/api/v1" {
		t.Fatalf("SocketBaseURL = %q", cfg.Feeds.SocketBaseURL)
	}
	if got := strings.Join(cfg.Feeds.SocketExcludedNamespaces, ","); got != "npm/@internal/,maven/com.acme:" {
		t.Fatalf("SocketExcludedNamespaces = %q", got)
	}
}

func TestFeedMirrorURLRejectsNonHTTPS(t *testing.T) {
	tests := []struct {
		env   string
		value string
	}{
		{"PACKMON_FEED_OSV_BASE_URL", "http://mirror.example/osv"},
		{"PACKMON_FEED_GHSA_REPO_URL", "http://mirror.example/advisory-database.git"},
		{"PACKMON_FEED_OPENSSF_REPO_URL", "http://mirror.example/malicious-packages.git"},
		{"PACKMON_FEED_CISAKEV_CATALOG_URL", "http://mirror.example/kev.json"},
		{"PACKMON_FEED_EPSS_SCORES_URL", "http://mirror.example/epss.csv.gz"},
		{"PACKMON_FEED_NVD_API_URL", "http://mirror.example/cves/2.0"},
		{"PACKMON_VULNCHECK_API_BASE_URL", "http://mirror.example/vulncheck"},
		{"PACKMON_SOCKET_API_BASE_URL", "http://mirror.example/socket/api/v1"},
	}
	for _, tt := range tests {
		t.Run(tt.env, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv(tt.env, tt.value)

			if _, err := Load(); err == nil {
				t.Fatalf("Load() error = nil, want error for %s", tt.env)
			} else if !strings.Contains(err.Error(), tt.env) || !strings.Contains(err.Error(), "https") {
				t.Fatalf("Load() error = %v, want explicit HTTPS error for %s", err, tt.env)
			}
		})
	}
}

func TestEndOfLifeRejectsNonHTTPSBaseURL(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_ENDOFLIFE_API_BASE_URL", "http://downloads.example.test/api/v1")

	if _, err := Load(); err == nil {
		t.Fatal("Load() error = nil, want error for non-HTTPS endoflife base URL")
	} else if !strings.Contains(err.Error(), "PACKMON_ENDOFLIFE_API_BASE_URL") || !strings.Contains(err.Error(), "https") {
		t.Fatalf("Load() error = %v, want explicit HTTPS base URL error", err)
	}
}

func TestEndOfLifeAllowsLoopbackHTTPBaseURL(t *testing.T) {
	for _, baseURL := range []string{
		"http://127.0.0.1:8080/api/v1",
		"http://localhost:8080/api/v1",
		"http://[::1]:8080/api/v1",
	} {
		t.Run(baseURL, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv("PACKMON_ENDOFLIFE_API_BASE_URL", baseURL)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() error = %v, want loopback HTTP allowed", err)
			}
			if cfg.Feeds.EndOfLifeBaseURL != baseURL {
				t.Fatalf("EndOfLifeBaseURL = %q, want %q", cfg.Feeds.EndOfLifeBaseURL, baseURL)
			}
		})
	}
}

func TestReversingLabsDefaults(t *testing.T) {
	clearPackmonEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Feeds.ReversingLabsEnabled {
		t.Fatal("ReversingLabs should be disabled by default")
	}
	if cfg.Feeds.ReversingLabsMode != FeedModeSelf {
		t.Fatalf("ReversingLabsMode = %q, want self", cfg.Feeds.ReversingLabsMode)
	}
	if cfg.Feeds.ReversingLabsLookupTTL != 24*time.Hour {
		t.Fatalf("ReversingLabsLookupTTL = %v, want 24h", cfg.Feeds.ReversingLabsLookupTTL)
	}
	if cfg.Feeds.ReversingLabsBatchSize != 5 {
		t.Fatalf("ReversingLabsBatchSize = %d, want 5", cfg.Feeds.ReversingLabsBatchSize)
	}
}

func TestReversingLabsEnv(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_REVERSINGLABS_ENABLED", "true")
	t.Setenv("PACKMON_FEED_REVERSINGLABS_MODE", "self")
	t.Setenv("PACKMON_REVERSINGLABS_API_KEY", "rl-token")
	t.Setenv("PACKMON_REVERSINGLABS_API_BASE_URL", "https://example.test/community")
	t.Setenv("PACKMON_REVERSINGLABS_LOOKUP_TTL", "12h")
	t.Setenv("PACKMON_REVERSINGLABS_BATCH_SIZE", "3")
	t.Setenv("PACKMON_REVERSINGLABS_MAX_SCHEDULE_PER_CHECK", "17")
	t.Setenv("PACKMON_REVERSINGLABS_CACHE_RETENTION", "48h")
	t.Setenv("PACKMON_REVERSINGLABS_EXCLUDED_NAMESPACES", "npm/@school/,maven/edu.school:")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.Feeds.ReversingLabsEnabled {
		t.Fatal("ReversingLabsEnabled = false, want true")
	}
	if cfg.Feeds.ReversingLabsMode != FeedModeSelf {
		t.Fatalf("ReversingLabsMode = %q, want self", cfg.Feeds.ReversingLabsMode)
	}
	if cfg.Feeds.ReversingLabsAPIKey != "rl-token" {
		t.Fatalf("ReversingLabsAPIKey = %q, want rl-token", cfg.Feeds.ReversingLabsAPIKey)
	}
	if cfg.Feeds.ReversingLabsBaseURL != "https://example.test/community" {
		t.Fatalf("ReversingLabsBaseURL = %q", cfg.Feeds.ReversingLabsBaseURL)
	}
	if cfg.Feeds.ReversingLabsLookupTTL != 12*time.Hour {
		t.Fatalf("ReversingLabsLookupTTL = %v, want 12h", cfg.Feeds.ReversingLabsLookupTTL)
	}
	if cfg.Feeds.ReversingLabsBatchSize != 3 {
		t.Fatalf("ReversingLabsBatchSize = %d, want 3", cfg.Feeds.ReversingLabsBatchSize)
	}
	if cfg.Feeds.ReversingLabsMaxSchedulePerCheck != 17 {
		t.Fatalf("ReversingLabsMaxSchedulePerCheck = %d, want 17", cfg.Feeds.ReversingLabsMaxSchedulePerCheck)
	}
	if cfg.Feeds.ReversingLabsCacheRetention != 48*time.Hour {
		t.Fatalf("ReversingLabsCacheRetention = %v, want 48h", cfg.Feeds.ReversingLabsCacheRetention)
	}
	if got := strings.Join(cfg.Feeds.ReversingLabsExcludedNamespaces, ","); got != "npm/@school/,maven/edu.school:" {
		t.Fatalf("ReversingLabsExcludedNamespaces = %q", got)
	}
}

func TestReversingLabsRejectsNegativeCacheRetention(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_REVERSINGLABS_CACHE_RETENTION", "-1h")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want negative ReversingLabs cache retention rejection")
	}
	if !strings.Contains(err.Error(), "PACKMON_REVERSINGLABS_CACHE_RETENTION must be zero or greater") {
		t.Fatalf("Load() error = %v, want ReversingLabs cache retention rejection", err)
	}
}

func TestReversingLabsRejectsExternalMode(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_REVERSINGLABS_ENABLED", "true")
	t.Setenv("PACKMON_FEED_REVERSINGLABS_MODE", "external")

	if _, err := Load(); err == nil {
		t.Fatal("Load() error = nil, want error for ReversingLabs external mode")
	}
}

func TestNVDRejectsExternalMode(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_NVD_ENABLED", "true")
	t.Setenv("PACKMON_FEED_NVD_MODE", "external")

	if _, err := Load(); err == nil {
		t.Fatal("Load() error = nil, want error for NVD external mode")
	} else if !strings.Contains(err.Error(), "PACKMON_FEED_NVD_MODE") || !strings.Contains(err.Error(), "external") {
		t.Fatalf("Load() error = %v, want explicit NVD external-mode error", err)
	}
}

func TestReversingLabsRejectsNonHTTPSBaseURLWithToken(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_REVERSINGLABS_API_KEY", "rl-token")
	t.Setenv("PACKMON_REVERSINGLABS_API_BASE_URL", "http://downloads.example.test/community")

	if _, err := Load(); err == nil {
		t.Fatal("Load() error = nil, want error for non-HTTPS ReversingLabs base URL with token")
	} else if !strings.Contains(err.Error(), "PACKMON_REVERSINGLABS_API_BASE_URL") || !strings.Contains(err.Error(), "https") {
		t.Fatalf("Load() error = %v, want explicit HTTPS base URL error", err)
	}
}

func TestReversingLabsAllowsLoopbackHTTPBaseURLWithToken(t *testing.T) {
	for _, baseURL := range []string{
		"http://127.0.0.1:8080/community",
		"http://localhost:8080/community",
		"http://[::1]:8080/community",
	} {
		t.Run(baseURL, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv("PACKMON_REVERSINGLABS_API_KEY", "rl-token")
			t.Setenv("PACKMON_REVERSINGLABS_API_BASE_URL", baseURL)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() error = %v, want loopback HTTP allowed", err)
			}
			if cfg.Feeds.ReversingLabsBaseURL != baseURL {
				t.Fatalf("ReversingLabsBaseURL = %q, want %q", cfg.Feeds.ReversingLabsBaseURL, baseURL)
			}
		})
	}
}

func TestReversingLabsBatchSizeCappedAtFive(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_REVERSINGLABS_BATCH_SIZE", "25")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Feeds.ReversingLabsBatchSize != 5 {
		t.Fatalf("ReversingLabsBatchSize = %d, want 5 (capped)", cfg.Feeds.ReversingLabsBatchSize)
	}
}

func TestLoadReadsAPIKeys(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_VULNCHECK_API_KEY", "vc-key-123")
	t.Setenv("PACKMON_SOCKET_API_KEY", "sock-key-456")
	t.Setenv("PACKMON_FEED_IMPORT_SECRET", "import-secret")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Feeds.VulnCheckAPIKey != "vc-key-123" {
		t.Errorf("Feeds.VulnCheckAPIKey = %q, want vc-key-123", cfg.Feeds.VulnCheckAPIKey)
	}
	if cfg.Feeds.SocketAPIKey != "sock-key-456" {
		t.Errorf("Feeds.SocketAPIKey = %q, want sock-key-456", cfg.Feeds.SocketAPIKey)
	}
	if cfg.Feeds.FeedImportSecret != "import-secret" {
		t.Errorf("Feeds.FeedImportSecret = %q, want import-secret", cfg.Feeds.FeedImportSecret)
	}
}

func TestLoadReadsAdminInitialPassword(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_ADMIN_INITIAL_PASSWORD", "my-init-pw")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Admin.InitialPassword != "my-init-pw" {
		t.Errorf("Admin.InitialPassword = %q, want my-init-pw", cfg.Admin.InitialPassword)
	}
}

func TestLoadReadsFeedModes(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_OSV_MODE", "external")
	t.Setenv("PACKMON_FEED_GHSA_MODE", "self")
	t.Setenv("PACKMON_FEED_SOCKET_MODE", "external")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Feeds.OSVMode != FeedModeExternal {
		t.Errorf("Feeds.OSVMode = %q, want external", cfg.Feeds.OSVMode)
	}
	if cfg.Feeds.GHSAMode != FeedModeSelf {
		t.Errorf("Feeds.GHSAMode = %q, want self", cfg.Feeds.GHSAMode)
	}
	if cfg.Feeds.SocketMode != FeedModeExternal {
		t.Errorf("Feeds.SocketMode = %q, want external", cfg.Feeds.SocketMode)
	}
}

func TestLoadReadsFeedSyncSettings(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_SYNC_INTERVAL", "2h")
	t.Setenv("PACKMON_FEED_SYNC_ON_STARTUP", "true")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.FeedSync.Interval != 2*time.Hour {
		t.Errorf("FeedSync.Interval = %v, want 2h", cfg.FeedSync.Interval)
	}
	if !cfg.FeedSync.OnStartup {
		t.Error("FeedSync.OnStartup = false, want true")
	}
}

func TestLoadValidatesFeedSyncInterval(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   string
		wantErr string
	}{
		{name: "zero", value: "0s", wantErr: "config: PACKMON_FEED_SYNC_INTERVAL must be greater than zero"},
		{name: "negative", value: "-1s", wantErr: "config: PACKMON_FEED_SYNC_INTERVAL must be greater than zero"},
		{name: "below minimum", value: "14m59s", wantErr: "config: PACKMON_FEED_SYNC_INTERVAL must be at least 15m0s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv("PACKMON_FEED_SYNC_INTERVAL", tc.value)

			_, err := Load()
			if err == nil {
				t.Fatalf("Load() error = nil, want %q", tc.wantErr)
			}
			if err.Error() != tc.wantErr {
				t.Fatalf("Load() error = %q, want %q", err.Error(), tc.wantErr)
			}
		})
	}

	t.Run("minimum accepted", func(t *testing.T) {
		clearPackmonEnv(t)
		t.Setenv("PACKMON_FEED_SYNC_INTERVAL", FeedSyncMinInterval.String())

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.FeedSync.Interval != FeedSyncMinInterval {
			t.Fatalf("FeedSync.Interval = %v, want %v", cfg.FeedSync.Interval, FeedSyncMinInterval)
		}
	})
}

func TestLoadReadsCustomTimeouts(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_SERVER_READ_TIMEOUT", "60s")
	t.Setenv("PACKMON_SERVER_WRITE_TIMEOUT", "45s")
	t.Setenv("PACKMON_SERVER_SHUTDOWN_TIMEOUT", "30s")
	t.Setenv("PACKMON_SERVER_STOP_GRACE_PERIOD", "35s")
	t.Setenv("PACKMON_ADMIN_SESSION_TIMEOUT", "4h")
	t.Setenv("PACKMON_ADMIN_IDLE_TIMEOUT", "10m")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Server.ReadTimeout != 60*time.Second {
		t.Errorf("Server.ReadTimeout = %v, want 60s", cfg.Server.ReadTimeout)
	}
	if cfg.Server.WriteTimeout != 45*time.Second {
		t.Errorf("Server.WriteTimeout = %v, want 45s", cfg.Server.WriteTimeout)
	}
	if cfg.Server.ShutdownTimeout != 30*time.Second {
		t.Errorf("Server.ShutdownTimeout = %v, want 30s", cfg.Server.ShutdownTimeout)
	}
	if cfg.Server.StopGracePeriod != 35*time.Second {
		t.Errorf("Server.StopGracePeriod = %v, want 35s", cfg.Server.StopGracePeriod)
	}
	if cfg.Admin.SessionTimeout != 4*time.Hour {
		t.Errorf("Admin.SessionTimeout = %v, want 4h", cfg.Admin.SessionTimeout)
	}
	if cfg.Admin.IdleTimeout != 10*time.Minute {
		t.Errorf("Admin.IdleTimeout = %v, want 10m", cfg.Admin.IdleTimeout)
	}
}

func TestLoadRejectsNonPositiveAdminSessionTimeout(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
	}{
		{name: "zero", value: "0s"},
		{name: "negative", value: "-1s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv("PACKMON_ADMIN_SESSION_TIMEOUT", tc.value)

			_, err := Load()
			if err == nil {
				t.Fatal("Load() error = nil, want positive duration rejection")
			}
			want := "config: PACKMON_ADMIN_SESSION_TIMEOUT must be greater than zero"
			if err.Error() != want {
				t.Fatalf("Load() error = %q, want %q", err.Error(), want)
			}
		})
	}
}

func TestLoadRejectsNonPositiveServerTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		key   string
		value string
	}{
		{name: "read zero", key: "PACKMON_SERVER_READ_TIMEOUT", value: "0s"},
		{name: "read negative", key: "PACKMON_SERVER_READ_TIMEOUT", value: "-1s"},
		{name: "write zero", key: "PACKMON_SERVER_WRITE_TIMEOUT", value: "0s"},
		{name: "write negative", key: "PACKMON_SERVER_WRITE_TIMEOUT", value: "-1s"},
		{name: "shutdown zero", key: "PACKMON_SERVER_SHUTDOWN_TIMEOUT", value: "0s"},
		{name: "shutdown negative", key: "PACKMON_SERVER_SHUTDOWN_TIMEOUT", value: "-1s"},
		{name: "stop grace zero", key: "PACKMON_SERVER_STOP_GRACE_PERIOD", value: "0s"},
		{name: "stop grace negative", key: "PACKMON_SERVER_STOP_GRACE_PERIOD", value: "-1s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv(tc.key, tc.value)

			_, err := Load()
			if err == nil {
				t.Fatalf("Load() error = nil, want %s positive duration rejection", tc.key)
			}
			want := "config: " + tc.key + " must be greater than zero"
			if err.Error() != want {
				t.Fatalf("Load() error = %q, want %q", err.Error(), want)
			}
		})
	}
}

func TestLoadValidatesServerStopGracePeriod(t *testing.T) {
	const relationError = "config: PACKMON_SERVER_STOP_GRACE_PERIOD must be at least PACKMON_SERVER_SHUTDOWN_TIMEOUT plus 5s"
	maxDuration := time.Duration(1<<63 - 1)

	tests := []struct {
		name     string
		shutdown time.Duration
		grace    time.Duration
		wantErr  string
	}{
		{name: "exact boundary", shutdown: 30 * time.Second, grace: 35 * time.Second},
		{name: "one nanosecond below boundary", shutdown: 30 * time.Second, grace: 35*time.Second - time.Nanosecond, wantErr: relationError},
		{name: "grace below shutdown", shutdown: 30 * time.Second, grace: 25 * time.Second, wantErr: relationError},
		{name: "largest exact boundary", shutdown: maxDuration - 5*time.Second, grace: maxDuration},
		{name: "overflowing required boundary", shutdown: maxDuration - 5*time.Second + time.Nanosecond, grace: maxDuration, wantErr: relationError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv("PACKMON_SERVER_SHUTDOWN_TIMEOUT", tc.shutdown.String())
			t.Setenv("PACKMON_SERVER_STOP_GRACE_PERIOD", tc.grace.String())

			cfg, err := Load()
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("Load() error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if cfg.Server.StopGracePeriod != tc.grace {
				t.Fatalf("Server.StopGracePeriod = %s, want %s", cfg.Server.StopGracePeriod, tc.grace)
			}
		})
	}

	t.Run("invalid duration", func(t *testing.T) {
		clearPackmonEnv(t)
		t.Setenv("PACKMON_SERVER_STOP_GRACE_PERIOD", "later")

		_, err := Load()
		const want = "config: invalid PACKMON_SERVER_STOP_GRACE_PERIOD (want duration, for example 30s, 5m, or 1h)"
		if err == nil || err.Error() != want {
			t.Fatalf("Load() error = %v, want %q", err, want)
		}
	})
}

func TestLoadReadsMetricsConfig(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_METRICS_PORT", "3333")
	t.Setenv("PACKMON_METRICS_HOST", "0.0.0.0")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Metrics.Port != 3333 {
		t.Errorf("Metrics.Port = %d, want 3333", cfg.Metrics.Port)
	}
	if cfg.Metrics.Host != "0.0.0.0" {
		t.Errorf("Metrics.Host = %q, want 0.0.0.0", cfg.Metrics.Host)
	}
	if cfg.Metrics.Addr() != "0.0.0.0:3333" {
		t.Errorf("Metrics.Addr() = %q, want 0.0.0.0:3333", cfg.Metrics.Addr())
	}
}

func TestLoadReadsLogConfig(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_LOG_LEVEL", "warn")
	t.Setenv("PACKMON_LOG_FORMAT", "console")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Log.Level != "warn" {
		t.Errorf("Log.Level = %q, want warn", cfg.Log.Level)
	}
	if cfg.Log.Format != "console" {
		t.Errorf("Log.Format = %q, want console", cfg.Log.Format)
	}
}

func TestLoadRejectsInvalidLogConfig(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
		want  string
	}{
		{
			name:  "level",
			key:   "PACKMON_LOG_LEVEL",
			value: "verbose",
			want:  "config: invalid PACKMON_LOG_LEVEL",
		},
		{
			name:  "format",
			key:   "PACKMON_LOG_FORMAT",
			value: "xml",
			want:  "config: invalid PACKMON_LOG_FORMAT",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv(tc.key, tc.value)

			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load() error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoadReadsFeedDataDir(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_DATA_DIR", "/custom/feed/dir")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Feeds.DataDir != "/custom/feed/dir" {
		t.Errorf("Feeds.DataDir = %q, want /custom/feed/dir", cfg.Feeds.DataDir)
	}
}

func TestLoadWithInvalidMetricsPortReturnsError(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_METRICS_PORT", "xyz")

	_, err := Load()
	if err == nil {
		t.Fatal("Load with invalid PACKMON_METRICS_PORT should return error")
	}
}

func TestLoadWithInvalidSyncIntervalReturnsError(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_SYNC_INTERVAL", "not-a-duration")

	_, err := Load()
	if err == nil {
		t.Fatal("Load with invalid PACKMON_FEED_SYNC_INTERVAL should return error")
	}
}

func TestLoadWithInvalidSessionTimeoutReturnsError(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_ADMIN_SESSION_TIMEOUT", "nope")

	_, err := Load()
	if err == nil {
		t.Fatal("Load with invalid PACKMON_ADMIN_SESSION_TIMEOUT should return error")
	}
}

func TestLoadWithInvalidAdminIdleTimeoutReturnsError(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_ADMIN_IDLE_TIMEOUT", "nope")

	_, err := Load()
	if err == nil {
		t.Fatal("Load with invalid PACKMON_ADMIN_IDLE_TIMEOUT should return error")
	}
}

func TestIsDevelopmentReturnsFalseForProduction(t *testing.T) {
	clearPackmonEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.IsDevelopment() {
		t.Error("IsDevelopment() = true, want false for production mode")
	}
}

func TestLoadRejectsInvalidBooleanEnvValues(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_SYNC_ON_STARTUP", "maybe")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "PACKMON_FEED_SYNC_ON_STARTUP") {
		t.Fatalf("Load() error = %v, want invalid PACKMON_FEED_SYNC_ON_STARTUP rejection", err)
	}
}

func TestLoadRejectsInvalidFeedModeEnvValues(t *testing.T) {
	clearPackmonEnv(t)
	t.Setenv("PACKMON_FEED_GHSA_MODE", "externl")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "PACKMON_FEED_GHSA_MODE") {
		t.Fatalf("Load() error = %v, want invalid PACKMON_FEED_GHSA_MODE rejection", err)
	}
}

func TestConfigRemainingHelperBranches(t *testing.T) {
	clearPackmonEnv(t)

	if got := (MetricsConfig{Port: 9090}).Addr(); got != "127.0.0.1:9090" {
		t.Fatalf("MetricsConfig.Addr(empty host) = %q, want loopback default", got)
	}

	t.Setenv("PACKMON_TEST_INT32", "-2147483649")
	if _, err := envInt32OrDefault("PACKMON_TEST_INT32", 1); err == nil || !strings.Contains(err.Error(), "must fit in int32") {
		t.Fatalf("envInt32OrDefault(lower overflow) error = %v", err)
	}

	t.Setenv("PACKMON_TEST_POSITIVE", "0")
	if _, err := envPositiveIntOrDefault("PACKMON_TEST_POSITIVE", 1); err == nil || !strings.Contains(err.Error(), "greater than zero") {
		t.Fatalf("envPositiveIntOrDefault(zero) error = %v", err)
	}

	for _, raw := range []string{"localhost", "http://localhost:8080/admin", "[::1]:9090", "http://127.0.0.1:8080"} {
		if !isLoopbackPublicHost(raw) {
			t.Fatalf("isLoopbackPublicHost(%q) = false, want true", raw)
		}
	}
	for _, raw := range []string{"", "https://example.com", "http://%zz"} {
		if isLoopbackPublicHost(raw) {
			t.Fatalf("isLoopbackPublicHost(%q) = true, want false", raw)
		}
	}

	if threshold, err := parseBlockThreshold(" none "); err != nil || threshold != "NONE" {
		t.Fatalf("parseBlockThreshold(none) = %q, %v; want NONE nil", threshold, err)
	}
	if _, err := parseBlockThreshold("SEVERE"); err == nil {
		t.Fatal("parseBlockThreshold(invalid) error = nil")
	}
}

func TestLoadValidationErrorBranches(t *testing.T) {
	for _, tt := range []struct {
		name string
		key  string
		val  string
		want string
	}{
		{name: "db min conns overflow", key: "PACKMON_DB_MIN_CONNS", val: "2147483648", want: "must fit in int32"},
		{name: "rate limit minute zero", key: "PACKMON_RATE_LIMIT_PER_MINUTE", val: "0", want: "greater than zero"},
		{name: "rate limit burst zero", key: "PACKMON_RATE_LIMIT_BURST", val: "0", want: "greater than zero"},
		{name: "block threshold invalid", key: "PACKMON_BLOCK_THRESHOLD", val: "SEVERE", want: "invalid PACKMON_BLOCK_THRESHOLD"},
		{name: "write timeout invalid", key: "PACKMON_SERVER_WRITE_TIMEOUT", val: "later", want: "PACKMON_SERVER_WRITE_TIMEOUT"},
		{name: "shutdown timeout invalid", key: "PACKMON_SERVER_SHUTDOWN_TIMEOUT", val: "later", want: "PACKMON_SERVER_SHUTDOWN_TIMEOUT"},
		{name: "reversinglabs ttl invalid", key: "PACKMON_REVERSINGLABS_LOOKUP_TTL", val: "later", want: "PACKMON_REVERSINGLABS_LOOKUP_TTL"},
		{name: "reversinglabs batch invalid", key: "PACKMON_REVERSINGLABS_BATCH_SIZE", val: "0", want: "greater than zero"},
		{name: "tls min invalid", key: "PACKMON_TLS_MIN_VERSION", val: "1.1", want: "invalid PACKMON_TLS_MIN_VERSION"},
		{name: "local http bind mode invalid", key: "PACKMON_INSECURE_LOCAL_HTTP_BIND_MODE", val: "public", want: "invalid PACKMON_INSECURE_LOCAL_HTTP_BIND_MODE"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clearPackmonEnv(t)
			t.Setenv(tt.key, tt.val)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load() error = %v, want containing %q", err, tt.want)
			}
		})
	}
}
