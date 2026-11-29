package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorstExitCodeUsesSemanticSeverity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		a    int
		b    int
		want int
	}{
		{name: "blocking beats under threshold despite numeric order", a: ExitUnderThreshold, b: ExitBlocking, want: ExitBlocking},
		{name: "parser beats operational", a: ExitOperational, b: ExitParser, want: ExitParser},
		{name: "internal beats parser", a: ExitParser, b: ExitInternal, want: ExitInternal},
		{name: "ok yields to under threshold", a: ExitOK, b: ExitUnderThreshold, want: ExitUnderThreshold},
		{name: "keeps worse first argument", a: ExitBlocking, b: ExitUnderThreshold, want: ExitBlocking},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := worstExitCode(tt.a, tt.b); got != tt.want {
				t.Fatalf("worstExitCode(%d, %d) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestSecretAndTimeoutHelpers(t *testing.T) {
	t.Parallel()

	if got := maskSecret(""); got != "(not set)" {
		t.Fatalf("maskSecret(empty) = %q", got)
	}
	if got := maskSecret("abcd"); got != "****" {
		t.Fatalf("maskSecret(short) = %q", got)
	}
	if got := maskSecret("abcdef"); got != "ab**ef" {
		t.Fatalf("maskSecret(long) = %q", got)
	}
	timeout, err := parseTimeoutSeconds("45s")
	if err != nil || timeout != 45 {
		t.Fatalf("parseTimeoutSeconds(45s) = %d, %v", timeout, err)
	}
	if _, err := parseTimeoutSeconds("not-a-duration"); err == nil {
		t.Fatal("parseTimeoutSeconds(invalid) error = nil")
	}
}

func TestResolveLocalDBPathHonorsEnvDirectory(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	dir := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", dir)

	if got, err := resolveLocalDBPath(); err != nil || got != filepath.Join(dir, "packmon.db") {
		t.Fatalf("resolveLocalDBPath() = %q, %v; want env directory packmon.db", got, err)
	}
}

func TestDefaultLocalDBPathUsesHomeDirectory(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	home := t.TempDir()
	t.Setenv("PACKMON_DB_PATH", "")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	want := filepath.Join(home, ".packmon", "db", "packmon.db")
	if got, err := defaultLocalDBPath(); err != nil || got != want {
		t.Fatalf("defaultLocalDBPath() = %q, %v; want home-local path", got, err)
	}
	if got, err := resolveLocalDBPath(); err != nil || got != want {
		t.Fatalf("resolveLocalDBPath() = %q, %v; want the home-local default", got, err)
	}
}

// TestConfigShowReportsAnUnresolvableDefaultDBPath keeps config show usable
// without a home directory and says why there is no database path.
func TestConfigShowReportsAnUnresolvableDefaultDBPath(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	unsetHomeDirectory(t)
	t.Setenv("PACKMON_DB_PATH", "")
	configPath := filepath.Join(t.TempDir(), "packmon.yaml")
	if err := os.WriteFile(configPath, []byte("mode: auto\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := newConfigShowCmd()
	cmd.SetArgs([]string{"--file", configPath})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config show: %v", err)
		}
	})
	if !strings.Contains(output, "db_path:      (unresolved: home directory unknown; set PACKMON_DB_PATH or db.path)") {
		t.Fatalf("config show output lacks the unresolved db_path note:\n%s", output)
	}
	if strings.Contains(output, filepath.Join(".packmon", "db")) {
		t.Fatalf("config show reports a working-directory database path:\n%s", output)
	}
}

func TestConfigInitTemplateUsesSecretFreeDefaults(t *testing.T) {
	target := filepath.Join(t.TempDir(), "packmon.yaml")
	cmd := newConfigInitCmd()
	cmd.SetArgs([]string{"--file", target})

	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config init failed: %v", err)
		}
	})
	if !strings.Contains(output, "Created "+target) {
		t.Fatalf("config init output = %q", output)
	}

	data, err := os.ReadFile(target) // #nosec G304 -- test reads a generated temp-file path.
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	text := string(data)
	for _, want := range []string{
		"sync_source: server",
		"fail_on: CRITICAL",
		"mode: auto",
		"NONE disables vulnerability blocking only; malicious and active supply-chain risk findings still block.",
		"PACKMON_* environment variables",
		"hex_api_base_url",
		"nuget_v3_base_url",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("generated config missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "api_key:") {
		t.Fatalf("generated config contains plaintext api_key field:\n%s", text)
	}
	for _, blocked := range []string{"server:", "api_key_env:", "require_remote:", "cacert:", "insecure_allow_http:"} {
		if strings.Contains(text, blocked) {
			t.Fatalf("generated project config contains trusted routing field %q:\n%s", blocked, text)
		}
	}
}

func TestConfigInitTemplateValidatesRoundTrip(t *testing.T) {
	target := filepath.Join(t.TempDir(), "packmon.yaml")
	initCmd := newConfigInitCmd()
	initCmd.SetArgs([]string{"--file", target})
	captureStdout(t, func() {
		if err := initCmd.Execute(); err != nil {
			t.Fatalf("config init failed: %v", err)
		}
	})

	validateCmd := newConfigValidateCmd()
	validateCmd.SetArgs([]string{"--file", target})
	output := captureStdout(t, func() {
		if err := validateCmd.Execute(); err != nil {
			t.Fatalf("config validate generated template: %v", err)
		}
	})
	if !strings.Contains(output, "is valid") {
		t.Fatalf("validate output = %q", output)
	}
}

func TestConfigValidateReportsConfiguredRepos(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "packmon.yaml")
	repoDir := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(configPath, []byte(`
server: "https://packmon.internal"
api_key_env: "PACKMON_API_KEY"
repos:
  - name: app
    path: "./repo"
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := newConfigValidateCmd()
	cmd.SetArgs([]string{"--file", configPath})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config validate failed: %v", err)
		}
	})

	if !strings.Contains(output, "is valid") || !strings.Contains(output, "Configured repos: 1") {
		t.Fatalf("config validate output = %q", output)
	}
}

func TestConfigShowMasksConfigSecretAndPrintsDefaults(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	configPath := filepath.Join(t.TempDir(), "packmon.yaml")
	if err := os.WriteFile(configPath, []byte(`
server: "https://packmon.internal"
api_key: "supersecret"
repos:
  - name: app
    path: "."
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := newConfigShowCmd()
	cmd.SetArgs([]string{"--file", configPath})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config show: %v", err)
		}
	})

	if !strings.Contains(output, "server:       https://packmon.internal") {
		t.Fatalf("config show output missing server:\n%s", output)
	}
	if !strings.Contains(output, "api_key:      su*******et") {
		t.Fatalf("config show output did not mask api key:\n%s", output)
	}
	if strings.Contains(output, "supersecret") {
		t.Fatalf("config show leaked plaintext api key:\n%s", output)
	}
	if !strings.Contains(output, "repos:        1") || !strings.Contains(output, "log_level:    INFO") || !strings.Contains(output, "send_repo_metadata: true") {
		t.Fatalf("config show output missing repo/default values:\n%s", output)
	}
}

func TestConfigShowMasksSecretEnvironmentValues(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	configPath := filepath.Join(t.TempDir(), "packmon.yaml")
	if err := os.WriteFile(configPath, []byte(`
server: "https://packmon.internal"
api_key_env: "PACKMON_CUSTOM_API_KEY"
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("PACKMON_API_KEY", "env-secret-key")
	t.Setenv("PACKMON_CUSTOM_API_KEY", "custom-secret-key")
	t.Setenv("PACKMON_WEBHOOK_SECRET", "webhook-secret-key")

	cmd := newConfigShowCmd()
	cmd.SetArgs([]string{"--file", configPath})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config show: %v", err)
		}
	})

	for _, leaked := range []string{"env-secret-key", "custom-secret-key", "webhook-secret-key"} {
		if strings.Contains(output, leaked) {
			t.Fatalf("config show leaked %q:\n%s", leaked, output)
		}
	}
	for _, want := range []string{"PACKMON_API_KEY:", "PACKMON_CUSTOM_API_KEY:", "PACKMON_WEBHOOK_SECRET:"} {
		if !strings.Contains(output, want) {
			t.Fatalf("config show output missing %q:\n%s", want, output)
		}
	}
	if !strings.Contains(output, "en**********ey") || !strings.Contains(output, "cu*************ey") || !strings.Contains(output, "we**************ey") {
		t.Fatalf("config show did not mask expected secret env values:\n%s", output)
	}
}

func TestConfigShowMasksConfiguredAPIKeyEnvRegardlessOfName(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	configPath := filepath.Join(t.TempDir(), "packmon.yaml")
	if err := os.WriteFile(configPath, []byte(`
server: "https://packmon.internal"
api_key_env: "PACKMON_CI_KEY"
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("PACKMON_CI_KEY", "ci-secret-key")

	cmd := newConfigShowCmd()
	cmd.SetArgs([]string{"--file", configPath})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config show: %v", err)
		}
	})

	if strings.Contains(output, "ci-secret-key") {
		t.Fatalf("config show leaked configured api_key_env value:\n%s", output)
	}
	if !strings.Contains(output, "PACKMON_CI_KEY:") || !strings.Contains(output, maskSecret("ci-secret-key")) {
		t.Fatalf("config show did not mask configured api_key_env value:\n%s", output)
	}
}

func TestConfigShowPrintsEffectiveEnvironmentOverrides(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	configPath := filepath.Join(t.TempDir(), "packmon.yaml")
	if err := os.WriteFile(configPath, []byte(`
server: "https://config.packmon.internal"
mode: local
fail_on: LOW
timeout: 5
ecosystems:
  - npm
cacert: "config-ca.pem"
insecure_allow_http: false
require_remote: false
db:
  path: "./config-db"
webhook:
  url: "https://hooks.example/config-token?sig=config-secret"
  secret: "config-webhook-secret"
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	dbDir := t.TempDir()
	t.Setenv("PACKMON_SERVER", "https://env.packmon.internal")
	t.Setenv("PACKMON_MODE", "remote")
	t.Setenv("PACKMON_FAIL_ON", "HIGH")
	t.Setenv("PACKMON_TIMEOUT", "45s")
	t.Setenv("PACKMON_ECOSYSTEMS", "go,pypi")
	t.Setenv("PACKMON_CA_CERT", "env-ca.pem")
	t.Setenv("PACKMON_INSECURE_ALLOW_HTTP", "true")
	t.Setenv("PACKMON_REQUIRE_REMOTE", "true")
	t.Setenv("PACKMON_NO_REPO_METADATA", "true")
	t.Setenv("PACKMON_DB_PATH", dbDir)
	t.Setenv("PACKMON_WEBHOOK_URL", "https://hooks.example/env-token?sig=env-secret")
	t.Setenv("PACKMON_WEBHOOK_SECRET", "env-webhook-secret")

	cmd := newConfigShowCmd()
	cmd.SetArgs([]string{"--file", configPath})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config show: %v", err)
		}
	})

	for _, want := range []string{
		"server:       https://env.packmon.internal",
		"mode:         remote",
		"fail_on:      HIGH",
		"timeout:      45s",
		"ecosystems:   go,pypi",
		"cacert:       env-ca.pem",
		"insecure_allow_http: true",
		"require_remote: true",
		"send_repo_metadata: false",
		"db_path:      " + filepath.Join(dbDir, "packmon.db"),
		"webhook_url:  https://hooks.example/...",
		"webhook_secret: en**************et",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("config show output missing effective setting %q:\n%s", want, output)
		}
	}
	for _, leaked := range []string{"config.packmon.internal", "config-token", "config-secret", "env-token", "env-secret", "env-webhook-secret"} {
		if strings.Contains(output, leaked) {
			t.Fatalf("config show leaked stale or secret value %q:\n%s", leaked, output)
		}
	}
}

func TestConfigShowPrefersCACertFileEnvOverLegacyAlias(t *testing.T) {
	t.Setenv("PACKMON_CA_CERT", "legacy-ca.pem")
	t.Setenv("PACKMON_CA_CERT_FILE", "preferred-ca.pem")

	settings, err := effectiveConfigShowSettings(&cliConfig{CACert: "config-ca.pem"})
	if err != nil {
		t.Fatalf("effectiveConfigShowSettings() error = %v", err)
	}
	if settings.CACertFile != "preferred-ca.pem" {
		t.Fatalf("CACertFile = %q, want preferred PACKMON_CA_CERT_FILE value", settings.CACertFile)
	}
}

func TestConfigShowRejectsInvalidBooleanEnvironmentOverrides(t *testing.T) {
	for _, key := range []string{
		"PACKMON_INSECURE_ALLOW_HTTP",
		"PACKMON_REQUIRE_REMOTE",
		"PACKMON_NO_REPO_METADATA",
	} {
		t.Run(key, func(t *testing.T) {
			isolateCLIConfigDiscovery(t)
			configPath := filepath.Join(t.TempDir(), "packmon.yaml")
			if err := os.WriteFile(configPath, []byte(`mode: local`), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			t.Setenv(key, "maybe")

			cmd := newConfigShowCmd()
			cmd.SetArgs([]string{"--file", configPath})
			var err error
			_ = captureStdout(t, func() {
				err = cmd.Execute()
			})

			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("config show error = %v, want invalid %s rejection", err, key)
			}
		})
	}
}

func TestConfigShowRejectsInvalidTimeoutEnvironmentOverride(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	configPath := filepath.Join(t.TempDir(), "packmon.yaml")
	if err := os.WriteFile(configPath, []byte(`mode: local`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("PACKMON_TIMEOUT", "later")

	cmd := newConfigShowCmd()
	cmd.SetArgs([]string{"--file", configPath})
	var err error
	_ = captureStdout(t, func() {
		err = cmd.Execute()
	})

	if err == nil || !strings.Contains(err.Error(), "PACKMON_TIMEOUT") {
		t.Fatalf("config show error = %v, want invalid PACKMON_TIMEOUT rejection", err)
	}
}

func TestConfigShowEnvironmentListMatchesSupportedInputs(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	configPath := filepath.Join(t.TempDir(), "packmon.yaml")
	if err := os.WriteFile(configPath, []byte(`mode: local`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("PACKMON_OUTPUT", "json")
	t.Setenv("PACKMON_IGNORE", "package-a")

	cmd := newConfigShowCmd()
	cmd.SetArgs([]string{"--file", configPath})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config show: %v", err)
		}
	})

	for _, want := range []string{
		"PACKMON_CA_CERT_FILE:",
		"PACKMON_CA_CERT:",
		"PACKMON_INSECURE_ALLOW_HTTP:",
		"PACKMON_REQUIRE_REMOTE:",
		"PACKMON_NO_REPO_METADATA:",
		"PACKMON_HEX_API_BASE_URL:",
		"PACKMON_NUGET_V3_BASE_URL:",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("config show environment list missing supported input %q:\n%s", want, output)
		}
	}
	for _, inert := range []string{"PACKMON_OUTPUT:", "PACKMON_IGNORE:"} {
		if strings.Contains(output, inert) {
			t.Fatalf("config show environment list includes inert input %q:\n%s", inert, output)
		}
	}
}

func TestConfigShowRedactsWebhookURL(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	configPath := filepath.Join(t.TempDir(), "packmon.yaml")
	if err := os.WriteFile(configPath, []byte(`mode: local`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("PACKMON_WEBHOOK_URL", "https://user-secret:pass-secret@hooks.example/services/path-token?sig=query-secret#frag-secret")

	cmd := newConfigShowCmd()
	cmd.SetArgs([]string{"--file", configPath})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config show: %v", err)
		}
	})

	for _, leaked := range []string{"user-secret", "pass-secret", "path-token", "query-secret", "frag-secret"} {
		if strings.Contains(output, leaked) {
			t.Fatalf("config show leaked webhook URL component %q:\n%s", leaked, output)
		}
	}
	if !strings.Contains(output, "PACKMON_WEBHOOK_URL:") || !strings.Contains(output, "https://hooks.example/...") {
		t.Fatalf("config show missing redacted webhook URL:\n%s", output)
	}
}

func TestRegistryURLConfigValuesAreRedacted(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	isolateLatestRegistryEnvironment(t)
	configPath := filepath.Join(t.TempDir(), "packmon.yaml")
	if err := os.WriteFile(configPath, []byte(`mode: local`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	for index, key := range []string{
		"PACKMON_NPM_REGISTRY_BASE_URL", "PACKMON_PYPI_API_BASE_URL",
		"PACKMON_RUBYGEMS_API_BASE_URL", "PACKMON_CARGO_REGISTRY_API_BASE_URL",
		"PACKMON_COCOAPODS_TRUNK_API_BASE_URL", "PACKMON_COMPOSER_REPOSITORY_BASE_URL",
		"PACKMON_MAVEN_REPOSITORY_BASE_URL", "PACKMON_CRAN_MIRROR_URL",
		"PACKMON_PUB_HOSTED_URL", "PACKMON_HEX_API_BASE_URL", "PACKMON_NUGET_V3_BASE_URL",
	} {
		t.Setenv(key, fmt.Sprintf("https://user-%d:password-%d@registry-%d.example/path-%d?token-%d=secret-%d#fragment-%d", index, index, index, index, index, index, index))
	}
	t.Setenv("PACKMON_GO_PROXY_URL", "off")
	t.Setenv("PACKMON_DOCKER_REGISTRY_MIRRORS", "docker.io=https://user-docker:password-docker@docker.example/v2?token-docker=secret-docker,ghcr.io=https://user-ghcr:password-ghcr@ghcr.example/v2?token-ghcr=secret-ghcr")
	t.Setenv("PACKMON_CHOCOLATEY_FEED_URLS", "https://user-choco:password-choco@choco.example/api?key-choco=secret-choco,https://user-feed:password-feed@feed.example/api?key-feed=secret-feed")

	cmd := newConfigShowCmd()
	cmd.SetArgs([]string{"--file", configPath})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config show: %v", err)
		}
	})
	assertRegistryURLValuesRedacted(t, output)
	assertRegistryCollectionValuesRedacted(t, output)
	assertMalformedRegistryURLsRedacted(t)
}

func assertRegistryURLValuesRedacted(t *testing.T, output string) {
	t.Helper()
	for index, key := range []string{
		"PACKMON_NPM_REGISTRY_BASE_URL", "PACKMON_PYPI_API_BASE_URL",
		"PACKMON_RUBYGEMS_API_BASE_URL", "PACKMON_CARGO_REGISTRY_API_BASE_URL",
		"PACKMON_COCOAPODS_TRUNK_API_BASE_URL", "PACKMON_COMPOSER_REPOSITORY_BASE_URL",
		"PACKMON_MAVEN_REPOSITORY_BASE_URL", "PACKMON_CRAN_MIRROR_URL",
		"PACKMON_PUB_HOSTED_URL", "PACKMON_HEX_API_BASE_URL", "PACKMON_NUGET_V3_BASE_URL",
	} {
		want := fmt.Sprintf("https://registry-%d.example/path-%d?token-%d=redacted", index, index, index)
		if !strings.Contains(output, key+":") || !strings.Contains(output, want) {
			t.Fatalf("config show missing redacted registry URL %q for %s:\n%s", want, key, output)
		}
		for _, secret := range []string{fmt.Sprintf("user-%d", index), fmt.Sprintf("password-%d", index), fmt.Sprintf("secret-%d", index), fmt.Sprintf("fragment-%d", index)} {
			if strings.Contains(output, secret) {
				t.Fatalf("config show leaked registry URL component %q:\n%s", secret, output)
			}
		}
	}
}

func assertRegistryCollectionValuesRedacted(t *testing.T, output string) {
	t.Helper()
	for _, test := range []struct {
		key  string
		want string
	}{
		{"PACKMON_GO_PROXY_URL", "off"},
		{"PACKMON_DOCKER_REGISTRY_MIRRORS", "docker.io=https://docker.example/v2?token-docker=redacted,ghcr.io=https://ghcr.example/v2?token-ghcr=redacted"},
		{"PACKMON_CHOCOLATEY_FEED_URLS", "https://choco.example/api?key-choco=redacted,https://feed.example/api?key-feed=redacted"},
	} {
		if !strings.Contains(output, test.key+":") || !strings.Contains(output, test.want) {
			t.Fatalf("config show missing redacted registry collection %q for %s:\n%s", test.want, test.key, output)
		}
	}
	for _, secret := range []string{"user-docker", "password-docker", "secret-docker", "user-ghcr", "password-ghcr", "secret-ghcr", "user-choco", "password-choco", "secret-choco", "user-feed", "password-feed", "secret-feed"} {
		if strings.Contains(output, secret) {
			t.Fatalf("config show leaked registry URL component %q:\n%s", secret, output)
		}
	}
}

func assertMalformedRegistryURLsRedacted(t *testing.T) {
	t.Helper()
	for _, test := range []struct {
		name  string
		key   string
		value string
	}{
		{"malformed URL", "PACKMON_NPM_REGISTRY_BASE_URL", "not-a-url-secret"},
		{"malformed query", "PACKMON_NPM_REGISTRY_BASE_URL", "https://registry.example/path?secret=%zz"},
		{"malformed Docker map", "PACKMON_DOCKER_REGISTRY_MIRRORS", "docker.io=https://registry.example/v2?token=secret,broken-secret"},
		{"malformed Chocolatey list", "PACKMON_CHOCOLATEY_FEED_URLS", "https://registry.example/api?token=secret,broken-secret"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := redactRegistryEnvValue(test.key, test.value)
			if got != "(redacted-url)" {
				t.Fatalf("redactRegistryEnvValue(%q, %q) = %q, want fixed marker", test.key, test.value, got)
			}
			if strings.Contains(got, "secret") {
				t.Fatalf("redacted malformed value leaks secret: %q", got)
			}
		})
	}
}

func TestConfigCommandHelpers(t *testing.T) {
	if got := valueOrDefault("", "fallback"); got != "fallback" {
		t.Fatalf("valueOrDefault(empty) = %q", got)
	}
	if got := valueOrDefault("value", "fallback"); got != "value" {
		t.Fatalf("valueOrDefault(value) = %q", got)
	}
	if got := defaultConfigShowSettings().Timeout; got != 30 {
		t.Fatalf("defaultConfigShowSettings().Timeout = %d", got)
	}

	t.Setenv("PACKMON_PRINT_ENV_TEST", "visible")
	output := captureStdout(t, func() {
		printEnvVar("PACKMON_PRINT_ENV_TEST")
		printEnvVar("PACKMON_PRINT_ENV_MISSING")
	})
	if !strings.Contains(output, "PACKMON_PRINT_ENV_TEST:") || !strings.Contains(output, "visible") {
		t.Fatalf("printEnvVar set output = %q", output)
	}
	if !strings.Contains(output, "PACKMON_PRINT_ENV_MISSING:") || !strings.Contains(output, "(not set)") {
		t.Fatalf("printEnvVar missing output = %q", output)
	}

	t.Setenv("PACKMON_PRINT_ENV_CONTROL", "visible\x1b\n::warning::spoof")
	output = captureStdout(t, func() {
		printEnvVar("PACKMON_PRINT_ENV_CONTROL")
	})
	if strings.Contains(output, "\x1b") || strings.Contains(output, "\n::warning::") {
		t.Fatalf("printEnvVar output contains raw terminal controls:\n%s", output)
	}
	if !strings.Contains(output, `visible\x1B\n::warning::spoof`) {
		t.Fatalf("printEnvVar output missing sanitized value:\n%s", output)
	}
}

// assertNoTerminalControls fails when output carries a raw ESC or BEL, or a
// line that a crafted value forged by smuggling a newline.
func assertNoTerminalControls(t *testing.T, output string) {
	t.Helper()

	if strings.ContainsAny(output, "\x1b\x07\r") {
		t.Fatalf("config show output contains raw terminal controls:\n%q", output)
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(line)), "FORGED") {
			t.Fatalf("config show output contains a forged line %q:\n%s", line, output)
		}
	}
}

// TestConfigShowSanitizesAutoDiscoveredProjectRepoValues covers the repository
// list from an auto-discovered project `.packmon.yaml`: a crafted repo name or
// path must not inject terminal controls or forge output lines.
func TestConfigShowSanitizesAutoDiscoveredProjectRepoValues(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	if err := os.WriteFile(defaultCLIConfigFile, []byte(`
repos:
  - name: "app\e[2J\nFORGED: repo name"
    path: "dir\e]0;title\a\nFORGED: repo path"
`), 0o600); err != nil {
		t.Fatalf("write project config: %v", err)
	}

	cmd := newConfigShowCmd()
	cmd.SetArgs(nil)
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config show: %v", err)
		}
	})

	assertNoTerminalControls(t, output)
	if !strings.Contains(output, `app\x1B[2J\nFORGED: repo name`) {
		t.Fatalf("config show output missing the sanitized repo name:\n%s", output)
	}
}

// TestConfigShowSanitizesConfigAndEnvironmentValues covers the remaining
// free-form strings `config show` echoes from a config file or the
// environment.
func TestConfigShowSanitizesConfigAndEnvironmentValues(t *testing.T) {
	isolateCLIConfigDiscovery(t)
	configPath := filepath.Join(t.TempDir(), "packmon.yaml")
	if err := os.WriteFile(configPath, []byte(`
api_key_env: "KEY\e[31m\nFORGED: api_key_env"
cacert: "ca\e[1m\nFORGED: cacert"
db:
  path: "db\e[1m\nFORGED: db"
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("PACKMON_ECOSYSTEMS", "npm\x1b[0m\nFORGED: ecosystems")
	t.Setenv("PACKMON_MODE", "auto\x1b[5m\nFORGED: mode")

	cmd := newConfigShowCmd()
	cmd.SetArgs([]string{"--file", configPath})
	output := captureStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Fatalf("config show: %v", err)
		}
	})

	assertNoTerminalControls(t, output)
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	original := os.Stdout
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stdout: %v", err)
	}
	os.Stdout = write
	defer func() { os.Stdout = original }()

	fn()

	if err := write.Close(); err != nil {
		t.Fatalf("close stdout writer: %v", err)
	}
	out, err := io.ReadAll(read)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	return string(out)
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()

	original := os.Stderr
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stderr: %v", err)
	}
	os.Stderr = write
	defer func() { os.Stderr = original }()

	fn()

	if err := write.Close(); err != nil {
		t.Fatalf("close stderr writer: %v", err)
	}
	out, err := io.ReadAll(read)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	return string(out)
}
