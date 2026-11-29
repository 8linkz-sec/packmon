package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/8linkz-sec/packmon/internal/logsafe"
	"github.com/8linkz-sec/packmon/internal/termtext"
	"github.com/spf13/cobra"
)

const (
	clientCACertFileEnv       = "PACKMON_CA_CERT_FILE"
	clientCACertLegacyFileEnv = "PACKMON_CA_CERT"
	// configFileFlagUsage is the help text of the config subcommands' --file flag.
	configFileFlagUsage = "path to config file (default: .packmon.yaml)"
	// redactedURLPlaceholder is the value logsafe.RedactURL returns for a URL it
	// cannot display safely.
	redactedURLPlaceholder = "(redacted-url)"
)

func newConfigCmd() *cobra.Command {
	configCmd := &cobra.Command{
		Use:   "config",
		Short: "Manage packmon configuration",
		Long:  "Show, create, or validate packmon configuration files.",
	}

	configCmd.AddCommand(
		newConfigShowCmd(),
		newConfigInitCmd(),
		newConfigValidateCmd(),
	)

	return configCmd
}

func newConfigShowCmd() *cobra.Command {
	var flagPath string

	cmd := &cobra.Command{
		Use:   "show",
		Short: "Show effective configuration",
		Long:  "Display the merged configuration from flags, environment variables, and config files.",
		RunE: func(_ *cobra.Command, _ []string) error {
			cfg, configPath, err := loadCLIConfig(selectCLIConfigPath(flagPath))
			if err != nil {
				return err
			}

			effective, err := effectiveConfigShowSettings(cfg)
			if err != nil {
				return err
			}

			fmt.Println("# Effective packmon configuration")
			fmt.Println()
			// Every string below comes from a config file (possibly the
			// auto-discovered project config), the environment, or a flag, so
			// it is sanitized like printEnvVar does: a crafted value must not
			// inject terminal controls or forge output lines.
			show := termtext.Sanitize
			fmt.Printf("config_file:  %s\n", show(valueOrDefault(configPath, "(none)")))
			if cfg != nil {
				fmt.Printf("server:       %s\n", show(valueOrDefault(logsafe.RedactURL(effective.Server), notSetPlaceholder)))
				fmt.Printf("api_key:      %s\n", show(maskSecret(effective.APIKey)))
				fmt.Printf("api_key_env:  %s\n", show(valueOrDefault(effective.APIKeyEnv, notSetPlaceholder)))
				fmt.Printf("mode:         %s\n", show(effective.Mode))
				fmt.Printf("fail_on:      %s\n", show(effective.FailOn))
				fmt.Printf("timeout:      %ds\n", effective.Timeout)
				fmt.Printf("ecosystems:   %s\n", show(valueOrDefault(strings.Join(effective.Ecosystems, ","), "(all)")))
				fmt.Printf("include_dev:  %v\n", effective.IncludeDev)
				fmt.Printf("cacert:       %s\n", show(valueOrDefault(effective.CACertFile, notSetPlaceholder)))
				fmt.Printf("insecure_allow_http: %v\n", effective.InsecureHTTP)
				fmt.Printf("require_remote: %v\n", effective.RequireRemote)
				fmt.Printf("send_repo_metadata: %v\n", effective.SendRepoMetadata)
				fmt.Printf("webhook_url:  %s\n", show(valueOrDefault(logsafe.RedactURL(effective.WebhookURL), notSetPlaceholder)))
				fmt.Printf("webhook_secret: %s\n", show(maskSecret(effective.WebhookSecret)))
				fmt.Printf("db_path:      %s\n", show(valueOrDefault(effective.DBPath, "(unresolved: home directory unknown; set PACKMON_DB_PATH or db.path)")))
				fmt.Printf("repos:        %d\n", len(cfg.Repos))
				if len(cfg.Repos) > 0 {
					for _, repo := range cfg.Repos {
						fmt.Printf("  - %s -> %s\n", show(repo.Name), show(repo.Path))
					}
				}
			}
			fmt.Printf("log_level:    %s\n", show(flagLogLevel))
			fmt.Printf("quiet:        %v\n", flagQuiet)
			fmt.Printf("no_color:     %v\n", flagNoColor)
			fmt.Println()
			fmt.Println("# Environment")
			printEnvVar("PACKMON_SERVER")
			printEnvVar("PACKMON_API_KEY")
			for _, key := range configuredAPIKeyEnvVars(cfg) {
				printEnvVarMasked(key)
			}
			printEnvVar("PACKMON_MODE")
			printEnvVar("PACKMON_FAIL_ON")
			printEnvVar("PACKMON_LOG_LEVEL")
			printEnvVar("PACKMON_LOG_FORMAT")
			printEnvVar("PACKMON_TIMEOUT")
			printEnvVar("PACKMON_DB_PATH")
			printEnvVar("PACKMON_ECOSYSTEMS")
			printEnvVar("PACKMON_NPM_REGISTRY_BASE_URL")
			printEnvVar("PACKMON_PYPI_API_BASE_URL")
			printEnvVar("PACKMON_RUBYGEMS_API_BASE_URL")
			printEnvVar("PACKMON_CARGO_REGISTRY_API_BASE_URL")
			printEnvVar("PACKMON_COCOAPODS_TRUNK_API_BASE_URL")
			printEnvVar("PACKMON_COMPOSER_REPOSITORY_BASE_URL")
			printEnvVar("PACKMON_GO_PROXY_URL")
			printEnvVar("PACKMON_MAVEN_REPOSITORY_BASE_URL")
			printEnvVar("PACKMON_DOCKER_REGISTRY_MIRRORS")
			printEnvVar("PACKMON_SWIFTPM_GIT_ALLOWED_HOSTS")
			printEnvVar("PACKMON_CRAN_MIRROR_URL")
			printEnvVar("PACKMON_PUB_HOSTED_URL")
			printEnvVar("PACKMON_HEX_API_BASE_URL")
			printEnvVar("PACKMON_NUGET_V3_BASE_URL")
			printEnvVar("PACKMON_CHOCOLATEY_FEED_URLS")
			printEnvVar(clientCACertFileEnv)
			printEnvVar(clientCACertLegacyFileEnv)
			printEnvVar("PACKMON_INSECURE_ALLOW_HTTP")
			printEnvVar("PACKMON_REQUIRE_REMOTE")
			printEnvVar("PACKMON_NO_REPO_METADATA")
			printEnvVar("PACKMON_WEBHOOK_URL")
			printEnvVar("PACKMON_WEBHOOK_SECRET")
			printEnvVar("PACKMON_NO_COLOR")
			return nil
		},
	}
	cmd.Flags().StringVar(&flagPath, "file", "", configFileFlagUsage)
	return cmd
}

func newConfigInitCmd() *cobra.Command {
	return newConfigInitCmdWithBeforeCreate(nil)
}

func newConfigInitCmdWithBeforeCreate(beforeCreate func(string) error) *cobra.Command {
	var flagPath string

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Create .packmon.yaml template in current directory",
		RunE: func(_ *cobra.Command, _ []string) error {
			target := selectCLIConfigPath(flagPath)
			if strings.TrimSpace(target) == "" {
				target = defaultCLIConfigFile
			}
			target = filepath.Clean(target)
			if _, err := os.Lstat(target); err == nil {
				return fmt.Errorf("%s already exists", target)
			}

			template := `# packmon project configuration
# See https://github.com/8linkz-sec/packmon for documentation.
# Keep server URL, API key, CA, insecure HTTP, require-remote, webhook URL/secret,
# report output settings, latest-version registry mirrors, and local DB path in
# flags, environment variables, the user-global config, or an explicit --config
# file. Auto-discovered project config is intentionally ignored for those
# trusted routing settings.

mode: auto
# NONE disables vulnerability blocking only; malicious and active supply-chain risk findings still block.
fail_on: CRITICAL
timeout: 30
include_dev: false
# Set to false to omit the optional repository name from remote scan requests and webhooks.
# send_repo_metadata: false

ecosystems:
  # Uncomment ecosystems to limit scanning:
  # - npm
  # - go
  # - pypi

log:
  level: INFO
  format: text
  file: ""

hook:
  type: pre-push
  # Same NONE behavior applies to hook scans.
  fail_on: CRITICAL

db:
  sync_source: server

# Trusted latest-version mirrors belong in user-global config, an explicit
# --config file, or PACKMON_* environment variables, not auto-discovered
# project config:
# registries:
#   npm_registry_base_url: "https://npm-mirror.example/registry"
#   pypi_api_base_url: "https://pypi-mirror.example/pypi"
#   rubygems_api_base_url: "https://rubygems-mirror.example/api/v1/gems"
#   cargo_registry_api_base_url: "https://cargo-mirror.example/api/v1/crates"
#   cocoapods_trunk_api_base_url: "https://cocoapods-mirror.example/api/v1/pods"
#   composer_repository_base_url: "https://composer-mirror.example/p2"
#   go_proxy_url: "https://go-proxy.example"
#   maven_repository_base_url: "https://maven-mirror.example/repository/maven-public"
#   docker_registry_mirrors:
#     docker.io: "https://docker-mirror.example/dockerhub"
#     ghcr.io: "https://ghcr-mirror.example"
#   swiftpm_git_allowed_hosts:
#     - git.example.com
#   cran_mirror_url: "https://cran-mirror.example"
#   pub_hosted_url: "https://pub-mirror.example"
#   hex_api_base_url: "https://hex-mirror.example/api"
#   nuget_v3_base_url: "https://nuget-mirror.example/v3-flatcontainer"
#   # Ordered NuGet v2 feeds for Chocolatey inventory (--list-all) latest
#   # lookups; replaces the default community feed when set.
#   chocolatey_feed_urls:
#     - "https://www.myget.org/F/vm-packages/api/v2"
#     - "https://community.chocolatey.org/api/v2"

repos:
  - name: packmon
    path: "."
    mode: auto
    # Same NONE behavior applies to repo overrides.
    fail_on: CRITICAL
    include_dev: false

  # - name: my-other-repo
  #   path: "../my-other-repo"
  #   mode: remote
  #   ecosystems:
  #     - npm
`
			dir := filepath.Dir(target)
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return fmt.Errorf("create config directory %s: %w", dir, err)
			}
			if beforeCreate != nil {
				if err := beforeCreate(target); err != nil {
					return fmt.Errorf("prepare config destination %s: %w", target, err)
				}
			}
			if err := writeExclusiveConfigFile(target, []byte(template)); err != nil {
				if errors.Is(err, fs.ErrExist) {
					return fmt.Errorf("%s already exists", target)
				}
				return fmt.Errorf("write %s: %w", target, err)
			}
			fmt.Printf("Created %s\n", target)
			return nil
		},
	}

	cmd.Flags().StringVar(&flagPath, "file", "", configFileFlagUsage)
	return cmd
}

func writeExclusiveConfigFile(path string, content []byte) (err error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- path is the operator-selected config file; O_EXCL never opens an existing file.
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}()

	written, err := file.Write(content)
	if err == nil && written < len(content) {
		err = io.ErrShortWrite
	}
	return err
}

func newConfigValidateCmd() *cobra.Command {
	var flagPath string

	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate a packmon config file",
		RunE: func(_ *cobra.Command, _ []string) error {
			path := selectCLIConfigPath(flagPath)
			if path == "" {
				path = defaultCLIConfigFile
			}
			cfg, path, err := loadCLIConfig(path)
			if err != nil {
				return err
			}
			fmt.Printf("Config file %s is valid.\n", path)
			if cfg != nil {
				fmt.Printf("Configured repos: %d\n", len(cfg.Repos))
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&flagPath, "file", "", configFileFlagUsage)

	return cmd
}

type configShowSettings struct {
	Server           string
	APIKey           string
	APIKeyEnv        string
	Mode             string
	FailOn           string
	Timeout          int
	Ecosystems       []string
	IncludeDev       bool
	CACertFile       string
	InsecureHTTP     bool
	RequireRemote    bool
	SendRepoMetadata bool
	WebhookURL       string
	WebhookSecret    string
	DBPath           string
}

func effectiveConfigShowSettings(cfg *cliConfig) (configShowSettings, error) { // #nosec G101 -- this reads a user-provided API key from env/config; no credential is hardcoded.
	settings := defaultConfigShowSettings()
	applyConfigShowFileSettings(&settings, cfg)
	if err := applyConfigShowEnvironmentSettings(&settings); err != nil {
		return configShowSettings{}, err
	}
	return settings, nil
}

func defaultConfigShowSettings() configShowSettings { // #nosec G101 -- this reads a user-provided API key from env/config; no credential is hardcoded.
	return configShowSettings{
		Mode:             "auto",
		FailOn:           string(defaultFailSeverity()),
		Timeout:          30,
		DBPath:           defaultConfigShowDBPath(),
		APIKey:           configShowEnvValue("PACKMON_API_KEY"),
		APIKeyEnv:        "PACKMON_API_KEY",
		SendRepoMetadata: true,
	}
}

// defaultConfigShowDBPath is the binary-default database file, or empty
// without a home directory so config show reports it as unresolved; env and
// config overrides still apply on top.
func defaultConfigShowDBPath() string {
	path, err := defaultLocalDBPath()
	if err != nil {
		return ""
	}
	return path
}

func applyConfigShowFileSettings(settings *configShowSettings, cfg *cliConfig) {
	if cfg == nil {
		return
	}

	settings.Server = cfg.Server
	applyConfigShowFileAPIKey(settings, cfg)
	applyConfigShowFileScanPolicy(settings, cfg)
	applyConfigShowFileConnection(settings, cfg)
	applyConfigShowFileWebhook(settings, cfg)
	applyConfigShowFileDB(settings, cfg)
}

func applyConfigShowFileAPIKey(settings *configShowSettings, cfg *cliConfig) { // #nosec G101 -- this reads user-provided API key env names/values.
	settings.APIKey = cfg.APIKey
	settings.APIKeyEnv = cfg.APIKeyEnv
	if cfg.APIKeyEnv != "" && configShowEnvValue("PACKMON_API_KEY") == "" {
		settings.APIKey = configShowEnvValue(cfg.APIKeyEnv)
	}
}

func applyConfigShowFileScanPolicy(settings *configShowSettings, cfg *cliConfig) {
	if cfg.Mode != "" {
		settings.Mode = cfg.Mode
	}
	if cfg.FailOn != "" {
		settings.FailOn = cfg.FailOn
	}
	if cfg.Timeout > 0 {
		settings.Timeout = cfg.Timeout
	}
	settings.Ecosystems = append([]string(nil), cfg.Ecosystems...)
	settings.IncludeDev = boolValue(cfg.IncludeDev, false)
	settings.SendRepoMetadata = boolValue(cfg.SendRepoMetadata, true)
}

func applyConfigShowFileConnection(settings *configShowSettings, cfg *cliConfig) {
	settings.CACertFile = cfg.CACert
	settings.InsecureHTTP = boolValue(cfg.InsecureAllowHTTP, false)
	settings.RequireRemote = boolValue(cfg.RequireRemote, false)
}

func applyConfigShowFileWebhook(settings *configShowSettings, cfg *cliConfig) {
	settings.WebhookURL = cfg.Webhook.URL
	settings.WebhookSecret = cfg.Webhook.Secret
}

func applyConfigShowFileDB(settings *configShowSettings, cfg *cliConfig) {
	if cfg.DB.Path != "" {
		settings.DBPath = filepath.Join(cfg.DB.Path, localDBFileName)
	}
}

func applyConfigShowEnvironmentSettings(settings *configShowSettings) error {
	applyConfigShowEnvironmentIdentity(settings)
	if err := applyConfigShowEnvironmentScanPolicy(settings); err != nil {
		return err
	}
	if err := applyConfigShowEnvironmentConnection(settings); err != nil {
		return err
	}
	applyConfigShowEnvironmentWebhook(settings)
	applyConfigShowEnvironmentDB(settings)
	return nil
}

func applyConfigShowEnvironmentIdentity(settings *configShowSettings) { // #nosec G101 -- this reads user-provided API key env values.
	if envServer := configShowEnvValue("PACKMON_SERVER"); envServer != "" {
		settings.Server = envServer
	}
	if envAPIKey := configShowEnvValue("PACKMON_API_KEY"); envAPIKey != "" {
		settings.APIKey = envAPIKey
		settings.APIKeyEnv = "PACKMON_API_KEY"
	}
}

func applyConfigShowEnvironmentScanPolicy(settings *configShowSettings) error {
	if envMode := normalizeModeString(os.Getenv("PACKMON_MODE")); envMode != "" {
		settings.Mode = envMode
	}
	if envFailOn := normalizeSeverityString(os.Getenv("PACKMON_FAIL_ON")); envFailOn != "" {
		settings.FailOn = envFailOn
	}
	if envTimeout := configShowEnvValue("PACKMON_TIMEOUT"); envTimeout != "" {
		parsed, parseErr := parseTimeoutSeconds(envTimeout)
		if parseErr != nil {
			return fmt.Errorf("PACKMON_TIMEOUT: %w", parseErr)
		}
		if _, err := timeoutSecondsDuration("PACKMON_TIMEOUT", parsed); err != nil {
			return err
		}
		settings.Timeout = parsed
	}
	if envEcosystems := configShowEnvValue("PACKMON_ECOSYSTEMS"); envEcosystems != "" {
		settings.Ecosystems = splitCSV(envEcosystems)
	}
	if envNoRepoMetadata := configShowEnvValue("PACKMON_NO_REPO_METADATA"); envNoRepoMetadata != "" {
		noRepoMetadata, err := configShowBoolEnv("PACKMON_NO_REPO_METADATA")
		if err != nil {
			return err
		}
		settings.SendRepoMetadata = !noRepoMetadata
	}
	return nil
}

func applyConfigShowEnvironmentConnection(settings *configShowSettings) error {
	if envCACert := clientCACertEnvValue(); envCACert != "" {
		settings.CACertFile = envCACert
	}
	if envInsecure := configShowEnvValue("PACKMON_INSECURE_ALLOW_HTTP"); envInsecure != "" {
		insecureHTTP, err := configShowBoolEnv("PACKMON_INSECURE_ALLOW_HTTP")
		if err != nil {
			return err
		}
		settings.InsecureHTTP = insecureHTTP
	}
	if envRequireRemote := configShowEnvValue("PACKMON_REQUIRE_REMOTE"); envRequireRemote != "" {
		requireRemote, err := configShowBoolEnv("PACKMON_REQUIRE_REMOTE")
		if err != nil {
			return err
		}
		settings.RequireRemote = requireRemote
	}
	return nil
}

func applyConfigShowEnvironmentWebhook(settings *configShowSettings) {
	if envWebhookURL := configShowEnvValue("PACKMON_WEBHOOK_URL"); envWebhookURL != "" {
		settings.WebhookURL = envWebhookURL
	}
	if envWebhookSecret := configShowEnvValue("PACKMON_WEBHOOK_SECRET"); envWebhookSecret != "" {
		settings.WebhookSecret = envWebhookSecret
	}
}

func applyConfigShowEnvironmentDB(settings *configShowSettings) {
	if envDBPath := configShowEnvValue("PACKMON_DB_PATH"); envDBPath != "" {
		settings.DBPath = filepath.Join(envDBPath, localDBFileName)
	}
}

func configShowEnvValue(key string) string {
	return strings.TrimSpace(os.Getenv(key))
}

func clientCACertEnvValue() string {
	if value := configShowEnvValue(clientCACertFileEnv); value != "" {
		return value
	}
	return configShowEnvValue(clientCACertLegacyFileEnv)
}

func configShowBoolEnv(key string) (bool, error) {
	value, _, err := strictEnvBool(key)
	return value, err
}

func printEnvVar(key string) {
	printEnvVarWithMask(key, false)
}

func printEnvVarMasked(key string) {
	printEnvVarWithMask(key, true)
}

func printEnvVarWithMask(key string, forceSecret bool) {
	v := os.Getenv(key)
	if v == "" {
		v = notSetPlaceholder
	} else if isURLSecretEnvVar(key) {
		v = logsafe.RedactURL(v)
	} else if isRegistryURLEnvVar(key) {
		v = redactRegistryEnvValue(key, v)
	} else if forceSecret || isSecretEnvVar(key) {
		v = maskSecret(v)
	}
	fmt.Printf("  %-25s %s\n", termtext.Sanitize(key)+":", termtext.Sanitize(v))
}

func configuredAPIKeyEnvVars(cfg *cliConfig) []string {
	if cfg == nil {
		return nil
	}
	seen := map[string]struct{}{
		"PACKMON_API_KEY": {},
	}
	keys := make([]string, 0, 1+len(cfg.Repos))
	add := func(key string) {
		key = strings.TrimSpace(key)
		if key == "" {
			return
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	add(cfg.APIKeyEnv)
	for _, repo := range cfg.Repos {
		add(repo.APIKeyEnv)
	}
	return keys
}

func isURLSecretEnvVar(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	return upper == "PACKMON_WEBHOOK_URL" || upper == "PACKMON_SERVER"
}

func isRegistryURLEnvVar(key string) bool {
	switch strings.ToUpper(strings.TrimSpace(key)) {
	case "PACKMON_NPM_REGISTRY_BASE_URL", "PACKMON_PYPI_API_BASE_URL",
		"PACKMON_RUBYGEMS_API_BASE_URL", "PACKMON_CARGO_REGISTRY_API_BASE_URL",
		"PACKMON_COCOAPODS_TRUNK_API_BASE_URL", "PACKMON_COMPOSER_REPOSITORY_BASE_URL",
		"PACKMON_GO_PROXY_URL", "PACKMON_MAVEN_REPOSITORY_BASE_URL",
		"PACKMON_DOCKER_REGISTRY_MIRRORS", "PACKMON_CRAN_MIRROR_URL",
		"PACKMON_PUB_HOSTED_URL", "PACKMON_HEX_API_BASE_URL",
		"PACKMON_NUGET_V3_BASE_URL", "PACKMON_CHOCOLATEY_FEED_URLS":
		return true
	default:
		return false
	}
}

func redactRegistryEnvValue(key, value string) string {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "PACKMON_GO_PROXY_URL" && strings.EqualFold(strings.TrimSpace(value), "off") {
		return "off"
	}
	if upper == "PACKMON_DOCKER_REGISTRY_MIRRORS" {
		return redactDockerRegistryMirrors(value)
	}
	if upper == "PACKMON_CHOCOLATEY_FEED_URLS" {
		return redactRegistryURLList(value)
	}
	return redactRegistryURL(value)
}

func redactDockerRegistryMirrors(value string) string {
	parts := splitCSV(value)
	if len(parts) == 0 {
		return redactedURLPlaceholder
	}
	for index, part := range parts {
		name, mirror, found := strings.Cut(part, "=")
		if !found || strings.TrimSpace(name) == "" {
			return redactedURLPlaceholder
		}
		redactedMirror := redactRegistryURL(mirror)
		if redactedMirror == redactedURLPlaceholder {
			return redactedURLPlaceholder
		}
		parts[index] = strings.TrimSpace(name) + "=" + redactedMirror
	}
	return strings.Join(parts, ",")
}

func redactRegistryURLList(value string) string {
	parts := splitCSV(value)
	if len(parts) == 0 {
		return redactedURLPlaceholder
	}
	for index, part := range parts {
		redactedURL := redactRegistryURL(part)
		if redactedURL == redactedURLPlaceholder {
			return redactedURLPlaceholder
		}
		parts[index] = redactedURL
	}
	return strings.Join(parts, ",")
}

func redactRegistryURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return redactedURLPlaceholder
	}
	parsed.User = nil
	parsed.Fragment = ""
	parsed.ForceQuery = false
	if parsed.RawQuery != "" {
		query, queryErr := url.ParseQuery(parsed.RawQuery)
		if queryErr != nil {
			return redactedURLPlaceholder
		}
		for name, values := range query {
			for index := range values {
				values[index] = "redacted"
			}
			query[name] = values
		}
		parsed.RawQuery = query.Encode()
	}
	return parsed.String()
}

func isSecretEnvVar(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	return strings.Contains(upper, "API_KEY") ||
		strings.Contains(upper, "SECRET") ||
		strings.Contains(upper, "TOKEN") ||
		strings.Contains(upper, "PASSWORD")
}

func valueOrDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func selectCLIConfigPath(localPath string) string {
	if strings.TrimSpace(localPath) != "" {
		return strings.TrimSpace(localPath)
	}
	if strings.TrimSpace(flagConfig) != "" {
		return strings.TrimSpace(flagConfig)
	}
	return ""
}
