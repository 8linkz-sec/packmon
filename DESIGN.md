# Packmon Design and Requirements

This document is the canonical product and architecture baseline for Packmon.
Use it to answer "how is this intended to work?" and to compare implementation
against intent during audits.

## Product Goal

Packmon detects vulnerable and malicious dependencies in developer repositories.
It must work as:

- a local CLI for developers;
- a central feed/API server for teams;
- a CI/CD scanner (exit codes plus JSON/SARIF/JUnit output; GitLab consumer
  template only);
- an automation component for N8N workflows.

The expected scale is internal organizational use: hundreds of developers and
tens of thousands of unique packages. Packmon is not designed as a public SaaS
or a public internet-facing API.

The canonical source repository and Go module path are
`github.com/8linkz-sec/packmon`; release metadata, the GitLab consumer
template, generated report links, and internal imports must use that namespace
consistently.

HTTP handlers and middleware own their persistence boundaries. API v1 scan/read,
feed-import, admin, API-key auth, and admin bootstrap code depend on small
consumer-owned store interfaces instead of the monolithic database store, so
unrelated persistence capabilities do not leak across subsystem boundaries.

## Primary Requirements

- Scan dependency lockfiles and supported manifest-like files across the
  canonical ecosystems.
- Accept explicit CycloneDX and SPDX SBOM files as package inventory inputs.
- Detect known vulnerabilities, malicious package findings, and configured
  supply-chain and lifecycle risk findings.
- Support remote server mode, local SQLite mode, and auto fallback mode.
- Produce human-readable terminal output and machine-readable JSON, SARIF, and
  JUnit files.
- Use stable exit codes for CI:
  - `0`: no findings;
  - `1`: blocking findings;
  - `2`: operational error;
  - `3`: findings below the blocking threshold (non-blocking; treated as a
    passing pipeline by the GitLab consumer template);
  - `4`: parser error, including partial lockfile/SBOM parse errors when no
    blocking finding has already failed the scan; `--list-packages` and
    `--outdated` have no findings, so any lockfile/SBOM parse error makes them
    exit `4` after they report the packages they could parse (terminal table
    and, for `--outdated --html`, the HTML report), and an inventory where
    nothing parsed exits `4` instead of reporting "No packages found." (no
    `--outdated` HTML report is written in that case);
  - `10`: internal bug.
- Treat malicious and active supply-chain risk findings as always blocking.
  Historical ReversingLabs malware-incident evidence is `LOW` reputation info
  and does not block by itself.
- Let teams configure vulnerability blocking thresholds. `NONE` disables
  vulnerability blocking only and requires explicit acknowledgement when saved
  from the admin settings UI.
- Keep CLI, API, and webhook scan result schemas aligned.
- Keep server feed data in PostgreSQL.
- Keep local CLI data in SQLite and sync it from the Packmon server only.
- Provide a web dashboard, package search, admin settings, feed status, queue
  management, manual advisories, and API-key management.
- Provide internal monitoring metrics and operational runbook coverage.

## Non-Goals

- Public SaaS multi-tenancy.
- User-account management beyond one shared admin login.
- Client-side direct synchronization from public vulnerability feeds.
- Treating SBOM-embedded vulnerability or VEX statements as authoritative scan
  findings.
- Server-side parsing of repository lockfiles from N8N or CI. Clients parse
  lockfiles and send package lists.
- Automatic database migrations on normal server startup.
- Startup feed-data reconciliation that is bounded, idempotent, and runs only
  after schema-version verification is not a schema migration. It must not alter
  database structure or be required to upgrade an old schema.
- Point-in-time database recovery or WAL archiving managed by Packmon.
- Replay protection for webhooks. This is intentionally omitted for internal
  tooling simplicity.
- First-party Kubernetes packaging. Operators that run Packmon on Kubernetes
  own those manifests, including migrations, secrets, TLS, health probes,
  network policy, backup scheduling, and rollout behavior.

## Repository Layout

- `cmd/packmon`: CLI entry point and commands.
- `cmd/packmon-server`: server entry point, migration command, dev/noop store.
- `internal/domain`: canonical domain models, severity, scan result schema.
- `internal/parser`: lockfile parsers and ecosystem registry.
- `internal/sbom`: CycloneDX/SPDX inventory parsing and Package URL mapping.
- `internal/scanner`: file discovery, scan orchestration, output writers,
  webhook delivery, local history integration.
- `internal/api/v1`: public API handlers.
- `internal/api/admin`: admin web/API handlers and form processing.
- `internal/server`: HTTP server setup and middleware.
- `internal/db/postgres`: server persistence and PostgreSQL queries.
- `internal/db/sqlite`: local CLI database and sync store.
- `internal/feed`: feed sync interfaces, manager, queue, and feed syncers.
- `internal/web`: public web UI handlers and embedded templates/assets.
- `internal/telemetry`: in-process counters and Prometheus text output.
- `api/openapi`: versioned API contract.
- `deploy`: N8N automation assets only.
- `docs/runbook.md`: operator backup, restore, upgrade, rotation, alerting,
  capacity, and incident response procedures.
- `docs/architecture`: supporting architecture diagrams.
- `docs/adr`: accepted architecture decision records and decision index.
- `docs/data-classification.md`: storage, sensitivity, and control map.
- `docs/deferred-scope.md`: fork-local deferred audit scope for surfaces not
  currently operated.
- `docker-compose.yml`: the repository-provided container deployment entry for
  local and internal self-hosted starts.

## Architecture

Packmon has two main runtime surfaces.

The CLI discovers lockfiles, parses explicit SBOM inventory files, applies
config and filters, and checks findings using either a remote server or the
local SQLite database. The CLI owns all repository filesystem access.
Parser diagnostics identify the parser/file, line or entry position, and a
generic reason; they do not echo raw dependency-file lines or malformed private
coordinates. Lockfile and SBOM parsers enforce input-size limits before parsing;
Dockerfile and Compose inventory collection has its own bounded input-size
policy for `--list-all` Docker image discovery, and the Chocolatey inventory
collector (`internal/chocolatey`) bounds `config.xml` package lists and
`choco install` script scanning the same way.

The server owns feed synchronization, normalized advisory storage, API checks,
admin UI, web UI, queue operations, and metrics. The server receives package
lists, not source code or lockfile contents.

```text
Developer repo
  -> packmon CLI
     -> parser registry
     -> SBOM inventory importer
     -> scanner/checker
     -> remote /api/v1/check or local SQLite
     -> table + JSON/SARIF/JUnit + optional webhook

Feeds
  -> feed syncers or N8N feed imports with feed-import secret
  -> PostgreSQL normalized tables
  -> /api/v1/check, /api/v1/sync, web UI, metrics
```

The companion system-boundary diagram is
`docs/architecture/system-context.mmd`. Accepted architecture decisions are
indexed in `docs/adr/README.md`.

## Deployment Architecture

Packmon's maintained deployment surfaces are intentionally narrow:

- `docker-compose.yml` starts PostgreSQL and the server for local and internal
  self-hosted deployments. Database migrations remain an explicit operator
  step with `docker compose run --build --rm packmon-migrate`; that manual
  service receives only database and logging environment values. The migrator
  records durable per-migration events in PostgreSQL so operators can audit
  which migrations started, finished, succeeded, or left the database dirty.
  The bundled PostgreSQL process preloads `pg_stat_statements`, computes query
  identifiers, records I/O timing, and emits bounded slow-query logs. External
  PostgreSQL operators must preload and pre-create the extension before schema
  migration 48; external Packmon application and migration roles remain
  non-superuser. A prerequisite failure is checked before migration state is
  marked dirty.
  Active malicious-package search uses partial covering indexes so broad and
  severity-filtered searches can aggregate the narrow index entries without
  scanning the wide finding heap. Those indexes are built concurrently by the
  explicit migration command. Because an interrupted concurrent build leaves
  an `INVALID` index that `IF NOT EXISTS` would keep, the migrator drops an
  `INVALID` index of the same name before every concurrent build of a
  no-transaction migration, fails the migration (dirty) unless the build left
  a valid index, and on every migrate run, before any pending migration,
  rebuilds concurrently any `INVALID` or missing index of an already applied
  migration (only the index build is rerun; a down migration that drops such
  an index also lowers the version, so a missing one is never intended; a
  missing index whose table is gone too is left alone). A
  failed repair aborts the run with the schema version clean. A
  dirty migration that only builds indexes concurrently with `IF NOT EXISTS`
  (049) is retry-safe: migrate still refuses the dirty database but names the
  retry path (clear its dirty marker, rerun migrate) instead of a backup
  restore. Dirty state is never cleared automatically.
- The auto-loaded local Compose override exposes `init-secrets` only through
  the dedicated `bootstrap` profile. Local secret initialization is a separate
  one-shot phase:
  `docker compose --profile bootstrap run --rm --no-deps init-secrets` writes
  `.env`, then a new `docker compose up --build` invocation reloads that file
  before starting PostgreSQL, migrations, and the server. Plain
  `docker compose up` never includes the secret writer, and a bootstrap
  container cannot change values Compose already interpolated for its current
  invocation.
- `docker-compose.server.yml` is the self-contained production Compose model
  (no base or override file). It keeps PostgreSQL and `packmon-server` on
  `restart: unless-stopped` while the one-shot `packmon-migrate` and
  `packmon-backup` jobs use `restart: "no"`, and passes the same
  `PACKMON_SERVER_PORT` expression into the container that it uses for both
  sides of the loopback port mapping, so the published container port and the
  in-container listener cannot diverge. Both Compose models likewise resolve
  `PACKMON_SERVER_STOP_GRACE_PERIOD` once for the server container environment
  and `stop_grace_period`; the production model also resolves
  `PACKMON_SERVER_SHUTDOWN_TIMEOUT` explicitly instead of accepting a
  conflicting service `env_file` value. Server startup rejects a configured
  stop grace that is less than the shutdown timeout plus the five-second
  hard-exit buffer. The stop-grace variable is optional outside these Compose
  models.
- In both Compose models the server's feed working directory
  (`PACKMON_FEED_DATA_DIR`, `/data/feeds` in the container; the production file
  pins this value) is backed by the named `feed-data` volume
  (`<project>_feed-data`). The image creates `/data/feeds` owned by the
  non-root `packmon` user and Docker seeds a new named volume from it, so the
  server can write there. It holds the git checkouts of the GHSA advisory
  database and the OpenSSF malicious-packages repository. Losing it is not a
  correctness problem -- the next sync re-clones, so the volume is not part of
  the PostgreSQL backup -- but a first clone of the advisory database
  transfers and checks out roughly 350k files, so an unbacked directory turns
  every container recreation into the slowest and most failure-prone
  operation the server performs.
- `deploy/n8n` contains workflow templates that call the Packmon server over
  authenticated HTTPS APIs. Command-node templates use environment variables
  and path-minimized webhook responses and write no scan or report artifacts:
  `deploy/n8n/on-demand-scan.sh` validates `PACKMON_SERVER`,
  `PACKMON_API_KEY`, and a relative, traversal-free `PACKMON_SCAN_PATH`, then
  runs `packmon scan` in `--mode remote --require-remote` with no output-file
  flags. Packmon does not operate an n8n service. Operators that use the local
  CLI command templates provide a self-hosted n8n runtime matching
  `deploy/n8n/command-runtime.json`: the reviewed, digest-pinned n8n 2.46.6
  image enables Execute Command while Local File Trigger remains excluded and
  environment access from expressions and Code nodes remains blocked. The same
  policy applies to every main, worker, and webhook process that loads or
  executes the workflows. The templates remain disabled until the operator has
  reviewed that runtime and its mounts, credentials, and network policy. The
  weekly maintenance template keeps environment access blocked: its
  edition-independent Edit Fields node supplies one workflow-local
  `metricsUrl` string, empty by default, and the HTTP Request node reads that
  field rather than process environment.
- The first-party GitHub Actions workflows and the hosted release pipeline
  were removed in August 2026 (internal deployment, no hosted CI);
  `ci/gitlab/.packmon-scan.yml` remains only as an unoperated consumer
  template whose delivery hardening is deferred. Build, test,
  lint, and security gates run locally via the verification gate in
  `CONTRIBUTING.md`. Release binaries are built locally from source; the container
  images ship `SECURITY.md` and `LICENSE` (Apache-2.0) but no third-party
  notice files.
- The maintained Dockerfile and Compose model default the Go builder and Alpine
  runtime images to their line tags without a digest (`golang:1.27-alpine`,
  `alpine:3.24`), so every fresh or `--pull` build takes the line's current
  image and its security fixes; a new Go or Alpine line is a deliberate bump.
  The Chainguard PostgreSQL default stays digest-pinned because the public
  registry publishes no `18` line tag and `latest` would move PostgreSQL majors
  under an existing data volume. `PACKMON_GO_BUILDER_IMAGE`,
  `PACKMON_ALPINE_RUNTIME_IMAGE`, and `PACKMON_POSTGRES_IMAGE` let operators
  substitute internal registry mirrors without changing the supported
  deployment path.

The server process still supports containerized and orchestrated operation, but
the repository no longer maintains first-party Kubernetes deployment packaging.
Teams choosing Kubernetes must provide their own manifests or platform
templates and keep them aligned with Packmon's operational invariants:

- run `packmon-server migrate` as an explicit operator step before server
  rollout;
- provide PostgreSQL and keep its backup/restore lifecycle outside the
  application data path;
- give `PACKMON_FEED_DATA_DIR` durable storage that survives pod replacement,
  so feed syncs stay incremental instead of re-cloning the git-backed feeds;
- configure in-app TLS or a trusted TLS-terminating proxy before production
  startup; the local insecure HTTP override is limited to loopback and makes
  the main listener bind to `127.0.0.1` unless local Docker explicitly uses
  container bind mode with host-loopback port publishing;
- keep metrics local or protect non-local metrics exposure with network
  controls;
- provide secrets through the platform's secret-management mechanism;
- size replicas, readiness/liveness probes, shutdown grace, and background
  workers according to the single-server architecture unless a separate HA
  design is added.

## Supported Ecosystems

The canonical ecosystem identifiers are lowercase:

```text
npm, pypi, go, maven, cargo, nuget, composer, gem, pub,
cocoapods, swiftpm, hex, cran, actions, docker, chocolatey
```

The `/api/v1/check` scan contract accepts the vulnerability/malware scan
ecosystems in that list except the inventory-only ecosystems `docker` and
`chocolatey` (`domain.Ecosystem.InventoryOnly`). Those two are canonical
metadata-only inventory ecosystems for CLI reports, not server-side
vulnerability-scan ecosystems: their rows are collected after the scan
pipeline, never enter the scan package collection, are rejected by
`/api/v1/check` and manual advisories, and are absent from every feed mapping.
CLI ecosystem filters from flags, environment, project config, or repo config
are normalized and validated against this list before scanning; `docker` and
`chocolatey` are accepted only for `--list-all` inventory filtering.

Feed-specific names must be mapped into this enum at the import boundary.
Package identities are canonicalized anywhere they cross a scan, feed, sync,
or storage boundary (`packageid.NormalizeName`). Surrounding whitespace is
trimmed for every ecosystem. NuGet package IDs are lowercased. GitHub Actions
`owner/repo` names (ecosystem `actions`, also spelled `github actions`) are
lowercased. PyPI package names use PEP 503 normalization: lowercase and
replace each run of `.`, `_`, or `-` with a single `-`. Other ecosystem names
preserve their registry casing unless a specific ecosystem rule is added. The
PostgreSQL startup package-name repair folds legacy rows into this canonical
identity for every ecosystem. NuGet version matching follows NuGet's
case-insensitive prerelease-label behavior for both ecosystem ranges and
explicit affected-version lists. Chocolatey packages are NuGet packages:
inventory IDs are lowercased and their versions compare under the same NuGet
rules (`internal/version` dispatches `chocolatey` to the NuGet comparator).
The `/api/v1/check` `ScanPackage` boundary measures the decoded raw `name` and
`version` before that normalization: names may contain at most 512 Unicode code
points and versions at most 256 Unicode code points. Surrounding whitespace
counts toward those limits and is trimmed only after the raw values pass
validation. Package-detail and refresh path/query inputs retain their existing
UTF-8 byte limits; these non-`ScanPackage` limits are not OpenAPI `maxLength`
semantics.
SwiftPM packages are identified by OSV/PURL SwiftURL name
(`host/owner/repo`, without URL scheme or `.git`) when `Package.resolved`
provides a repository location. URL userinfo and non-HTTP(S) repository
schemes are not used as package identity. The host of an `http(s)` URL, an
SCP-like remote (`user@host:path`), or a bare `host/path` location must be a
valid DNS hostname (non-empty labels of ASCII letters, digits, and hyphens,
no leading or trailing dot or hyphen; bare hosts also need a dot, and
`http(s)` URLs may also use an IPv6 literal); otherwise the location is
ignored and the pin's identity is used. As in Git, a location with a slash
before its first colon is a local path, not an SCP-like remote. SwiftPM
latest-version lookup is
limited to canonical public Git host identities on the built-in allowlist
(`github.com`, `gitlab.com`, and `bitbucket.org`) plus trusted operator
hostnames configured through `PACKMON_SWIFTPM_GIT_ALLOWED_HOSTS` or
`registries.swiftpm_git_allowed_hosts`; full URLs, SCP-like remotes, local
paths, IP/localhost-style identities, and non-allowlisted hosts are reported as
unknown. Git lookup arguments are passed after Git's end-of-options delimiter,
and SwiftPM remotes are always constructed as `https://host/path.git` rather
than copied from lockfile text. GitHub Actions workflow references are identified as
`owner/repo` from external `uses: owner/repo@ref` entries under
`.github/workflows/`; owner/repo casing is normalized to lowercase because
GitHub repository paths are case-insensitive for advisory matching.

## CLI Behavior

`packmon scan` is the primary command. It discovers supported lockfiles up to a
configured depth, parses packages from lockfiles and explicit SBOM inputs,
filters ignored ecosystems/packages, and checks findings.

Important behavior:

- stdout is human-readable unless `--quiet` is used. `--quiet` suppresses
  routine stdout, but trust-changing warnings such as auto-mode local fallback
  and partial parse errors still go to stderr. `--outdated --quiet` without
  `--html` has no output to produce, so it skips the registry lookups, but it
  still discovers and parses the inventory: parse warnings go to stderr and
  discovery, parser, and partial-parse failures keep their exit codes (`2` /
  `4`) instead of exiting `0` unchecked.
- Canonical `ScanResult.feed_status` is a compact machine-readable status:
  `healthy`, `degraded`, or `error`. Parser and operational failure details are
  carried in optional `scan_error`; partial inventory details remain in
  `parse_errors`.
- Canonical `ScanResult.block_threshold` records the effective
  vulnerability/lifecycle severity threshold used for `findings_blocking`.
  Malicious and active supply-chain risk findings still block independently of
  that threshold; historical ReversingLabs malware-incident evidence is `LOW`
  reputation info and does not block by itself.
- The CLI's own `--fail-on` threshold is authoritative for the CLI result in
  every mode. In `remote` mode (and auto mode served remotely) the CLI takes the
  server's findings but recomputes `findings_blocking` locally from them with
  its `--fail-on` value and records that value as `block_threshold`; the
  server's `findings_blocking` and `block_threshold` are not carried over. The
  CLI exit code, CLI JSON/SARIF/JUnit/HTML output, and CLI-sent webhooks
  therefore follow `--fail-on`. The server's effective threshold
  (`PACKMON_BLOCK_THRESHOLD` or the admin runtime setting) applies only to the
  server's own `POST /api/v1/check` response and its scan log, so the two can
  differ for the same scan.
- Auto mode reports the actual execution path in `ScanResult.mode`: successful
  server-backed checks report `remote`, while local fallback reports `local`.
- Discovery failures for in-scope files or directories are operational errors;
  unsupported, hidden, vendor, and configured depth-excluded paths are the only
  discovery skips that may be silent.
- JSON, SARIF, JUnit, and HTML reports are written with explicit output-file
  flags. Report outputs are opened through the private output-file helper so
  new files are created with `0600` permissions and existing broader-mode files
  are tightened back to `0600` when overwritten. `--html <path>` writes a
  single self-contained report with no external assets or external JavaScript.
  Findings are grouped by type (Malicious ->
  Supply-Chain/EOL -> Vulnerabilities -> Lifecycle -> Reputation info when
  present), severity-sorted within each group, and each vulnerability/EOL
  finding links to its source. A scan with zero findings still produces a clean
  "all clear" report only when scan coverage is healthy. SARIF, JUnit, and HTML
  artifacts include diagnostics for degraded feed status, local database
  staleness, and partial parse errors so artifact-only CI consumers can
  distinguish clean results from incomplete coverage. SARIF marks parser and
  operational scan failures as unsuccessful invocations with error-level
  notifications; JUnit reports them through errored diagnostic suites. SARIF
  finding results include a source artifact location pointing at the lockfile
  or explicit SBOM path that produced the package so GitHub Code Scanning can
  display the alert. Like the other file outputs, `--html` only works when
  scanning a single target.
- `--include-dev` includes dependencies marked as dev/test scope.
- `--no-repo-metadata` omits the optional repository name from remote
  `/api/v1/check` requests and webhooks. `PACKMON_NO_REPO_METADATA=true` and
  `.packmon.yaml` `send_repo_metadata: false` provide the same privacy opt-out.
- Git hooks: apart from writing the managed hook file itself, neither
  `packmon hook install` nor a hook run may write repository data, generated
  files, lockfiles, configuration, or Git metadata; the hook's work is
  read-only for the repository. The managed hook runs
  `packmon scan . --hook --fail-on <threshold> --quiet`. A destination is
  inside the repository when it resolves into the work tree, the Git
  directory, or the Git common directory: relative paths resolve against the
  working directory (the repository for a hook run), symlinks are followed
  (a dangling symlink by its target path, and a link that lives in the
  repository counts as inside), and the deepest existing ancestor is also
  compared by file identity (`os.SameFile`) so case-insensitive filesystems
  cannot bypass the check. For such destinations `--hook`:
  - skips a config-derived report destination (`output.file`) with one stderr
    warning, also under `--quiet`, and still runs the gated scan, because a
    relative user-global `output.file` would otherwise block every commit;
  - fails with exit code `2` before scanning for an explicit `--output-json`,
    `--output-sarif`, `--output-junit`, or `--html` path;
  - fails with exit code `2` before scanning when the scan opens the local
    database (local checker or history) and its directory (`PACKMON_DB_PATH`,
    `db.path`, or the default `~/.packmon/db`) is inside, or when the home
    directory is unknown and neither override is set (see "Local SQLite
    Mode").

  Destinations outside the repository are still written. With several
  targets, the single-target rule for report outputs applies to what is left
  after the skip. `--hook` cannot be combined with `--list-packages`,
  `--outdated`, `--list-all`, or `--auto-sbom`.
  `packmon hook status` reports a managed hook without `--hook` (installed by
  an older version) as outdated; `packmon hook install` rewrites it. Git may
  resolve the hooks directory outside the work tree, but install refuses a
  live or dangling symbolic link at the final hook entry before reading its
  managed marker, writing it, or changing its mode. The link and its referent
  stay unchanged; regular managed hooks are updated and regular custom hooks
  keep the existing refusal behavior. Uninstall treats only a missing hook
  entry as absent; any other inspection failure exits operationally before
  reading the marker. Inspection and removal failures never report a skip,
  absence, or successful removal for that entry.
- Timeouts (`--timeout`, `PACKMON_TIMEOUT`, config `timeout`, and
  `repos[].timeout`) are whole seconds from 1 through 9223372036, the largest
  value that fits a Go `time.Duration`. `scan`, `config show`, and `db sync`
  reject larger values with a configuration error, and config files that set
  them fail to load, instead of overflowing into a negative or near-zero HTTP,
  SBOM-generation, registry lookup, or sync deadline.
- Unknown `--ecosystems` values are configuration errors, not empty successful
  scans. The same validation applies to `PACKMON_ECOSYSTEMS` and
  `.packmon.yaml` ecosystem filters.
- `--repo <name>` uses the same configured repository target for normal scans,
  `--list-packages`, `--outdated`, and `--list-all`. Inventory/reporting views
  that produce a single package table or report reject multi-target `--all`
  runs instead of silently choosing one target.
- `--list-all` keeps the findings scan scope identical to a normal scan:
  dev/test packages are checked only when `--include-dev` is set. Its package
  inventory section still lists every detected package by default and annotates
  source (`lockfile`, `sbom`, `dockerfile`, `compose`, `config.xml`,
  `choco-install`), scope (`runtime`,
  `dev`, `ci`, `sbom`, `build`), relation (`direct`, `transitive`,
  `workflow`, etc.), npm `via` roots, and
  optional/peer flags. HTML reports
  omit the noisy `Via` and `Flags` columns, keep full source paths out of
  package rows, and render a deduplicated "Checked Inventory Sources" section
  at the bottom for lockfiles, SBOMs, Docker inventory files, and Chocolatey
  inventory files. Source paths in the list-all and `--outdated` HTML reports
  show inside the scan root as root-relative paths; every other absolute path,
  including a Windows drive, UNC, or drive-rooted (`\Users\...`) path on a
  Linux host and a POSIX or drive-rooted path on Windows, shows only its final
  segment. The HTML
  "Packages Needing Attention" section is scoped to genuine security and
  lifecycle findings only: current ReversingLabs malware/removed-package
  findings, supply-chain-risk findings, lifecycle (end-of-life) findings,
  vulnerability findings (including those with a known fix), and non-blocking
  historical ReversingLabs incident context as `LOW` `Reputation info`.
  Packages that are merely outdated (an available update with no security or
  lifecycle finding) and unknown latest-status rows are not listed there.
  Every package whose resolved status is `Update available` is instead shown in
  a visible "Available Updates" table immediately after Security Findings and
  remains present in "All Packages"; the summary update count and table rows
  share the same canonical set. Summary badges provide in-page navigation to
  the corresponding unfiltered report sections: total, unknown, and scope
  counts lead to "All Packages", vulnerability counts lead to Security
  Findings, and a non-zero update count leads to "Available Updates". The
  zero-update badge remains non-interactive because that empty section is not
  rendered. The report never filters findings by
  the `--fail-on` threshold, so it carries no fail-on footer and no per-finding
  detail row that could imply such filtering. Finding-derived states such as
  `Malicious`, `Removed`, `Supply-chain risk`, `Lifecycle`, and `Reputation
  info` override general latest-version status. Vulnerability findings with a
  known fix or update path render as `Update available`; only vulnerability
  findings without a known update path render as `Vulnerable`, and a package
  with a security finding is never shown as merely `Up-to-Date`. Security
  finding advisories link to canonical external reports when available, and each
  finding's severity renders as a compact, color-coded badge (small font, tight
  padding). Long
  digest values are shown without their algorithm prefix and truncated to 17
  characters with `..` in the visible table; a compact icon-only
  copy-to-clipboard control placed before the value exposes the full digest.
  JSON, SARIF, and JUnit output flags still
  write the standard scan result when used with `--list-all`; `--html` writes
  the combined list-all HTML report. `--list-all-offline` preserves the
  findings scan and full package inventory but disables the external
  latest-version and Docker registry digest lookups for the inventory section;
  those rows are reported with unknown latest status.
- `--sbom <file>` can be repeated to add CycloneDX JSON/XML or SPDX JSON
  package inventory to scans, `--list-packages`, and `--outdated`.
- SBOM input contributes package coordinates only. Embedded SBOM
  vulnerability, VEX, license, and provenance assertions are not used as
  authoritative Packmon findings. CycloneDX dependency edges are used as
  package graph metadata for scope, relation, `via`, and parent-aware npm
  update resolution.
- `--auto-sbom` detects Go, npm, PyPI, and Maven manifests, invokes the
  matching local ecosystem tooling, validates CycloneDX JSON output, and
  appends the generated SBOM files to the normal scan input. Go modules are
  converted from `go list -mod=readonly -m -json all` output with
  `GOWORK=off`; versioned Go module replacements are emitted under the
  replacement module path/version with original module metadata preserved as
  CycloneDX properties, while local-path replacements keep the original module
  identity and record the replacement path because they have no registry
  version. npm, PyPI, and Maven use CycloneDX generators. `--sbom-only`
  generates SBOM files without running a scan; `--keep-sbom <dir>` keeps
  generated files as timestamped snapshots so repeated runs do not overwrite
  previous SBOMs; `--install-tools` may install missing pinned generator tools
  where automatic installation is supported. Pinned generator versions are
  `cyclonedx-npm` 7.0.1, `cyclonedx-bom` 8.0.1, and
  `cyclonedx-maven-plugin` 2.9.3. The npm and PyPI generators are passed
  `--spec-version 1.6`, the Maven plugin `-DschemaVersion=1.6`, and the Go
  generator writes 1.6, so every generated SBOM uses CycloneDX 1.6 regardless
  of a generator's own default (`cyclonedx-npm` 7 defaults to 1.7). Existing
  PATH tools for npm and PyPI are version-checked before use. Manifest reads,
  generator output capture, and
  generated-SBOM validation are size-bounded, and cleanup failures are returned
  as operational errors instead of being silently ignored. The Go generator
  captures `go list` stdout as data separately from the bounded stderr
  diagnostics under the generated-SBOM size cap, so large module lists are
  neither truncated by the small diagnostic bound nor interleaved with
  stderr; exceeding the data cap fails the generation explicitly. When
  `cyclonedx-npm` fails because `npm ls` reports dependency-tree problems
  (`ELSPROBLEMS`) and every reported problem is a `missing:` dependency of a
  package the lockfile marks optional (e.g. bundled dependencies of an optional
  platform package that npm never records in the lockfile), the npm generator
  retries once with `--ignore-npm-errors` and logs a warning naming the
  manifest and the reported packages. Invalid or extraneous packages, missing
  dependencies of required packages, an unreadable lockfile, any other
  generator failure, or a failed retry still abort. Generation runs local
  external toolchains and may cause those toolchains to contact package
  registries.
- config precedence is flags, environment, project `.packmon.yaml`, user-global
  `~/.packmon/config/packmon.yaml`, defaults for non-sensitive scan policy.
  For `packmon config init`, a destination entry that already exists when
  config init checks it, including a dangling symlink, is rejected before
  directory creation/write. The final destination leaf is then created
  exclusively, so a file or leaf symlink that appears after the check is
  rejected with the same existing-destination result instead of being
  overwritten or followed.
  Each explicit, user-global, or auto-discovered project config file may contain
  at most one YAML document. An empty, zero-document stream remains an allowed
  no-op; any additional valid, empty, or malformed document rejects the whole
  file before config layering or normalization.
  Auto-discovered project config is untrusted for credential/server/webhook/DB
  routing and local write-destination fields (`server`, `api_key`,
  `api_key_env`, `cacert`, `insecure_allow_http`, `require_remote`, webhook
  URL/secret, `output.format`/`output.file`, and `db.path`); those values must
  come from flags, environment, user-global config, or an explicit `--config`.
  It may preserve `send_repo_metadata: false` as a privacy opt-out but cannot
  re-enable repository metadata disabled by a higher-precedence source or by
  the trusted user-global config. A project `repos:` list replaces the
  user-global list, but a project entry that refers to a user-global entry
  (matched by name, then by path) inherits that entry's routing (`server`,
  `api_key`, `api_key_env`, webhook), and it inherits `send_repo_metadata:
  false` from every user-global entry that matches it by name or by path; the
  project entry keeps its own name, path (the project path wins on a name
  match), and scan policy.
  CLI errors for remote scans and local DB sync may show redacted server URL
  context only: scheme, host, and a generic path marker without userinfo,
  query, fragment, or full path. User-visible CLI error snippets are truncated
  at UTF-8 code point boundaries so non-ASCII server diagnostics are not
  corrupted.
- local history is stored compactly in SQLite for report/dashboard features and
  is enabled by default. It records repository name, branch, commit SHA when
  available, scan timestamp, package/finding counts, finding IDs, and finding
  severities. `PACKMON_HISTORY_ENABLED=false` disables recording and
  `PACKMON_HISTORY_MAX_SCANS_PER_REPO` controls per-repository retention
  (`100` by default, `0` disables count-based cleanup).
  `PACKMON_HISTORY_MAX_AGE` controls automatic age-based cleanup (`2160h`, 90
  days by default; `0` disables age-based cleanup). Invalid history retention
  values fail closed before recording a scan. `packmon history clear` requires
  `--force` for unfiltered deletion; date-only `--before` cutoffs are
  interpreted as UTC dates and reported that way.
- stale local DB data produces warnings but does not block scans by itself.
  Once local DB age exceeds `PACKMON_DB_WARN_AFTER_DAYS` (default `7` days),
  CLI diagnostics and the local dashboard must show a visible stale-data warning
  to all dashboard viewers. If freshness cannot be determined, scan diagnostics
  treat coverage as stale or unknown instead of silently healthy.
- remote scans and webhooks send the repository name by default and never send
  branch or commit metadata. `--no-repo-metadata`,
  `PACKMON_NO_REPO_METADATA=true`, or `send_repo_metadata: false` omit even the
  repository name. Server scan logging persists only a bounded, path-minimized
  repository name when clients send one. Branch, commit, and raw User-Agent
  values are not retained in new scan-log rows; authenticated Packmon scan
  requests may retain only the bounded normalized client version.
- webhook envelopes include the canonical scan result and, when available, only
  the repository name. Branch and commit metadata are not forwarded to webhook
  receivers. Webhook delivery requires HTTPS except for loopback HTTP receivers
  used by local tooling.
- `--outdated` uses free public registry metadata for every canonical
  ecosystem where a package version can be resolved. Private registries,
  branch pins, commit-only pins (except GitHub Actions SHA pins, below), and
  unavailable upstream metadata are reported as unknown rather than failing
  the scan. Its terminal and HTML reports include
  the same package provenance columns (`scope`, `relation`, `via`, and flags)
  as `--list-all`. The `--outdated` HTML report also carries the list-all
  report's warning lines below its summary badges, capped at five with one
  "N additional warnings were omitted from the top of this report." line: an
  "Inventory incomplete: N files could not be parsed: ..." line that names
  each unparsed lockfile or SBOM by file name only (no directory, no parser
  detail; the full diagnostics stay on stderr), followed by the registry
  lookup warnings for refused or failed requests, oversized responses, and the
  consecutive-failure breaker, worded as in the list-all report. A run without
  such warnings renders no warning lines. For npm transitive packages with known
  immediate parents,
  Packmon resolves the highest version allowed by the parents' dependency
  ranges and does not report a registry-latest major as an actionable update
  when the parent range cannot select it. GitHub Actions pinned by commit SHA
  are never compared as version strings. When the workflow carries the
  conventional version comment (`uses: owner/repo@<sha> # v1.2.3`, as written
  by Dependabot, Renovate, and pinact), that declared version decides the
  update status without git traffic, provided it is at least as precise as the
  latest tag (`# v4` alone falls through). Otherwise the pin is compared with
  the dereferenced latest tag commit: a match is current, a confirmed mismatch
  is an available update, and an unresolvable tag is reported as unknown. Tag
  dereferences are memoized per remote and tag within one run. Go inventory
  suppresses stale `go.sum` versions when `go.mod` or a generated Go SBOM
  provides the selected module version. SwiftPM identities
  outside the canonical public-host format are treated as unknown instead of
  being passed to Git. Package-manager source provenance from npm
  `resolved` URLs, requirements index options, Cargo sources, Bundler remotes,
  CocoaPods spec repos, Composer `source`/`dist` URLs, renv source/repository
  fields, pub hosted URLs, Maven repositories, and Hex `mix.lock` repository
  names is retained only inside the local CLI. When that provenance points
  outside the ecosystem's public default registry, `--outdated` and the
  `--list-all` freshness phase return unknown latest status without querying
  the public registry for that package name. npm, PyPI, RubyGems, Cargo,
  CocoaPods, Composer, Go, Maven, CRAN, Pub, Hex, and NuGet packages can use an
  operator-configured trusted latest-version mirror. `PACKMON_NPM_REGISTRY_BASE_URL`
  points npm latest and metadata checks at an npm registry-compatible base such
  as `https://npm-mirror.example/registry`; `PACKMON_PYPI_API_BASE_URL` points
  PyPI freshness checks at a JSON API-compatible base such as
  `https://pypi-mirror.example/pypi`; `PACKMON_RUBYGEMS_API_BASE_URL` points
  RubyGems checks at a gems API-compatible base such as
  `https://rubygems-mirror.example/api/v1/gems`;
  `PACKMON_CARGO_REGISTRY_API_BASE_URL` points Cargo checks at a crates.io
  API-compatible base such as `https://cargo-mirror.example/api/v1/crates`;
  `PACKMON_COCOAPODS_TRUNK_API_BASE_URL` points CocoaPods checks at a trunk
  API-compatible base such as `https://cocoapods-mirror.example/api/v1/pods`;
  `PACKMON_COMPOSER_REPOSITORY_BASE_URL` points Composer checks at a
  Packagist p2-compatible base such as `https://composer-mirror.example/p2`;
  `PACKMON_GO_PROXY_URL` points Go module freshness checks at a single module
  proxy root such as `https://go-proxy.example`, and `off` disables Go
  latest-version lookups without using direct VCS fallback;
  `PACKMON_MAVEN_REPOSITORY_BASE_URL` points Maven checks at a Maven repository
  root such as `https://maven-mirror.example/repository/maven-public`;
  `PACKMON_SWIFTPM_GIT_ALLOWED_HOSTS` extends SwiftPM Git freshness to trusted
  self-hosted or mirrored bare hostnames without accepting raw repository URLs;
  `PACKMON_CRAN_MIRROR_URL` points CRAN checks at a CRAN mirror root such as
  `https://cran-mirror.example`; `PACKMON_PUB_HOSTED_URL` points Pub checks at
  a hosted Pub API root such as `https://pub-mirror.example`;
  `PACKMON_HEX_API_BASE_URL` points Hex freshness checks at a Hex
  API-compatible base such as `https://hex-mirror.example/api`;
  `PACKMON_NUGET_V3_BASE_URL` points NuGet freshness checks at a v3
  flat-container-compatible base such as
  `https://nuget-mirror.example/v3-flatcontainer`;
  `PACKMON_CHOCOLATEY_FEED_URLS` (comma-separated) or
  `registries.chocolatey_feed_urls` (ordered YAML list) names the NuGet v2
  OData feeds queried for Chocolatey inventory rows, replacing the default
  `https://community.chocolatey.org/api/v2`; the first feed that knows the
  package answers, so private feeds such as the FLARE-VM `vm-packages` MyGet
  feed must be listed explicitly (before or after the community feed).
  crates.io lookups use an identifying Packmon User-Agent and are serialized at
  one request per second; Chocolatey feed requests are serialized at two per
  second. The lookup phase announces an upfront duration
  estimate that accounts for the slower crates.io and Chocolatey rates when
  those packages dominate the inventory, and prints a `done/total` progress
  line every 10 seconds until the phase completes (suppressed by `--quiet`).
  The phase itself has no deadline; `--timeout` bounds each registry request
  from the moment it leaves the rate limiter, so time spent queued behind
  other lookups does not count against it. A lookup abandoned in the queue
  for any reason other than a user cancellation counts as a refused request.
  Registry response bodies are read up to a fixed limit: 512 KiB by default,
  4 MiB for Packagist, and 16 MiB for PyPI and for npm metadata. npm range
  resolution requests the abbreviated install document
  (`Accept: application/vnd.npm.install-v1+json`), which carries the
  dist-tags, versions, and dependency maps the resolver reads; a registry
  without it returns the full packument, which decodes into the same fields.
  A response over its limit is discarded, not partially parsed. Lookup
  failures are reported on stderr and in the list-all HTML hint by kind:
  refused or failed requests (rate limits, server errors, network errors,
  timeouts) advise rerunning, raising `--timeout`, or using a mirror, while
  discarded oversized responses are reported separately because neither a
  rerun nor more time changes them.
- `--list-all` also inventories Docker image declarations from `Dockerfile`,
  `Dockerfile.*`, `docker-compose.yml`, `docker-compose.yaml`, `compose.yml`,
  and `compose.yaml`. Docker rows use ecosystem `docker`, show declared
  tags/digests, record their package source as `dockerfile` or `compose`, and
  resolve public registry manifest digests best-effort for the built-in public
  registry allowlist. Trusted operator config may route supported public
  registry hosts through explicit Docker registry mirrors with
  `PACKMON_DOCKER_REGISTRY_MIRRORS` or `registries.docker_registry_mirrors`.
  Unsupported registries, unsafe token realms, and
  loopback/private/link-local public-registry targets degrade to `unknown`
  without sending a registry request. `--list-all-offline` skips this registry digest phase. If
  the local Docker CLI can inspect the declared image, Packmon compares the
  local repo digest of that repository and tag with the current registry
  digest and marks `UPDATE yes`, `-`, or `unknown`; several installed tags of
  one repository are compared separately.
- Docker image inventory is not a container-layer vulnerability scan. Packmon
  does not pull images, scan OS packages inside images, or read private
  registry credentials as part of `--list-all`; `/api/v1/check` rejects
  `ecosystem: "docker"` packages for the same reason.
- `--list-all` also inventories Chocolatey package declarations: FLARE-VM /
  VM-Packages style `config.xml` files (root `<config>` element with a
  `<packages><package name="..."/>` list, identified by content so unrelated
  `config.xml` files are ignored silently; a malformed or truncated file is a
  parse error only once a `<packages>` section directly under `<config>` has
  been read). A second top-level element after that identification, or
  non-whitespace character data after the identified root closes, is a generic
  parse error that discards every parsed package row. Trailing whitespace
  remains valid, and text inside the root or after an unrelated config document
  remains ignored. Chocolatey inventory also reads `choco install|upgrade` /
  `cinst` / `cup` command lines in `.ps1`, `.psm1`, `.bat`, and `.cmd`
  scripts. Directory discovery prunes hidden directories except `.github` and
  the common dependency caches `node_modules`, `vendor`, and `__pycache__`.
  These policy names match case-insensitively only on Windows; discovered paths
  retain their filesystem spelling on every platform. Rows use ecosystem
  `chocolatey`, source `config.xml` or
  `choco-install`, scope `runtime`, relation `declared`, and lowercase
  package IDs. A `--version` pin is compared with the feed's latest release
  under NuGet version rules; entries without a version (config.xml always
  installs latest) show INSTALLED `-`, the feed's latest version, UPDATE
  `unpinned`, and the `unpinned` flag, and are never counted as available
  updates. A script `choco` verb counts only in command position (line start,
  after an unquoted command separator, or after `call` / `sudo`). In `.ps1` /
  `.psm1` files the separators are `;`, `|`, `&`, `(`, `)`, `{`, `}`, and
  `=`, so the bodies of `if (...) { ... }`, `foreach (...) { ... }`,
  `try { ... }` and similar blocks are in command position; in `.bat` /
  `.cmd` files they are only the cmd.exe separators `&`, `&&`, `||`, `|` and
  the block parentheses `(` / `)`, while `;`, `{`, `}`, and `=` are ordinary
  argument text. As in cmd.exe, a batch `(` opens a block only where a
  command starts (also as a `for` set and after an `@` prefix, as in `@(`),
  and a `)` closes one only while a block is open, which a multi-line block
  keeps open across lines; any other parenthesis is argument text, so
  `echo Installing (x86) choco install a` is one `echo` command, a
  `^"...^"` group keeps its parentheses, and an unbalanced `)` outside any
  block starts nothing. The attached forms `)else(`, `do(`, and `in(`, which
  cmd.exe rejects as a syntax error, are tolerated and conservatively read as
  block openers. A caret-escaped blank inside an `if` condition stays part of
  its operand, as cmd.exe reads it, so
  `if exist C:\Program^ Files\Git (choco install git)` reports `git`. Batch
  files also hand command position on after a
  `for ... in (...) do` header (the loop set is data, not commands), after
  the condition of `if` (`exist`, `defined`, `errorlevel`, `cmdextversion`
  with their operand, a `==` or `EQU` / `NEQ` / `LSS` / `LEQ` / `GTR` / `GEQ`
  comparison, each optionally with `/i` and `not`), and after an `else` or
  `do` that follows a closing parenthesis. A redirection (`>`, `>>`, `<`,
  `2>`, `2>>`, `*>`, `2>&1`, `1>&2`, `>nul`, `>$null`, quoted targets) is
  removed together with its target wherever it stands, as both shells do: it
  neither ends the package list nor starts a command, and its target is never
  a package ID, so `>nul choco install a` and `choco install a >nul b` report
  `a` (and `b`). Quoted (and in batch files caret-escaped) text is always an
  argument, so a quoted `';'` or `"&"` neither starts a new command nor ends
  the package list. A batch `%name%` expansion and a PowerShell `${name}`
  variable are one word, so `%ProgramFiles(x86)%` does not split a command
  at its parentheses. Variables are never resolved: a `for` loop variable or
  `$p` names no package, and delayed `!name!` expansion, backtick escapes
  inside a PowerShell line, and choco.exe's backslash-quote rules are not
  modeled. A `--version=value` pin has surrounding double quotes
  stripped in both languages and surrounding single quotes stripped only in
  PowerShell: cmd.exe passes single quotes to choco.exe unchanged, so a batch
  `--version='1.0'` is not a version literal and the entry is unpinned. Script
  syntax follows the file type: `.ps1` / `.psm1` files group single- and
  double-quoted text, join backtick line continuations, and skip `#`
  comments, `<# ... #>` block comments, and here-strings, where a backtick
  inside a `#` or block comment is comment text and does not pull the next
  line into the comment; `.bat` / `.cmd` files follow cmd.exe quoting and
  escaping: only double quotes group (a single quote is ordinary text), a
  caret inside double quotes is literal, an unquoted caret makes the next
  character literal (`^&`, `^|`, `^<`, `^>`, and `^"` are argument text, `^^`
  is a literal caret, and an escaped space still separates arguments, except
  inside an `if` condition, where it stays part of the operand; a `^"`
  opens no cmd.exe quote, so `&` and `|` still separate after it, but it
  groups words for choco.exe, so `--params ^"/x y^"` is one argument), and
  only an unquoted, unescaped caret that is the last character of the line
  continues it; the next line is appended without a space and its first
  character is escaped. Batch files skip `REM` / `@REM` and `::` comment
  lines (a trailing caret on such a line, even one followed by spaces, keeps
  the comment going onto the next line), and `#` is ordinary text there. A
  caret in a PowerShell file and a backtick in a batch file never continue a
  line. Script `--source` arguments are ignored; feeds come only from
  configuration. Chocolatey inventory is
  metadata-only: no vulnerability or malicious-package matching, no
  `/api/v1/check` submission, no `--outdated` rows, and no JSON/SARIF/JUnit
  entries.

## Server Behavior

The server provides:

- `POST /api/v1/check` for package-list checks;
- `GET /api/v1/sync` for local SQLite sync (reputation rows only while
  ReversingLabs is enabled in `self` mode; see "Local SQLite Mode");
- feed status and import endpoints;
- refresh queue endpoints;
- health, readiness, version, and metrics endpoints;
- public web dashboard/package search/feed status with primary navigation
  reachable at small/reflow viewport widths;
- admin UI for login, API keys, queue, feed config, advisories, settings, and
  audit log.

Production mode uses PostgreSQL. Development mode uses a local in-memory/noop
store to support fast local integration tests and UI development. Production
startup bounds schema-version and pool-connect checks with
`PACKMON_DB_CONNECT_TIMEOUT` (default `10s`) so unreachable databases fail fast
before HTTP listeners are created. The explicit `packmon-server migrate`
operator step uses the same timeout to bound its database connection,
advisory-lock wait, and post-migration version read, but not the migration SQL
itself: index builds (including the rebuild of an `INVALID` or missing
concurrently built index) and data repairs on a large catalog run until they
finish or `SIGINT`/`SIGTERM` cancels the run. A cancelled run asks PostgreSQL to
cancel the running statement, then records the failed attempt and releases the
advisory lock on a separate short deadline; a migration that had started leaves
its version dirty as for any other migration failure. Each applied migration also writes an append-only
`schema_migration_events` row with start/finish timestamps, success state,
dirty state, name, and checksum metadata.

Server-side operational audit metadata is bounded by retention policy and by
input normalization at write time. Remote scan-log rows include scan ID,
optional bounded and path-minimized repository name, client IP,
package/finding counts, duration, decision evidence, correlation ID, a
`sha256:` digest of the canonical JSON `ScanResult` response, authenticated
API key metadata when available, and a bounded normalized Packmon client
version for authenticated scan requests. New scan-log rows do not retain
branch, commit, or raw User-Agent values. `PACKMON_SCAN_LOG_IDENTITY_MODE`
defaults to `full` for compatibility; `minimal` still writes scan-log rows but
omits client IP and API-key ID/name, while `none` also omits repository name and
normalized client version. Admin-audit rows include action, details, source IP,
timestamp, previous-row digest, and row digest; login,
lockout, and logout details do not duplicate the source IP because the typed IP
column is the source of truth. New production rows form an `hmac-sha256:`
digest chain keyed by `PACKMON_ADMIN_AUDIT_HMAC_KEY`; older `sha256:` rows
remain verifiable as legacy digest-chain rows. The admin audit UI pages through
stored rows, keeps full detail JSON reachable from compact table rows, and
shows each row's local integrity status.
Authenticated `/api/v1/sync` export attempts write a `sync_export`
admin-audit row before data export with safe request scope metadata,
correlation ID, trusted client IP, and API-key identity when available; raw
sync cursors and package/finding data are not retained in that audit row.
The offline `packmon-server privacy export` operator command can export
retained server metadata by exact client IP, repository name, API-key ID,
API-key name, or correlation ID. It reads matching `scan_log` and
`admin_audit_log` rows only after schema verification and records a
`privacy_export` admin-audit row with selector type, selector digest, and row
counts before emitting JSON.
PostgreSQL-backed privileged admin writes that manage API keys, queue state,
admin passwords, and manual advisories commit the state
change and required audit row in one transaction. Password changes are
compare-and-swap updates against the bcrypt hash that the handler just
verified, so a concurrent rotation cannot be overwritten by a stale
current-password check. Exclusive in-memory session replacement follows that
commit as a compensated, fail-closed step rather than as part of the database
transaction. If replacement fails or panics, the new password remains
committed while every admin session and both current and legacy cookies are
invalidated, requiring a fresh login with the new password. Admin-auth
mutations that also append audit rows use a consistent `admin_auth` then
`admin_audit_log` lock order. Destructive refresh-queue clear/purge actions
preserve a bounded sample of deleted job identities in audit details from the
delete operation, including job ID, package coordinate,
source, priority, prior status, timestamps, redacted bounded error text,
`total_deleted`, `sample_count`, and `truncated`. The per-job `requested_at`
and `processed_at` values are RFC 3339 UTC timestamps; a job without one (for
example a job that was never processed) omits the key instead of storing an
empty string. PostgreSQL exposes the
scan package/finding totals through the `scan_log_totals` view (migration
043), which sums the retained `scan_log` rows on read; there is no separately
maintained rollup, so `InsertScanLog` writes only the `scan_log` row and
scan-log pruning only deletes rows. The totals therefore cover retained rows
and drop when pruning removes old rows. `/metrics` caches the totals for 30
seconds so frequent scrapes do not aggregate `scan_log` on every request. The
production background services prune `scan_log` rows after
`PACKMON_SCAN_LOG_RETENTION` (default `720h`, 30 days) and `admin_audit_log`
rows after `PACKMON_ADMIN_AUDIT_LOG_RETENTION` (default `720h`, 30 days);
admins can override both metadata-retention values from `/admin/settings`.
API-key deletion is permanent at delete time.
Terminal refresh-queue rows (`done` and `error`) are pruned after
`PACKMON_REFRESH_QUEUE_RETENTION` (default `720h`, 30 days). Socket.dev
package-check status rows are pruned after
`PACKMON_PACKAGE_CHECK_STATUS_RETENTION` (default `2160h`, 90 days). The shared
prune cadence is `PACKMON_AUDIT_RETENTION_INTERVAL` (default `24h`). Setting a
dataset retention to `0` disables pruning for that table.

## Data Model

Vulnerabilities are normalized across multiple tables:

- core vulnerability facts;
- aliases such as CVE, GHSA, OSV IDs;
- source records with source-specific IDs and freshness;
- references;
- affected packages and version ranges.

Alias relationships are many-to-many in practice. The project intentionally
uses a composite uniqueness model for vulnerability aliases where needed rather
than assuming a single alias belongs globally to only one record.
Affected-package rows use the canonical package identity rules from Supported
Ecosystems, so server, local SQLite, SBOM, and direct API scans match the same
package even when upstream feeds preserve case or punctuation variants.
Vulnerability upserts preserve `updated_at` when the effective advisory facts
are unchanged, and affected-package rows are merged per advisory instead of
being wholesale-replaced on every source import. Local sync clients can
therefore use `updated_at` as a meaningful delta boundary across repeated feed
imports and overlapping advisory sources.

Stored OSV version ranges (`affected_packages.version_ranges` and the optional
`malicious_findings.version_ranges`) are a JSON array of range objects. Each
range needs a nonempty `events` array of event objects, and each event needs at
least one nonblank string among `introduced`, `fixed`, `last_affected`, and
`limit`; the other boundary keys may be absent, `null`, or blank strings. A
range `type`, when present, must be a string or `null` (the range matcher reads
it as a string; the database check does not test it), and other keys such as
`repo` are ignored. Keys match exactly (lowercase). `[]`
stays valid and means "no range data", which matches every version unless
exact versions are listed (fail-safe). One shared rule
(`version.CheckRangesShape`) is applied by the feed import endpoint, which
rejects a violating import with a `400` naming the failing field, and by the
store before every write; PostgreSQL enforces the same rule through the
`packmon_jsonb_version_ranges_valid` CHECK constraints (tightened in migration
050). Migration 050 repaired older rows that only passed the earlier
key-presence check without widening malicious findings: affected-package
ranges fell back to `[]`; a malicious finding with nonempty exact `versions`
kept those and lost only its ranges; an active malicious finding without exact
versions was quarantined with the normal `removed_at` tombstone instead of
becoming an all-version blocking finding. Every repaired row is listed with its
original value in `packmon_m050_version_range_repairs`. Rolling 050 back
restores only rows unchanged since the repair (`updated_at` still equal to the
logged `repaired_at`); rows changed since the repair keep their current state.

Malicious findings are separate entities with stable IDs, package identity,
source, risk type, severity, optional OSV version ranges, optional exact
affected versions, summary, and description. OpenSSF/OSV range events such as
`introduced`, `fixed`, and `last_affected` are preserved so server and local
SQLite scans can match malicious findings by range instead of only by exact
listed versions. PostgreSQL validates malicious exact-version data at the
write boundary: empty, `null`, and JSON string arrays are accepted, while
objects, scalars, malformed JSON, and non-string arrays are rejected with the
finding ID before persistence. A changed OpenSSF catalog is streamed into
bounded, session-local PostgreSQL staging tables and reconciled only after the
complete snapshot passes validation. The final source-scoped transaction
updates only new, changed, or resurrected findings and tombstones active
OpenSSF rows absent from the snapshot. Unchanged findings preserve both their
row identity and `updated_at`; feed freshness remains represented by
`feed_sync_status.last_sync_at`, not by rewriting every finding. Failed,
cancelled, empty, duplicate, or cross-source snapshots leave the previously
usable finding set untouched. Every OpenSSF-capable writer, including legacy
upserts, external imports, source-scoped deletes, and retention pruning,
serializes behind the snapshot's OpenSSF source lock before taking the global
malicious-finding mutation lock. Unscoped writers use the same order. Finding
IDs cannot transfer between sources through an upsert. This prevents a writer
that commits during staging from being removed by the later absence pass.
Snapshot connections are discarded after any pre-commit failure. A cleanup
failure after a confirmed commit also discards the connection but does not
change the already-successful snapshot result.

Package reputation cache rows are version-specific normalized records from
demand-driven reputation sources. They store status, minimal evidence,
timestamps, and refresh scheduling data. `malicious` status produces a
malicious finding. `removed` status produces a blocking `supply_chain_risk`
finding with `risk_type=removed_package`. `risk` status represents
non-active supply-chain reputation evidence, such as ReversingLabs malware
incident history, and produces a non-blocking reputation-info finding with
`LOW` severity and `risk_type=malware_history`. `clean`, `not_found`,
`unsupported`, and transient `error` statuses do not produce findings. Package
detail views that are scoped
to an exact version must query these rows by exact package version; unversioned
package detail views may show all finding-producing reputation rows for the
package.

Socket.dev rows that represent malware stay `malicious`; Socket.dev
`supply_chain` and `typosquatting` risk types are exposed as blocking
`supply_chain_risk` findings even when stored in the shared malicious-finding
cache table. Socket package-check status stores only a normalized summary
(`status`, package version, issue counts, and aggregate score), not raw
Socket.dev response bodies or issue descriptions.

Lifecycle rows are normalized from product release metadata into package
ecosystem/name mappings and release cycles. Exact end-of-life matches produce a
blocking `supply_chain_risk` finding with `risk_type=eol`. Upcoming
end-of-life and security-support-only states produce `lifecycle` findings and
block only according to severity threshold. Unknown or unmapped lifecycle state
does not produce a finding.

Manual advisories are admin-managed records. They can represent either
vulnerability findings or malicious findings. New manual records without an
operator-supplied ID use stable `manual:<uuid>` IDs. The admin advisory list is
paginated so older manual coverage remains reachable. Manual advisory
create/update/delete operations write admin-audit records with the affected
record details; PostgreSQL commits the advisory mutation and audit entry in the
same transaction. A manual advisory update replaces the stored record: its
severity (also when lowered), summary, description (also when cleared), and
affected package (coverage moved to another package no longer reports the
previous one), so the stored advisory matches the audited edit. Feed merges
keep their own retention rules (no severity downgrade, empty details keep the
stored text, affected packages are only added). Inventory-only ecosystems
(Docker, Chocolatey) are not accepted for manual scan advisories because their
support does not imply vulnerability coverage.

## Feed Sources

Core server-side vulnerability, malicious-package, and lifecycle coverage must
not depend on paid APIs or account-gated services. Server-side feed sources
include:

- OSV.dev public bulk data, including GitHub Actions advisories;
- GitHub Advisory Database;
- OpenSSF malicious packages;
- CISA KEV;
- EPSS. EPSS is the FIRST Exploit Prediction Scoring System, a third-party
  machine-learning/data-driven estimate of exploitation probability in the next
  30 days. Packmon stores and syncs the 0..1 score and percentile for triage
  and audit context, but default blocking decisions remain based on finding type
  and severity threshold. EPSS score payloads are complete snapshots:
  malformed, empty, or truncated score files fail closed, and successful
  snapshots atomically update current scores while clearing stale scores that
  disappeared from the payload. Successful self-sync status metadata preserves
  upstream model version and score date where the feed provides them;
- NVD CVE enrichment, optionally with an API key only for higher rate limits.
- endoflife.date public lifecycle metadata, with no API key.

Self-managed OSV, GHSA, OpenSSF, CISA KEV, EPSS, NVD, and endoflife.date feed
clients support operator-controlled HTTPS mirrors or relays, with loopback HTTP
allowed only for local tests. Mirror settings preserve the same parser,
normalization, and freshness semantics as the public defaults.

Optional reputation/enrichment sources can be enabled by operators but are not
part of the required free core coverage:

- VulnCheck. When VulnCheck enrichment contributes CVSS or exploit metadata,
  scan findings, package detail views, and local sync payloads carry explicit
  VulnCheck resource attribution alongside the original advisory source;
- Socket.dev through async queue behavior. Operators can suppress private
  package namespaces before manual refresh queueing and before worker egress.
  Package-check status rows store normalized summaries and are pruned by
  retention policy so checked package coordinates do not become an unbounded
  inventory dataset;
- ReversingLabs Spectra Assure Community API as an optional server-side,
  demand-driven reputation source. Demand scheduling runs behind a feed-layer
  scheduler, requires a configured ReversingLabs API key, deduplicates package
  coordinates per check request, and caps newly scheduled lookups per request.
  Package coordinates must fit the documented API name/version limits.
  ReversingLabs PURL construction separately caps the normalized name at 512
  UTF-8 bytes and the version at 256 UTF-8 bytes before percent-encoding; a
  larger API-valid Unicode coordinate is not sent to that optional provider.
  Operators can suppress private package namespaces before any external
  lookup.
  The server stores normalized package reputation cache rows and refreshes a
  package version at most once per 24 hours when it appears in a check request
  and no non-ReversingLabs feed already covers it. Non-finding cache rows are
  pruned by retention policy; active malware signals are reported as malicious
  findings, and historical malware incident evidence is reported separately as
  non-blocking `LOW` reputation info.
OSV/RustSec affected-package records with `database_specific.categories`
containing `malicious` are normalized as malicious package findings, not as
vulnerability findings. Vulnerabilities whose upstream source has no severity
or CVSS data are stored with a conservative `LOW` fallback until alias or NVD
enrichment can raise them. `UNKNOWN` vulnerability severity is not a final
user-facing state. PostgreSQL stores vulnerability severities only as
`CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`; unsupported severity values are
rejected before they can become non-blocking scan decisions. Malicious findings
may additionally persist `UNKNOWN` when the source cannot classify severity.

Feed sync can run inside the server or be supplied externally through N8N feed
import endpoints. Production feed imports require both the normal Bearer API
key and the dedicated `X-Packmon-Feed-Import-Secret` header configured through
`PACKMON_FEED_IMPORT_SECRET`; scan/sync API keys alone cannot mutate feed data.
The external feed-import endpoint is handled by a dedicated write-side API v1
component with its own store interface, separate from the scan/check handler.
Its selector-to-body contract is fixed: `osv` and `ghsa` use
`VulnerabilityImportRequest`; `openssf`, its deprecated `malicious` alias, and
`socket` use `MaliciousImportRequest`; `vulncheck` uses
`VulnCheckImportRequest`; `cisakev` uses `CISAKEVImportRequest`; and `epss` uses
`EPSSImportRequest`. The seven non-EPSS selectors accept a status-only request;
EPSS always requires a nonempty score snapshot. OpenAPI publishes one concrete,
directly typed operation for every selector so generated clients and validators
can select the request schema without an ambiguous union. The generic
`/api/v1/feeds/{feed}/import` operation remains documented as deprecated API v1
compatibility surface; its runtime path dispatch and supported URLs are
unchanged.
PostgreSQL applies vulnerability and malicious feed import mutations and the
optional feed status row in one transaction, and successful imports write a
durable `feed_import` audit row with feed name, imported/deleted counts,
client IP, correlation ID, and API-key identity when available. Enrichment
imports (VulnCheck, CISA KEV, EPSS, including the streamed EPSS snapshot)
follow the same rule: the complete feed status, after defaults derived from
the imported entry count are applied, is validated before anything commits,
and the enrichment change, status row, and audit row commit together. The
EPSS and VulnCheck request objects reject repeated top-level `entries` or
`status` members with `400` before commit. This policy is identical for stores
that consume the import in bounded batches and stores that buffer the decoded
entries before writing them. The optional status `last_sync_duration_ms` is
bounded to 0 through 9223372036854
ms, the largest value that converts to a Go `time.Duration`; larger values are
rejected with `400`. Malicious feed imports cannot persist malformed
exact-version JSON; invalid rows fail the transaction instead of becoming
all-version blocking findings. Values that pass the request validation but
that the store itself rejects -- its own record checks, a CHECK constraint
(SQLSTATE 23514), or one of the PostgreSQL value errors 22001 (too long),
22003 (numeric out of range, including a `real` underflow), 22007/22008
(datetime format/overflow), 22021 (a NUL byte in text), 22P02 (invalid text
representation) or 22P05 (a `\u0000` escape in `jsonb`) -- are a client error
as well: every import path (vulnerability,
malicious, VulnCheck, CISA KEV, EPSS, buffered or streamed) answers `400` with
the fixed message "feed import contains values the store cannot accept",
records a `rejected` feed status, and commits nothing. The store's detailed
error goes only to the server log. Store outages and all other database
errors, including the remaining class 22 data exceptions, stay `500` and are
logged at error level.
Feed import strictness must be visible to operators and server/agent users.
Rejected imports must expose bounded diagnostics for feed name, rejected record
count, rejection reason classes, correlation ID, client/API-key attribution when
available, and the last successful usable import timestamp. The web UI and feed
status APIs must make import rejection and sudden finding/blocking spikes by
feed source visible so remote agents do not lose coverage context when the
server rejects bad feed data.
Feed failure must not delete existing good data. Check responses must indicate
degraded feed state when data is missing, skipped, or stale. In
`feed_sync_status`, `last_sync_at` represents the freshness of the last usable
feed data; sync attempts and running heartbeats use `updated_at` so a stuck
sync cannot make stale data appear fresh. `GET /api/v1/feeds/status` returns
a top-level `status` of `healthy` or `degraded` plus a message when feed status
rows are missing or any feed is degraded, while retaining the per-feed list for
automation. Per-feed status can be `configured` for intentionally external
feeds; configured external feeds are not active self-sync data sources and do
not degrade the aggregate status merely because they have zero self-sync rows.
NVD is excluded from the aggregate status (check responses, local sync, and
the top-level `/api/v1/feeds/status` value): it only enriches advisories the
base feeds already provide, and a long-running or stalled NVD sync must not
mark every scan degraded. Its own per-feed row and health stay reported.
Git-backed self-sync reads cloned advisory JSON through scoped repository roots
with a per-file size limit. GHSA delta sync treats a changed advisory as
removed only when the scoped read reports that the file no longer exists; other
read, parse, or import failures fail the sync attempt and preserve existing
records.

ReversingLabs is self-managed only and has no external import endpoint. Initial
enabled ecosystems are `npm`, `pypi`, `gem`, `nuget`, and `maven`.

endoflife.date is self-managed only and has no external import endpoint in
Packmon. The server fetches product release metadata, maps Package URL
identifiers and conservative built-in package mappings to canonical ecosystems,
and stores normalized lifecycle rows. Only packages that can be mapped to an
endoflife.date product and release cycle can receive lifecycle findings.
Unmapped libraries may still be vulnerable or outdated, but they are not
reported as end-of-life.

## Refresh Queue

The refresh queue is package-wide, not version-specific. Jobs are deduplicated
by ecosystem, package name, and source while active.
Queue workers are registered only when their self-managed feed has the required
API key. Worker job execution and stuck-job reset operations are deadline-bound.
Transient upstream rate limits leave claimed jobs for automatic retry via the
stuck-job reset path instead of completing them as terminal errors. Job
completion is claim-aware: a worker can complete only the processing claim it
originally dequeued, so stale workers cannot finish rows that were reset and
reclaimed. Workers return rate-limit tokens when no upstream request is made,
Socket.dev drains currently available tokens on each wake-up, and
ReversingLabs charges additional 413 fallback requests against the same local
token budget. Request-detached ReversingLabs scheduling is tied to the server
root context so shutdown cancels new background cache mutations.

Queue priority levels are:

- `0`: manual admin trigger;
- `1`: unknown packages never checked before;
- `2`: packages with known findings;
- `3`: oldest `updated_at` / normal re-check work.

Queue statuses include:

- `pending`;
- `processing`;
- `paused`;
- `done`;
- `error`.

Admins can update priority, pause, resume, retry, purge, and clear matching
statuses. The admin queue UI exposes status-filtered, paginated job lists so
older jobs remain reachable from the management surface. Paused jobs must not be
dequeued. Queue purge/clear audit details retain a bounded affected-job sample
and total delete count from the delete operation so cleanup actions remain
explainable after rows are gone.

## Local SQLite Mode

Local mode uses a compact SQLite database populated from `GET /api/v1/sync`.
It stores enough data for equivalent finding quality but not full server detail.
The database file is `packmon.db` in `PACKMON_DB_PATH`, else in the trusted
config `db.path`, else in `~/.packmon/db`. When the home directory cannot be
resolved and neither override is set, the database has no location: commands
that need it (`db sync`, `db info`, `db export`, `history clear`, `report`,
`dashboard`, local-mode scans) fail with an error that names both overrides,
auto-mode fallback and scan-history recording warn and skip it, and
`packmon config show` prints the `db_path` as unresolved. The CLI never falls
back to the working directory, which is usually a repository.

Remote and local modes should detect the same vulnerability, malicious, synced
reputation, and lifecycle findings when local data is fresh. Local SQLite sync
stores the source attribution for synced vulnerability and malicious findings
so local JSON, webhook, table, HTML, and summary artifacts can explain whether
a finding came from `manual`, `ghsa`, `osv`, `openssf`, `vulncheck`, or another
server source. Synced malicious exact-version data must be empty, `null`, or a
JSON array of strings; invalid local rows fail sync or lookup instead of being
treated as all-version malicious findings. It stores raw lifecycle status
booleans and dates, then computes current lifecycle findings at scan time.
Differences are allowed only in detail level and freshness.
Reputation sync includes active ReversingLabs `malicious` and `removed` rows
needed for local scan decisions plus non-blocking `risk` rows needed for local
reputation context. Synced `risk` rows are exposed as `LOW`
`malware_history` reputation info, not as their upstream severity, and benign
`clean`, `not_found`, `unsupported`, or transient `error` observations are not
synced.
Reputation sync follows the same gate as the `/api/v1/check` reputation
lookup: the server exports reputation rows only while ReversingLabs is enabled
in `self` mode. Otherwise `GET /api/v1/sync` returns an empty `reputation`
array, reports the dataset as done in `next_cursor` (`reputation_done=true`, no
`reputation_cursor`), and sets `reputation_disabled: true`; the field is
omitted while reputation is served, so older clients and servers stay
compatible. A client that sees `reputation_disabled` drops every previously
synced local reputation row in the same transaction, including on incremental
syncs, and records a pending reputation refetch. Leftover `malicious` or
`removed` cache rows from an earlier enabled period therefore block neither a
remote check nor a local scan. Once a later sync no longer reports
`reputation_disabled`, the client refetches the whole reputation dataset
(no `since` window, the other datasets requested as done), because a delta
sync would never resend rows that did not change in the meantime. An
ecosystem-filtered sync refetches only its ecosystems and keeps the refetch
pending until an unfiltered sync completes it.
Every `GET /api/v1/sync` page carries `synced_at` and `synced_xid`, the
server's snapshot timestamp and transaction watermark
(`txid_snapshot_xmin`, a 64-bit, epoch-extended PostgreSQL transaction ID).
The first page of a sequence pins them, the client echoes them as `snapshot`
and `snapshot_xid` on later pages, and a completed sequence stores them as the
`since` and `since_xid` of the next delta. A delta page exports only row
versions written before the pinned snapshot, by `updated_at` and by
transaction ID, and selects rows changed at or after `since` or at or after
`since_xid`. The transaction ID leg catches a transaction that started before
a snapshot (so its `updated_at` predates it) and committed after it: the
delta's snapshot bound excludes its rows, and the next delta delivers them. A
full export (no `since`) is bounded by `updated_at` only and carries no
transaction ID bound, so it may also deliver rows of a transaction still in
flight at the snapshot; the next delta delivers them again, and local upserts
are idempotent. A row's `xmin` is a 32-bit transaction ID, so the server
compares it with the 64-bit watermarks modulo 2^32, within the window from the
watermark up to the statement's next transaction ID, which stays correct past
the first transaction ID epoch (about 4 billion transactions). A frozen or
ancient `xmin` can alias into such a window: the `since_xid` leg then delivers
the row once more, a delta's snapshot bound defers it to the next delta (whose
`since_xid` window covers it), and a full export, which has no transaction ID
bound, never excludes it, so a one-shot full sync that never runs a delta
still receives every row. A `since_xid` more than 2^31 transactions old or
ahead of the server's counter (for example after a database restore) makes the
delta resend every row of each dataset within the snapshot, and a
`snapshot_xid` outside that range excludes nothing, so neither ever skips a
row.
Local vulnerability rows are keyed by advisory, ecosystem, and package name, so
a delta sync must also remove packages an advisory no longer affects. A delta
`GET /api/v1/sync` exports every changed vulnerability with all of its current
affected packages (within the requested ecosystems). A delta pages the
vulnerability dataset by whole advisories: each page is one statement that
selects the next changed advisories in ID order after the advisory cursor and
exports every in-scope affected row of each of them, ordered by advisory ID. A
page takes advisories while their affected rows fit the `limit`; the first
advisory always fits, so an advisory with more affected rows than the limit is
a page of its own and that page holds more rows than the limit; the row limit
alone never splits an advisory (only the byte budget below can).
`next_cursor.vulnerabilities_cursor` then carries a
versioned advisory cursor (the last advisory ID of the page), and the dataset
continues only while the page left an advisory for the next one. Every page is
also bounded by bytes: the client rejects a response body above 32 MiB, so the
server keeps each dataset of a page within an estimated byte budget (an upper
bound of its rows' JSON encoding with escaping): the vulnerability rows within
12 MiB (`db.SyncVulnerabilityPageByteBudget`), and the malicious, reputation,
and lifecycle rows, which share the remaining headroom, within 8 MiB, 4 MiB,
and 4 MiB (`db.SyncMaliciousPageByteBudget`, `db.SyncReputationPageByteBudget`,
`db.SyncLifecyclePageByteBudget`). The budgets total 28 MiB and leave 4 MiB for
the envelope. A malicious, reputation, or lifecycle page ends before the row
that no longer fits its budget, never before its first row, so every dataset
with rows left delivers at least one row per page and a single row larger than
its budget is still delivered alone; such a page holds fewer rows than the
`limit` and still continues after its last row (keyset cursor and offset), so
clients follow `truncated` and the per-dataset `next_cursor` instead of
comparing row counts with the `limit`. Progress is therefore guaranteed only
while the page fits the client cap: because the first row of each dataset is
always accepted, pathological rows several MiB larger than their budgets (for
example one 13 MiB malicious row next to full vulnerability, reputation, and
lifecycle pages) can together exceed 32 MiB, and the client then rejects that
page on every retry with `response too large`; no realistic feed row comes
close to that size. When the next
advisory no longer fits that budget, the page ends after the last whole
advisory and stays flagged. When the first advisory of a page alone exceeds
the budget (an unusually large affected set, whose summary and references
repeat on every row), the server falls back to splitting that advisory only:
its pages carry as many of its rows as fit, at least one, in (ecosystem, name)
order behind a versioned four-part advisory row cursor, and are never flagged,
so the client only upserts them; the advisory after it is paged whole and
flagged again. A split page that finds the advisory changed after the pinned
snapshot delivers no further rows of it, and the next delta delivers it again.
Every page of a split, including the one that starts it, names the advisory
in the optional `vulnerability_split_advisory` field, and the page that
starts it also carries `vulnerability_split_start: true`. The pages cover the
advisory's (ecosystem, name) key space in consecutive ranges, each in its own
statement over the current affected rows, so on the last split page the
server checks that neither the vulnerability row nor any affected row of the
advisory (in any ecosystem) has a version newer than the pinned snapshot, by
`updated_at` and by transaction ID. The transaction ID comparison is the
epoch-safe one of the delta windows above: it never mistakes a change after
the snapshot for an older version, counts every row as changed (and so fails
the check) when the snapshot is more than 2^31 transactions old or ahead of
the server's counter, and a frozen or ancient `xmin` can at worst fail the
check. Only then
can no split page have missed a row that still exists, and the page sets
`vulnerability_split_complete: true`; an insert, re-insert, or update of the
advisory during the split, or a missing snapshot transaction ID, leaves it
unset. A non-full client with a stored `since` collects the row keys the
split pages of one sequence delivered for the advisory in memory and, on the
complete page, drops in that page's transaction its local affected rows of
the advisory (within the requested ecosystems) that no split page delivered.
It replaces only when it received, in that sequence, the page that started
the split -- marked `vulnerability_split_start` and not requested with an
advisory row cursor, which only continues a split -- and every later page of
the split, each naming the advisory, with the complete page not being the
start page. A page without the markers (for example from an older server
during a rolling upgrade) ends the split on the client, so a split that an
older server started or continued is never replaced. The client also
replaces nothing when a split page carries a second start marker, a row of
another advisory, or a withdrawn row, or when the sequence fails; an
incomplete split stays upsert-only until a later delta delivers the advisory
again. The split fields are omitted on every other page; older clients
ignore them and keep a split advisory's stale rows until a full sync, and
older servers omit them.
Full exports and the legacy delta row pages honor the same byte budget and
continue after the last delivered row. The server
promises that the affected sets of a page are complete, with
`vulnerability_affected_complete: true`, on every such delta page: the flag
means that every vulnerability delivered on this page carries its complete
current affected set. For each flagged page of a non-full sync with a stored
`since`, the client drops, in that page's transaction, the local affected rows
of each delivered non-withdrawn vulnerability that the page did not deliver;
unflagged pages stay upsert-only (a full sync clears and reloads the local
tables instead). An advisory that changes between two pages is never delivered
partially: an advisory an earlier page already delivered keeps the state that
page read and reaches the client again with the next delta, and an advisory a
later page selects is either exported whole with its current affected set or,
when its vulnerability row changed after the pinned snapshot, excluded whole
until the next delta. A failed sequence keeps the replacements of its committed
pages, which match what the server listed, does not advance the `since`
window, and leaves every advisory it did not deliver untouched. Full exports
keep row paging in (ecosystem, name, id) order and are never flagged. A delta
that continues a legacy three-part row cursor (a sequence an older server
started) keeps legacy row paging, and a legacy offset delta pages rows in
advisory order, so offset-only clients continue where the advisory-ordered
first page ended; both can split an advisory and are never flagged. Server
writes that only delete affected rows (the package-name repair merging a
legacy row into an existing canonical one) also move the vulnerability's
`updated_at`, so the change enters the next delta. A coverage move (a manual
advisory edited to another package, a package-name repair) therefore reaches
local scans with the next incremental sync, however many pages it takes,
instead of requiring a full sync. Older servers set the field only on a delta
that fits in one page, servers without the guarantee omit it, and clients that
do not know it keep upserting rows, so older clients and servers remain
compatible; a new client against an older server stays upsert-only on every
multi-page delta. A changed advisory without any affected row left within the
requested ecosystems (it lost every package, or, on an ecosystem-filtered
sync, every package in those ecosystems) has no row to deliver, so the page
query LEFT JOINs the in-scope affected packages: such an advisory takes one
row of the page's limit, and a flagged page lists its ID in the optional
`vulnerabilities_without_affected` array instead of a package row. The client
treats a listed ID as a delivered vulnerability with an empty affected set and
drops its local rows in the requested ecosystems in that page's transaction;
rows of other ecosystems stay, and rows the same page delivers for that ID
win over the list. An ecosystem-filtered sync therefore replaces rows only in
its ecosystems, including those of an advisory that moved entirely to another
ecosystem. Unflagged pages never carry the list, older servers omit it, and
older clients ignore it, so they keep such rows until a full sync.
Malicious rows are keyed by ID, so a changed row already replaces the local
one.
Local scans query those reputation rows through explicit reputation lookup
methods; `FindMalicious` and `FindMaliciousBatch` remain malicious-package-only
boundaries so package detail views and scanner output do not double-count or
misclassify supply-chain reputation rows.
The vulnerability and malicious batch lookups (PostgreSQL and local SQLite)
treat a versionless request as the all-versions match of the single-package
lookup, also when the same batch requests concrete versions of that package;
requested versions are deduplicated per package in request order.
If a server response contains a `synced_at` timestamp beyond the allowed local
clock-skew tolerance, the client may use it for the current paginated request
sequence but does not persist it as the local freshness marker.
Full local sync validates the server snapshot before clearing local finding
tables. A full-sync response must include a parseable `synced_at` and either
feed state metadata or synced data proving it is a real snapshot; `{}` or other
semantically empty success responses fail closed and preserve existing local
findings.

## Web UI

The web UI uses Go templates, Tailwind CSS v4, and htmx. Assets are local and
embedded into the binary. Tailwind v4 uses modern CSS features, so the UI
browser baseline follows Tailwind's v4 targets: Safari 16.4+, Chrome 111+, and
Firefox 128+. The UI should stay operational and utilitarian: dashboard,
package search, package details, scans, admin pages, and forms.
The scans surface is intended to show persisted scan activity and history that
Packmon collects, not to be a placeholder. Because scan history can reveal
repository names and operational scan metadata, shared deployments must route
it through an access-control boundary appropriate for that metadata before
colleagues rely on it.
For authenticated Packmon scan requests, scan history may retain only a
bounded normalized client version parsed from the Packmon User-Agent token so
operators can identify vulnerable or defective client releases without storing
the full raw User-Agent string.
Admin pages share the same header and tab navigation partial. Client-side
behavior is loaded from local static JavaScript and CSS assets so the server
can keep a CSP without `unsafe-inline` for scripts or styles.
Operational diagnostics in feed-status, admin-feed, queue, and audit tables may
show compact previews, but the full redacted text must remain available through
keyboard-operable page content such as native `<details>` disclosures, not only
through hover-only `title` tooltips. Template text previews use UTF-8-safe
truncation so non-ASCII advisory, package, and diagnostic text is not split in
the middle of a code point; CLI/server response snippets follow the same
user-visible truncation rule.
Horizontally scrollable table regions in the web UI and generated HTML reports
must be keyboard-focusable, have an accessible name, and show a visible focus
indicator. Web UI templates use the native element instead of the equivalent
ARIA role: named scroll regions are `<section aria-label>`, live status text is
`<output>`, and labelled control groups are `<fieldset aria-label>`. An
`aria-label` on a link or button that also shows a visible label is composed
from that same message (`aria-label='{{t "visible"}} {{t "context"}}'`), so the
accessible name always contains the visible label;
`internal/web/template_markup_semantics_test.go` enforces both rules and keeps
the SonarQube Web:S6845 exception in `sonar-project.properties` limited to the
template files whose focusable non-interactive elements are scrollable
regions. Feed-status auto-refresh must preserve the horizontal scroll
position of refreshed table regions so operators can inspect right-side columns
without being reset to the first column on every htmx swap.
Meaningful status, helper, empty-state, and badge text must use contrast-safe
foreground tokens on the `surface` and `surface-2` backgrounds. Form-control
borders must meet the WCAG non-text contrast target, and focus indication must
not depend solely on Tailwind ring box-shadows; the custom stylesheet provides a
forced-colors outline fallback for links, buttons, form controls, summaries, and
focusable regions.
Current public and admin navigation items must expose the active page with
`aria-current="page"` in addition to visual styling.
HTMX-updated status, search, and feed-refresh regions must expose live-region
semantics and `aria-busy` while requests are in flight. User-triggered feed
sync success and error responses render durable status/alert fragments instead
of relying on transient button text. Filled admin action buttons and session
actions use the shared focus-ring token and touch-sized targets. Feed API-key
forms disclose third-party provider quota or billing implications at the point
where an operator stores a key.
Feed-status pages render their initial status tables server-side and use
event-driven htmx refreshes after the page is loaded, not a mandatory immediate
second request. Admin feed runtime partials must avoid full-page-only database
work such as editable config loading and dashboard aggregate queries.

Admin pages are protected by the shared admin session model described in
`SECURITY.md`: one shared admin identity, an `/admin`-scoped session cookie,
CSRF-protected write forms, an absolute session lifetime, a shorter inactivity
timeout, and login lockout that tracks both client IP and the shared admin
account. A successful login creates its authenticated server-side session
before writing the required `login_success` audit row. This is a compensated,
fail-closed sequence rather than a database transaction: if the audit write
fails or panics, the handler revokes that exact new session and clears its
cookies before a failure response can be committed. Bootstrap and rotated
admin passwords must be at least 12 characters
(Unicode code points) and at most 72 bytes (UTF-8, the bcrypt input limit);
each violation has its own error and admin message. Failed current-password
checks during admin password changes use the same lockout window. Logins with
an unknown username or while no admin account exists count as failed logins
too, and they pay for one production-cost bcrypt comparison against a dummy
hash (generated at startup, with an embedded fallback), so they do not answer
measurably faster than a wrong password.

The admin UI exposes `/.well-known/change-password` as a redirect to the
password settings page so password managers can discover the password-change
entry point.

### Design system

Colors are semantic CSS custom properties declared once in the `@theme` block of
`internal/web/static/tailwind.input.css`. Tailwind v4 generates the utilities
from them, so `bg-surface`, `text-muted`, and `border-border` resolve to
`var(--color-*)` at runtime.

| Token | Purpose |
| --- | --- |
| `bg`, `surface`, `surface-2` | Page background, cards, raised rows |
| `border` | Hairlines and dividers |
| `fg`, `muted` | Primary and secondary text |
| `accent`, `accent-hover`, `accent-contrast` | Links, primary buttons, text on the accent |
| `danger`, `high`, `warning`, `success`, `info` (+ `-bg`, `-fg`) | Status only |
| `nav`, `nav-fg`, `nav-muted`, `nav-active` | The dark primary nav, in both themes |

Consequences of this layout, all of them load-bearing:

- **Dark mode is a token override, not a variant.** `[data-pm-theme="dark"]`
  reassigns the same variables. Templates therefore contain no `dark:` classes,
  and a raw palette class such as `bg-gray-50` would silently stay light. This
  is enforced: `internal/web/design_tokens_test.go` fails on any raw Tailwind
  palette class in a template or in a Go file that emits class strings.
- **Status colors are separate from the accent** so severity never reads as
  branding. Severity badges use `pm-badge-severity-*`, not accent utilities.
- **There is no `tailwind.config.js`.** Layout tokens (`--container-shell`,
  `--container-finding-id`) live in the same `@theme` block. A reintroduced JS
  config would split the source of truth; `tailwind_assets_test.go` fails if one
  appears.
- Component classes (`pm-surface`, `pm-alert-*`, `pm-badge-*`, `pm-seg`) are
  defined in `@layer components` and reference only semantic tokens.
- Print and forced-colors rules deliberately use the `white`/`black` keywords
  rather than tokens: paper is white in both themes.

The theme is `light`, `dark`, or `system` (default). `internal/web/static/theme-init.js`
reads `localStorage` and sets `data-pm-theme` on `<html>` before first paint. It
is an external, non-deferred script, not an inline one, because the CSP is
`script-src 'self'` with no nonce and a security test forbids relaxing it. The
switcher is a three-button segmented control in the nav with `aria-pressed`.

### Dashboard contract

The public dashboard (`/`) is a **display-only** surface. It renders links, never
controls: no `<button>`, `<form>`, `<input>`, `<select>`, or `<textarea>` inside
`<main>`. Everything that acts or configures lives behind `/admin/`.

Its four stat cards, in order, are Packages Tracked, Vulnerabilities, Malicious
Packages, and Supply-chain Risks. Supply-chain stays on the public dashboard
because `supply_chain_risk` findings always block the CI gate, exactly like
malicious ones; hiding it while showing Malicious would explain only half of a
red gate.

Lifecycle Findings, Scans (7d), and Feeds Healthy are operator metrics and
appear only on the admin dashboard, which renders seven cards. `Feeds Healthy`
is `healthy / total`, aggregated by the admin handler from existing feed-sync
rows; it introduces no schema change. The public dashboard handler does not read
scan counts at all.

The recent-vulnerabilities table lists advisories published in the last seven
days, capped at twenty rows (`ListRecentVulnerabilities(ctx, 7, 20)`), with six
columns in this order:

| Column | Source | Note |
| --- | --- | --- |
| Package | `Name` | links to the package page |
| Version | `Affected` | the affected range, e.g. `< 2.15.0` |
| Ecosystem | `Ecosystem` | own column, not a package-name prefix |
| Severity | `Severity` | `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` only |
| Advisory | `ID` | external link, monospace |
| Published | `PublishedAt` | relative time |

`MALICIOUS` is not a severity value and never appears in this table. The advisory
summary is not shown here; it remains on the package page.

`internal/web/dashboard_contract_test.go` renders the handler and asserts the
card set and order, the column set and order, the twenty-row cap, the absence of
controls in `<main>`, and the presence of the theme switcher and skip link. The
assertions are structural, so restyling does not break them; removing a card or
a column does.

The PostgreSQL store owns the single cache for the dashboard aggregate consumed
by the public dashboard, admin dashboard, and metrics endpoint. Successful
finding, reputation, lifecycle, repair, and severity mutations invalidate the
cache only after their transaction commits. Concurrent cache misses share one
load, a mutation racing that load prevents the stale snapshot from being
published, and callers receive independent copies. Cache validity is bounded by
the earlier of five minutes or the next PostgreSQL midnight, so another process'
writes and `CURRENT_DATE` lifecycle transitions become visible without relying
on an HTTP-handler cache. This is a process-local optimization for Packmon's
single-server deployment model; a future multi-replica design must add
cross-process invalidation rather than increasing the bound.

The shared web layout includes operator-facing notice links. `PACKMON_WEB_PRIVACY_URL`
defaults to the built-in `/privacy` page, which documents the admin session
cookie, CSRF use, admin audit metadata, scan metadata, optional outbound
recipients, GDPR-style transparency fields, and CCPA/CPRA consumer-rights
disclosures for covered deployments.
`PACKMON_WEB_LEGAL_URL` is optional and can point to the deployment operator's
legal notice or Impressum.
`PACKMON_WEB_TERMS_URL` defaults to `/terms`, a built-in operator hook for
deployment-specific terms of use or AGB, acceptable-use rules, API-key
responsibilities, third-party integration disclosures, and suspension/change
notices.

## Configuration

Important server environment variables:

- `PACKMON_SERVER_MODE`;
- `PACKMON_SERVER_PORT`;
- `PACKMON_SERVER_PUBLIC_HOST` (a bare `host[:port]`: hostname, IPv4 address,
  or IPv6 literal with an optional numeric port 1-65535; startup rejects any
  scheme, path, query, fragment, userinfo, percent-escape, whitespace, or
  control character);
- `PACKMON_TLS_CERT_FILE`;
- `PACKMON_TLS_KEY_FILE`;
- `PACKMON_TLS_MIN_VERSION`;
- `PACKMON_TRUSTED_PROXIES`;
- `PACKMON_ALLOW_INSECURE_LOCAL_HTTP`;
- `PACKMON_BLOCK_THRESHOLD`;
- `PACKMON_RATE_LIMIT_PER_MINUTE`;
- `PACKMON_RATE_LIMIT_BURST`;
- `PACKMON_METRICS_HOST`;
- `PACKMON_METRICS_PORT`;
- `PACKMON_WEB_PRIVACY_URL`;
- `PACKMON_WEB_LEGAL_URL`;
- `PACKMON_WEB_TERMS_URL`;
- `PACKMON_DB_*`;
- `PACKMON_ADMIN_INITIAL_PASSWORD` (bootstrap admin password; 12 characters
  minimum, 72 bytes maximum);
- `PACKMON_ADMIN_SESSION_TIMEOUT`;
- `PACKMON_ADMIN_IDLE_TIMEOUT`;
- `PACKMON_ADMIN_AUDIT_HMAC_KEY`;
- `PACKMON_FEED_IMPORT_SECRET`;
- `PACKMON_FEED_ENDOFLIFE_ENABLED`;
- `PACKMON_FEED_ENDOFLIFE_MODE`;
- `PACKMON_ENDOFLIFE_API_BASE_URL`;
- `PACKMON_FEED_OSV_BASE_URL`;
- `PACKMON_FEED_GHSA_REPO_URL`;
- `PACKMON_FEED_OPENSSF_REPO_URL`;
- `PACKMON_FEED_CISAKEV_CATALOG_URL`;
- `PACKMON_FEED_EPSS_SCORES_URL`;
- `PACKMON_FEED_NVD_API_URL`;
- `PACKMON_SOCKET_EXCLUDED_NAMESPACES`;
- `PACKMON_SOCKET_API_BASE_URL`;
- `PACKMON_VULNCHECK_API_BASE_URL`;
- feed API keys and feed mode/enabled flags.

Admin system settings can persist selected runtime values such as block
threshold and rate-limit settings. Saving a `NONE` block threshold through the
admin UI requires an explicit acknowledgement because it disables vulnerability
blocking. System-setting audit entries record previous and new block-threshold
and rate-limit values. Persisted values are loaded on server start. A saved
value set (block threshold, rate limits, metadata retention) is also applied to
the running process immediately and as one unit; each save's commit and its
runtime publication are ordered against other saves, so overlapping saves leave
the live values equal to the last committed row.
Admin feed settings can persist enablement, mode, cadence, and feed API keys.
Production startup requires `PACKMON_ENCRYPTION_KEY` as base64-encoded 32
random bytes so persisted feed API keys are encrypted at rest, and
`PACKMON_ADMIN_AUDIT_HMAC_KEY` as base64-encoded 32 random bytes so new admin
audit digest-chain rows are keyed. Development mode may run without those
secrets and then uses plaintext feed-key storage plus legacy `sha256:` admin
audit digests. Feed
setting audit entries record previous and new enablement, mode, cadence, and
whether an API key is configured, but never the raw API key. Feed setting changes
are applied to the running process immediately and are also loaded on future
server starts. Each save or reset applies the runtime change, persists it, and
rolls the runtime back if persistence fails as one step ordered against other
feed saves and resets, so overlapping changes leave the runtime on the last
committed configuration. The rollback runs detached from the request context
with its own 30-second timeout, so a client disconnect cannot cancel it and
leave the runtime on an unpersisted configuration. A change to a queue-worker feed (Socket.dev,
ReversingLabs) restarts the refresh-queue processor; when the previous
processor generation misses the shutdown-timeout deadline, it is left to
finish and its replacement starts as soon as it exits, from the settings
current at that time, so the change is never silently dropped. The save and
reset forms carry the stored override's
revision (`updated_at`) from the rendered page; a submitted revision that no
longer matches the stored override is rejected with the conflict message
instead of overwriting another admin's change. HTTP route wiring and API
handlers read mutable runtime feed state through `FeedsSnapshot()` so admin
hot-reload writes cannot race with ReversingLabs scheduling or
feed-import-secret decisions.

Production PostgreSQL connections default to `sslmode=verify-full` so the
client verifies both transport encryption and database server identity. Local
development and the repository Compose example may explicitly override
`PACKMON_DB_SSLMODE=disable` for the bundled single-host database, but shared
deployments are expected to keep certificate-verifying database TLS.

Trusted CLI configuration may reference API keys via `api_key_env` so config
files do not need plaintext secrets. The deprecated `--api-key` and
`--webhook-secret` flags reject non-empty values unless the CLI environment
sets `PACKMON_ALLOW_SECRET_FLAGS=true`, a test-environment escape hatch that
keeps secrets out of argv by default. Auto-discovered project `.packmon.yaml`
files cannot select API-key environment variables or override the Packmon
server/local DB path. They also cannot set latest-version registry mirror URLs,
because those URLs control network egress. Trusted user-global config or an
explicit `--config` file may set `registries.npm_registry_base_url`,
`registries.pypi_api_base_url`, `registries.rubygems_api_base_url`,
`registries.cargo_registry_api_base_url`,
`registries.cocoapods_trunk_api_base_url`,
`registries.composer_repository_base_url`, `registries.go_proxy_url`,
`registries.maven_repository_base_url`, `registries.docker_registry_mirrors`,
`registries.swiftpm_git_allowed_hosts`, `registries.cran_mirror_url`,
`registries.pub_hosted_url`, `registries.hex_api_base_url`,
`registries.nuget_v3_base_url`, and `registries.chocolatey_feed_urls`;
environment variables `PACKMON_NPM_REGISTRY_BASE_URL`,
`PACKMON_PYPI_API_BASE_URL`, `PACKMON_RUBYGEMS_API_BASE_URL`,
`PACKMON_CARGO_REGISTRY_API_BASE_URL`,
`PACKMON_COCOAPODS_TRUNK_API_BASE_URL`,
`PACKMON_COMPOSER_REPOSITORY_BASE_URL`, `PACKMON_GO_PROXY_URL`,
`PACKMON_MAVEN_REPOSITORY_BASE_URL`, `PACKMON_DOCKER_REGISTRY_MIRRORS`,
`PACKMON_SWIFTPM_GIT_ALLOWED_HOSTS`, `PACKMON_CRAN_MIRROR_URL`,
`PACKMON_PUB_HOSTED_URL`, `PACKMON_HEX_API_BASE_URL`,
`PACKMON_NUGET_V3_BASE_URL`, and `PACKMON_CHOCOLATEY_FEED_URLS` take
precedence.

API keys are named with a bounded operator label, hashed at rest, track
`last_used_at`, support revocation, permanent deletion after revocation, and
require a UTC `expires_at` value no more than 365 days in the future. The
admin UI takes the lifetime in whole days (presets 1, 7, 14, 30, 90, 180, and
365 days, default 30, or a custom value from 1 to 365) and stores creation time
plus that many days.
Creating a key in the admin UI requires current-password step-up verification
before the secret is generated. Revoked or expired keys are not accepted by
production `/api/v1/*` authentication. Deleting a revoked key permanently
removes its row; the delete action stays recorded in `admin_audit_log`, and
`scan_log` rows keep their history with the key reference cleared via
`ON DELETE SET NULL`.
Legacy API-key rows that predate expiration support may keep `expires_at = NULL`.
They are treated as no-expiration keys and remain valid until revoked or deleted
by an operator; they are not automatically assigned an expiration date by later
migrations.

## CI/CD Integration

The Packmon CLI integrates with any CI system through exit codes and report
artifacts:

- SARIF upload (`--output-sarif`);
- JUnit report files (`--output-junit`);
- JSON result artifacts (`--output-json`);
- `--require-remote` to fail hard instead of falling back to stale local data;
- optional webhook delivery.

The first-party GitHub Actions workflows, release artifact attestations,
release SBOM/notice artifacts, secret-scanning gates, the protected release
environment, and PR comment automation were removed in August 2026 together
with the hosted CI setup. The GitLab shared CI template
(`ci/gitlab/.packmon-scan.yml`) is still in the repository but is not run by
any pipeline here.

Since November 2026 GitLab CI runs this repository's own checks on the
operator's self-hosted instance. The public root `.gitlab-ci.yml` contains
only an immutable include of `projects/packmon.yml` in the private
`8linkz-sec/ci-templates` repository. That file defines Packmon's jobs and
includes the shared templates: `go vet`, `go test` with and without `-race`,
`golangci-lint`, `govulncheck`, the web asset lint and build scripts from
`package.json`, `npm audit`, gitleaks, a SonarQube analysis that blocks on
the quality gate (only code the push changed counts), a CycloneDX SBOM upload
to Dependency-Track, a container scan, and a final job that pushes `main` to
GitHub only after every blocking job passed. The container scan builds the
`server` and `cli` Dockerfile targets with rootless BuildKit on a dedicated
runner, scans each image with Trivy, and blocks on HIGH or CRITICAL
vulnerabilities that have a fixed version and on secrets in the image;
unfixed vulnerabilities only reach Dependency-Track, where each image gets its
own project under the repository's project. Accepted findings would go into
`.trivyignore` with a reason; accepted SonarQube findings go into
`sonar-project.properties` with their reason (the scanner reads it next to the
`SONAR_EXTRA_ARGS` scope options). It is a development pipeline for Packmon
itself, not a Packmon scan, and it does not run `ci/gitlab/.packmon-scan.yml`.

Packmon customizes six shared template jobs. `go-test` and `go-test-race` first
provide the tools the test suites require instead of skipping: Chromium for
the HTML report browser tests (`PACKMON_BROWSER_BIN`), Node.js with `npm ci`
for the ESLint, Stylelint, and `.npmrc` contracts, the Docker CLI with the
Compose plugin for the `docker compose config` contracts (no daemon), and
golangci-lint for its configuration contract; they exclude `node_modules`
from the package list like the Makefile's `GO_PACKAGES`. The `golangci-lint`
job uses the Makefile's pinned linter version so local and CI runs agree.
The repository's `go-test-integration` job publishes a separate tagged Go
coverage profile for the database layer. It combines that profile with the
untagged Go profile before Sonar import, preserving hits from either run on
overlapping database source blocks. `node-check` runs focused browser script
tests and publishes their LCOV report. The `sonarqube` job imports the merged
Go profile and the LCOV report. `npm-audit` audits the dev dependencies too,
like `make security`. The repository `.gitleaks.toml` keeps the shared gitleaks
policy and additionally allowlists only the made-up keys in the `internal/logsafe`
redaction fixtures.

SonarQube analyzes `eslint.config.mjs` and `scripts/build-web-assets.mjs` for
code smells, but excludes these build-only files from product line coverage.
The five browser scripts remain in both source analysis and the LCOV report.
`internal/testutil/posix_modes.go` also remains in source analysis but is
excluded from product coverage: it is a test-only helper invoked by other
packages, so the per-package Go profile attributes no hits to it.

The SonarQube analysis ignores two accepted findings, each for one rule in one
file; the reasons sit next to the entries in `sonar-project.properties`:
`css:S9423` in `internal/web/static/style.css`, where only the
prefers-reduced-motion reset keeps `!important`, and `javascript:S1874` in
`internal/web/static/form-actions.js`, whose unsaved-changes guard still sets
the deprecated `BeforeUnloadEvent.returnValue` for Chrome and Edge before 119.

The repository adds jobs for the tag-gated suites, on every push.
`go-vet-tagged` vets every `integration` and `e2e` tagged package.
`go-test-e2e` builds the CLI and runs the `e2e` suites with the headless
Chromium of the test tools, and it fails if any test skips. The browser test
skips when it finds no browser, so a skip would hide missing coverage.
`go-test-integration` builds both binaries and runs the `integration` suites
one package at a time (`-p 1`). Instead of per-test `docker run` containers,
it uses two job PostgreSQL services with the harness image and options, one
with and one without the `pg_stat_statements` preload: the runners have no
Docker daemon. The harnesses read `PACKMON_TEST_POSTGRES_URL` and
`PACKMON_TEST_POSTGRES_PLAIN_URL` and reset the server like a fresh container
before every test. Tests that need a Docker daemon are skipped by name from
`.gitlab/integration-docker-only.txt`, each with its reason; `make
test-integration` still runs them on a host with Docker.
`scripts/tagged-test-packages.sh` derives the package lists, so a new tagged
test package runs without a pipeline edit. Further jobs repeat the remaining
gates of `make verify` with the Makefile's pins: `hadolint`,
`non-go-format`, `psscriptanalyzer`, `go-coverage-gate` (the 79.5 % total
floor on `go-test`'s profile), `gosec`, and `trivy-fs`. ShellCheck has no
blocking job (operator decision 2026-12-06): the shared report-only
`shellcheck-report` job runs it over every `*.sh` and SonarQube imports the
findings; `make lint-shell` stays a local gate. The tagged
golangci-lint pass of `make lint` stays local until its existing findings are
fixed.

The GitLab consumer template parses `feed_status`, `db_stale`, and
`db_age_days` from the JSON result artifact and writes degraded coverage into
the job log independently from finding count or exit-code mapping. No GitHub
Actions template is maintained any more.

`tests/ci` checks only that the GitLab template's container image stays
digest-pinned; its YAML and contract behavior are not validated locally. A
real GitLab runner validation remains externally dependent on a GitLab project
and registered runner.

## Monitoring and Operations

The metrics endpoint emits Prometheus text metrics for:

- HTTP request count and duration histogram buckets for SLO/percentile
  alerting;
- packages scanned and scan findings from the `scan_log_totals` view over
  retained scan-log rows;
- current finding totals for vulnerability, malicious, supply-chain-risk, and
  lifecycle finding types plus current severity totals from vulnerability,
  malicious, and reputation-backed findings;
- feed last sync, current status, and age;
- feed timeouts;
- queue size, oldest job, errors, and recovered stuck jobs;
- DB pool state;
- migration version;
- metrics store read failures;
- auth login failures and degraded responses.

Metrics bind to `127.0.0.1` by default.

Dedicated rate-limit rejection logs are debug-level; the request-completion log
is the warning-level per-request 429 signal. Refresh-queue workers suppress
repeated dequeue/reset database errors inside a short window so a database
outage does not create an unbounded worker log storm. HTTP shutdown logs include
the concrete shutdown error string when a listener fails to stop cleanly.
Request-path log fields use low-cardinality route labels such as
`/api/v1/packages/{ecosystem}/{name...}` or `(unmatched-route)` instead of raw
URL paths, so unauthenticated clients cannot persist arbitrary path text in
server logs.
API v1 handler-level operational warning and error logs include the request
correlation ID, and request-body JSON decode diagnostics are logged and returned
as bounded categories rather than attacker-sized decoder text.
Feed syncers sanitize git subprocess diagnostics, filesystem walker errors, and
persisted `feed_sync_status.last_error` values through the shared diagnostic
redaction path; git-backed feed helpers capture child output instead of wiring
it directly to process stderr. `packmon-server` startup, schema-check,
background-worker, and fatal error logs (and the stderr fatal fallback) use the
same redaction, bounded to 512 bytes.

Backups are intentionally simple: periodic `pg_dump`, seven-day local
retention, and storage outside the application data path. External backup
systems are responsible for off-host retention.

## Test and Quality Requirements

Normal local gate:

```bash
mkdir -p .gotmp
export GOTMPDIR="$PWD/.gotmp"
PACKAGES="$(go list ./... | grep -v /node_modules/)"
GOSEC_DIRS="$(go list -f '{{.Dir}}' ./... | grep -v node_modules)"
GOFMT_FILES="$(git ls-files '*.go')"
gofumpt -extra -l ${GOFMT_FILES}
go test -count=1 ${PACKAGES}
go test -race -count=1 -coverprofile=coverage.out ${PACKAGES}
go run ./tools/checkcoverage -profile=coverage.out -min=79.5
go vet ${PACKAGES}
golangci-lint run ${GOSEC_DIRS}
govulncheck ${PACKAGES}
gosec -nosec-require-rules -nosec-require-justification ${GOSEC_DIRS}
```

The package lists exclude `node_modules`, matching `GO_PACKAGES` in the
Makefile: with the web toolchain installed, `go list ./...` also reports
`node_modules/flatted/golang/pkg/flatted`, which is not Packmon code.
`GOSEC_DIRS` filters on `node_modules` without slashes because
`go list -f '{{.Dir}}'` prints backslash-separated paths on Windows.
`golangci-lint` gets directories rather than import paths because it treats a
non-relative argument as a path below the current directory.

Build and tagged test gate:

```bash
go build -o .build/packmon ./cmd/packmon
go build -o .build/packmon-server ./cmd/packmon-server
GOTMPDIR="$PWD/.gotmp" PACKMON_TEST_BIN_DIR=.build go test -count=1 -tags integration ./tests/integration ./internal/db/postgres ./internal/db/postgres/migrations ./internal/server
GOTMPDIR="$PWD/.gotmp" PACKMON_TEST_BIN_DIR=.build go test -count=1 -tags e2e ./tests/e2e
```

The `integration` tag gates tests in four packages: `./tests/integration`,
`./internal/db/postgres`, `./internal/db/postgres/migrations`, and
`./internal/server`. `make test-integration` builds both binaries and runs all
four; running only `./tests/integration` skips the tagged PostgreSQL store,
migration, and server tests. Each Docker-backed harness starts its own
PostgreSQL container per test unless `PACKMON_TEST_POSTGRES_URL` (and, for
the migration tests, `PACKMON_TEST_POSTGRES_PLAIN_URL`) names a throwaway
server's maintenance database with the user `packmon:packmon`. The harness
then drops that server's `packmon` database and the fixed list of roles the tests create,
creates an empty `packmon` database, and runs the test against it. Run such
packages with `-p 1`, and skip the tests listed in
`.gitlab/integration-docker-only.txt`, as the `go-test-integration` job does.

The Docker/PostgreSQL production integration test is the strongest local proxy
for a real deployment:

```bash
PACKMON_TEST_BIN_DIR=.build go test -count=1 -tags integration -run '^TestProductionServerWithPostgresAndAPIKey$' -v ./tests/integration
```

## Open External Validation

The only documented open validation gap is the real GitLab runner test:

- GitLab server/project available;
- runner registered;
- shared template run in a real pipeline;
- binary download and checksum verified in pipeline;
- JSON, SARIF, JUnit, checksum, and Sigstore bundle artifacts visible in GitLab.

Fork-local note: this fork currently does not operate GitLab or CI/CD release
pipelines. GitLab/CI/CD delivery findings are deferred in
`docs/deferred-scope.md` and are not current blockers for source-build/local
Windows use. Re-open that scope before enabling CI/CD, publishing release
binaries, or making Packmon a required pipeline gate.
