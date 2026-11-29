package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/8linkz-sec/packmon/internal/domain"
	"github.com/8linkz-sec/packmon/internal/ioutils"
	"github.com/8linkz-sec/packmon/internal/parser"
	"github.com/8linkz-sec/packmon/internal/plural"
	"github.com/8linkz-sec/packmon/internal/scanner"
	"github.com/8linkz-sec/packmon/internal/termtext"
)

type outdatedOptions struct {
	Context        context.Context
	Ecosystems     string
	MaxDepth       int
	IncludeDev     bool
	OutputHTML     string
	Quiet          bool
	resolver       packageUpdateResolver
	SBOMFiles      []string
	Timeout        int
	LatestRegistry latestRegistryConfig
}

type outdatedPackage struct {
	Name       string
	Version    string
	Ecosystem  domain.Ecosystem
	LockFile   string
	SourceType string
	Dev        bool
	Direct     bool
	Indirect   bool
	Optional   bool
	Peer       bool
	Via        []string
	Parents    []domain.PackageParent
	SourceRefs []string
	// DeclaredVersion is the human-readable version hint next to an opaque
	// pin (GitHub Actions "# v1.2.3" comment); local reporting only.
	DeclaredVersion string
}

type outdatedRow struct {
	Name      string
	Installed string
	Latest    string
	Ecosystem string
	Scope     string
	Relation  string
	Via       string
	Flags     string
	LockFile  string
}

type outdatedReport struct {
	Lang              string
	Messages          outdatedHTMLMessages
	Target            string
	ScannedAt         string
	ScannedAtDateTime string
	Total             int
	Outdated          []outdatedRow
	UpToDate          int
	Unknown           int
	LockFiles         int
	SBOMFiles         int
	PackageWord       string
	// Warnings are the diagnostics shown at the top of the HTML report:
	// unparsed inventory files and failed registry lookups. The HTML writer
	// caps them; the terminal prints its own warnings to stderr.
	Warnings []string
}

type outdatedHTMLMessages struct {
	DocumentTitle         string
	Heading               string
	ReportType            string
	OutdatedLabel         string
	UpToDateLabel         string
	UnknownLabel          string
	ProvenanceHeading     string
	ProvenanceDescription string
	OutdatedCardsLabel    string
	OutdatedTableLabel    string
	PackageColumn         string
	InstalledColumn       string
	LatestColumn          string
	EcosystemColumn       string
	ProvenanceColumn      string
	LockfileColumn        string
	ScopeLabel            string
	RelationLabel         string
	ViaLabel              string
	FlagsLabel            string
	ProvenanceSummary     string
	LockfilesLabel        string
	SBOMFilesLabel        string
}

func runOutdatedWithOptions(args []string, opts outdatedOptions) error {
	// Quiet mode without an HTML report has no output to fill, so it skips the
	// registry lookups. It still collects the inventory: discovery and parser
	// failures must reach the exit code, and parse warnings still go to stderr.
	exitCodeOnly := opts.Quiet && strings.TrimSpace(opts.OutputHTML) == ""

	scanPath := "."
	if len(args) > 0 {
		scanPath = args[0]
	}
	absPath, err := filepath.Abs(scanPath)
	if err != nil {
		return withExitCode(ExitOperational, fmt.Errorf("resolve path: %w", err))
	}

	collection, err := collectOutdatedPackageCollection(absPath, opts)
	if err != nil {
		return withDefaultExitCode(ExitOperational, err)
	}
	report := buildInitialOutdatedReport(scanPath, collection)
	if collection.LockFiles == 0 && collection.SBOMFiles == 0 {
		if !opts.Quiet {
			fmt.Println("No lockfiles found.")
		}
		return withDefaultExitCode(ExitOperational, finishOutdatedReport(opts, report))
	}

	packages, err := collectOutdatedPackages(collection)
	if err != nil {
		return err
	}
	if len(packages) == 0 {
		// Nothing parseable is a parser failure, not an empty inventory.
		if err := inventoryParseError(collection); err != nil {
			return err
		}
		if !opts.Quiet {
			fmt.Println("No packages found.")
		}
		return withDefaultExitCode(ExitOperational, finishOutdatedReport(opts, report))
	}
	if exitCodeOnly {
		return inventoryParseError(collection)
	}

	if !opts.Quiet {
		fmt.Fprintf(os.Stderr, "Checking %s for updates...\n", plural.Count(len(packages), "package", "packages"))
	}

	results, lookupWarnings := resolveOutdatedStatuses(packages, opts)
	report = applyOutdatedStatusesToReport(report, packages, results)
	report.Warnings = outdatedReportWarnings(collection, lookupWarnings)

	if !opts.Quiet {
		printOutdatedReport(report)
	}
	if err := finishOutdatedReport(opts, report); err != nil {
		return withDefaultExitCode(ExitOperational, err)
	}
	// Partial parse errors leave the report incomplete, so the run still exits
	// with parser failure after reporting what could be parsed.
	return inventoryParseError(collection)
}

func defaultOutdatedHTMLMessages() outdatedHTMLMessages {
	return outdatedHTMLMessages{
		DocumentTitle:         "Outdated Packages - Packmon Report",
		Heading:               "Outdated Packages",
		ReportType:            "Packmon Outdated Report",
		OutdatedLabel:         "outdated",
		UpToDateLabel:         "up to date",
		UnknownLabel:          "unknown",
		ProvenanceHeading:     "Package provenance.",
		ProvenanceDescription: "Scope is where Packmon found the dependency (runtime, dev, ci, sbom). Relation is its graph relationship (direct, transitive, workflow). Via lists npm parent roots when known. Flags show optional/peer or source-specific markers.",
		OutdatedCardsLabel:    "Outdated packages cards",
		OutdatedTableLabel:    "Outdated packages table",
		PackageColumn:         "Package",
		InstalledColumn:       "Installed",
		LatestColumn:          "Latest",
		EcosystemColumn:       "Ecosystem",
		ProvenanceColumn:      "Provenance",
		LockfileColumn:        "Lockfile",
		ScopeLabel:            "Scope",
		RelationLabel:         "Relation",
		ViaLabel:              "Via",
		FlagsLabel:            "Flags",
		ProvenanceSummary:     "Provenance and source",
		LockfilesLabel:        "lockfiles",
		SBOMFilesLabel:        "SBOM files",
	}
}

func collectOutdatedPackageCollection(absPath string, opts outdatedOptions) (*scanner.PackageCollection, error) {
	reg := parser.NewRegistry()
	return scanner.CollectPackages(scanner.CollectConfig{
		Registry:   reg,
		Root:       absPath,
		MaxDepth:   opts.MaxDepth,
		Ecosystems: splitCSV(opts.Ecosystems),
		SBOMFiles:  opts.SBOMFiles,
		IncludeDev: opts.IncludeDev,
	})
}

func collectOutdatedPackages(collection *scanner.PackageCollection) ([]outdatedPackage, error) {
	if err := fatalCollectionParseError(collection); err != nil {
		return nil, err
	}
	if collection == nil {
		return nil, nil
	}

	type pkgKey struct {
		eco, name, version string
	}

	seen := make(map[pkgKey]struct{})
	packages := make([]outdatedPackage, 0, len(collection.Entries))
	for _, parseErr := range collection.ParseErrors {
		fmt.Fprintf(os.Stderr, "warning: parse error in %s\n", termtext.Sanitize(parseErr))
	}
	for _, entry := range collection.Entries {
		p := entry.Package
		key := pkgKey{string(p.Ecosystem), p.Name, p.Version}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		packages = append(packages, outdatedPackage{
			Name:            p.Name,
			Version:         p.Version,
			Ecosystem:       p.Ecosystem,
			LockFile:        entry.SourceFile,
			SourceType:      entry.SourceType,
			Dev:             p.Dev,
			Direct:          p.Direct,
			Indirect:        p.Indirect,
			Optional:        p.Optional,
			Peer:            p.Peer,
			Via:             append([]string(nil), p.Via...),
			Parents:         append([]domain.PackageParent(nil), p.Parents...),
			SourceRefs:      append([]string(nil), p.SourceRefs...),
			DeclaredVersion: p.DeclaredVersion,
		})
	}
	return packages, nil
}

func buildInitialOutdatedReport(scanPath string, collection *scanner.PackageCollection) outdatedReport {
	scannedAt := time.Now().UTC()
	report := outdatedReport{
		Lang:              defaultGeneratedHTMLReportLang,
		Messages:          defaultOutdatedHTMLMessages(),
		Target:            scanPath,
		ScannedAt:         formatReportTimestamp(scannedAt),
		ScannedAtDateTime: formatReportTimestampDateTime(scannedAt),
		PackageWord:       "packages",
	}
	if collection != nil {
		report.LockFiles = collection.LockFiles
		report.SBOMFiles = collection.SBOMFiles
	}
	return report
}

// resolveOutdatedStatuses looks up the latest version of each package. It
// also returns the lookup-phase warnings for the HTML report; the terminal
// copy goes to stderr unless the run is quiet.
func resolveOutdatedStatuses(packages []outdatedPackage, opts outdatedOptions) ([]packageLatestStatus, []string) {
	ctx, phase := withRegistryLookupPhase(opts.Context, opts.Timeout)

	fallbackResolver := opts.resolver
	fallbackResolver.latestRegistry = fallbackResolver.latestRegistry.inheritFallback(opts.LatestRegistry)
	lookup := newCachedPackageUpdateLookupWithResolver(fallbackResolver)
	ecosystems := make([]domain.Ecosystem, 0, len(packages))
	for _, p := range packages {
		ecosystems = append(ecosystems, p.Ecosystem)
	}
	announceLookupPhaseWithCounts(os.Stderr, len(packages), countSlowLookups(ecosystems), opts.Quiet)
	progress := startLookupProgress(os.Stderr, len(packages), opts.Quiet, lookupProgressInterval)
	statuses := resolveLatestWithWorkerPool(ctx, packages, func(ctx context.Context, p outdatedPackage) packageLatestStatus {
		defer progress.increment()
		return resolveOutdatedLatestWithLookup(ctx, p, lookup)
	})
	progress.stop()

	if ctx.Err() == nil && !opts.Quiet {
		writeOutdatedLookupPhaseWarnings(os.Stderr, phase)
	}

	return statuses, outdatedLookupPhaseReportWarnings(phase, ctx.Err() != nil)
}

// outdatedLookupPhaseReportWarnings returns the lookup-phase warnings for the
// HTML report, worded like the list-all report's. A canceled phase stays
// silent: the user aborted, nothing failed.
func outdatedLookupPhaseReportWarnings(phase *registryLookupPhase, canceled bool) []string {
	if canceled {
		return nil
	}
	oversized := phase.oversizedCount()
	return registryLookupPhaseReportWarnings(phase.refusedCount()-oversized, oversized, phase.skippedCount(), phase.breakerOpen())
}

// outdatedReportWarnings orders the HTML report warnings: the incomplete
// inventory first, then the lookup failures.
func outdatedReportWarnings(collection *scanner.PackageCollection, lookupWarnings []string) []string {
	var warnings []string
	if warning := outdatedInventoryWarning(collection); warning != "" {
		warnings = append(warnings, warning)
	}
	return append(warnings, lookupWarnings...)
}

// outdatedInventoryWarning summarizes the inventory files that could not be
// parsed. Each parse diagnostic starts with the scan-relative path of its file
// (or an external SBOM's file name); the report names the file by its final
// path segment only, so it reveals neither the directory layout nor the
// parser's error detail. The full diagnostics stay on stderr.
func outdatedInventoryWarning(collection *scanner.PackageCollection) string {
	if collection == nil {
		return ""
	}
	seen := make(map[string]struct{}, len(collection.ParseErrors))
	var names []string
	for _, parseErr := range collection.ParseErrors {
		parseErr = strings.TrimSpace(parseErr)
		if parseErr == "" {
			continue
		}
		// An SBOM with several skipped components reports one diagnostic per
		// component; the file still counts once.
		source, _, _ := strings.Cut(parseErr, ": ")
		if _, ok := seen[source]; ok {
			continue
		}
		seen[source] = struct{}{}
		names = append(names, termtext.Sanitize(safeHTMLExternalPath(source)))
	}
	if len(names) == 0 {
		return ""
	}
	listed := strings.Join(names[:min(len(names), scanner.MaxUserFacingParseDiagnostics)], ", ")
	if omitted := len(names) - scanner.MaxUserFacingParseDiagnostics; omitted > 0 {
		listed += fmt.Sprintf(", and %d more", omitted)
	}
	return fmt.Sprintf("Inventory incomplete: %s could not be parsed: %s", plural.Count(len(names), "file", "files"), listed)
}

// writeOutdatedLookupPhaseWarnings reports the lookup failures by kind, so
// each count gets the advice that fits it: a discarded oversized response is
// neither a rate limit nor a timeout.
func writeOutdatedLookupPhaseWarnings(w io.Writer, phase *registryLookupPhase) {
	oversized := phase.oversizedCount()
	if refused := phase.refusedCount() - oversized; refused > 0 {
		_, _ = fmt.Fprintf(w, "warning: %d registry requests were refused or failed; some latest-version data is missing. Rerun the scan, raise --timeout, or route the lookups through a mirror.\n", refused)
	}
	if oversized > 0 {
		_, _ = fmt.Fprintf(w, "warning: %d registry responses exceeded the CLI's response size limit and were discarded; some latest-version data is missing. The limit bounds memory use; this is not a rate limit or a timeout, so rerunning the scan or allowing more time does not help.\n", oversized)
	}
	if phase.breakerOpen() {
		_, _ = fmt.Fprintf(w, "warning: %d lookups were skipped after %d consecutive registry request failures; check network connectivity and proxy settings.\n", phase.skippedCount(), registryBreakerThreshold)
	}
}

func applyOutdatedStatusesToReport(report outdatedReport, packages []outdatedPackage, statuses []packageLatestStatus) outdatedReport {
	report.Total = len(packages)
	report.PackageWord = "packages"
	if report.Total == 1 {
		report.PackageWord = "package"
	}

	for i, pkg := range packages {
		status := unknownLatestStatus()
		if i < len(statuses) {
			status = statuses[i]
		}
		if status.Unknown || status.Latest == "" {
			report.Unknown++
			continue
		}
		if status.Update != "yes" {
			report.UpToDate++
			continue
		}
		report.Outdated = append(report.Outdated, outdatedRow{
			Name:      pkg.Name,
			Installed: pkg.Version,
			Latest:    status.Latest,
			Ecosystem: string(pkg.Ecosystem),
			Scope:     outdatedPackageScope(pkg),
			Relation:  outdatedPackageRelation(pkg),
			Via:       strings.Join(pkg.Via, ", "),
			Flags:     outdatedPackageFlags(pkg),
			LockFile:  pkg.LockFile,
		})
	}

	sort.Slice(report.Outdated, func(i, j int) bool {
		if report.Outdated[i].Ecosystem != report.Outdated[j].Ecosystem {
			return report.Outdated[i].Ecosystem < report.Outdated[j].Ecosystem
		}
		return report.Outdated[i].Name < report.Outdated[j].Name
	})
	return report
}

func printOutdatedReport(report outdatedReport) {
	if len(report.Outdated) == 0 {
		fmt.Printf("\n%s\n", report.EmptyStateMessage())
		return
	}
	rows := make([]outdatedRow, 0, len(report.Outdated))
	for _, r := range report.Outdated {
		rows = append(rows, sanitizeOutdatedTerminalRow(r))
	}

	widths := outdatedReportWidths(rows)

	gap := "  "
	fmtStr := fmt.Sprintf("%%-%ds%s%%-%ds%s%%-%ds%s%%-%ds%s%%-%ds%s%%-%ds%s%%-%ds%s%%-%ds%s%%s\n",
		widths.name, gap, widths.installed, gap, widths.latest, gap, widths.ecosystem, gap,
		widths.scope, gap, widths.relation, gap, widths.via, gap, widths.flags, gap)

	fmt.Println()
	fmt.Printf(fmtStr, "PACKAGE", "INSTALLED", "LATEST", "ECOSYSTEM", "SCOPE", "RELATION", "VIA", "FLAGS", "LOCKFILE")
	for _, r := range rows {
		fmt.Printf(fmtStr, r.Name, r.Installed, r.Latest, r.Ecosystem, r.Scope, r.Relation, r.Via, r.Flags, r.LockFile)
	}

	fmt.Printf("\n%d outdated, %d up to date", len(rows), report.UpToDate)
	if report.Unknown > 0 {
		fmt.Printf(", %d unknown", report.Unknown)
	}
	fmt.Printf(" (%d total)\n", report.Total)
}

type outdatedWidths struct {
	name, installed, latest, ecosystem, scope, relation, via, flags int
}

func outdatedReportWidths(rows []outdatedRow) outdatedWidths {
	widths := outdatedWidths{name: 7, installed: 9, latest: 6, ecosystem: 9, scope: 5, relation: 8, via: 3, flags: 5}
	for _, row := range rows {
		widths.name = max(widths.name, len(row.Name))
		widths.installed = max(widths.installed, len(row.Installed))
		widths.latest = max(widths.latest, len(row.Latest))
		widths.ecosystem = max(widths.ecosystem, len(row.Ecosystem))
		widths.scope = max(widths.scope, len(row.Scope))
		widths.relation = max(widths.relation, len(row.Relation))
		widths.via = max(widths.via, len(row.Via))
		widths.flags = max(widths.flags, len(row.Flags))
	}
	return widths
}

func sanitizeOutdatedTerminalRow(r outdatedRow) outdatedRow {
	return outdatedRow{
		Name:      termtext.Sanitize(r.Name),
		Installed: termtext.Sanitize(r.Installed),
		Latest:    termtext.Sanitize(r.Latest),
		Ecosystem: termtext.Sanitize(r.Ecosystem),
		Scope:     termtext.Sanitize(r.Scope),
		Relation:  termtext.Sanitize(r.Relation),
		Via:       termtext.Sanitize(r.Via),
		Flags:     termtext.Sanitize(r.Flags),
		LockFile:  termtext.Sanitize(r.LockFile),
	}
}

func (r outdatedReport) EmptyStateMessage() string {
	if r.Unknown > 0 {
		if r.UpToDate > 0 {
			return fmt.Sprintf("No outdated packages found; %d up to date, latest status is unknown for %s (%d total).", r.UpToDate, plural.Count(r.Unknown, "package", "packages"), r.Total)
		}
		return fmt.Sprintf("No outdated packages found; latest status is unknown for %s (%d total).", plural.Count(r.Unknown, "package", "packages"), r.Total)
	}
	verb := "are"
	if r.UpToDate == 1 {
		verb = "is"
	}
	return fmt.Sprintf("All %s %s up to date.", plural.Count(r.UpToDate, "package", "packages"), verb)
}

func (r outdatedReport) EmptyStateClass() string {
	if r.Unknown > 0 {
		return "empty empty-unknown"
	}
	return "empty"
}

func finishOutdatedReport(opts outdatedOptions, report outdatedReport) error {
	if strings.TrimSpace(opts.OutputHTML) == "" {
		return nil
	}
	if err := ensureOutputDir(opts.OutputHTML); err != nil {
		return fmt.Errorf("prepare HTML output: %w", err)
	}
	if err := writeOutdatedHTML(opts.OutputHTML, report); err != nil {
		return err
	}
	if !opts.Quiet {
		fmt.Printf("HTML report written to: %s\n", opts.OutputHTML)
	}
	return nil
}

func outdatedPackageScope(p outdatedPackage) string {
	return packageStatusScope(packageStatusFromOutdatedPackage(p))
}

func outdatedPackageRelation(p outdatedPackage) string {
	return packageStatusRelation(packageStatusFromOutdatedPackage(p))
}

func outdatedPackageFlags(p outdatedPackage) string {
	return packageStatusFlags(packageStatusFromOutdatedPackage(p))
}

func writeOutdatedHTML(path string, report outdatedReport) error {
	report = htmlOutdatedReport(report)
	f, err := ioutils.OpenPrivateFile(path)
	if err != nil {
		return fmt.Errorf("html: create file %s: %w", path, err)
	}
	if err := outdatedHTMLTemplate().Execute(f, report); err != nil {
		ioutils.CloseSilently(f)
		return fmt.Errorf("html: render outdated report: %w", err)
	}
	return f.Close()
}

func htmlOutdatedReport(report outdatedReport) outdatedReport {
	if strings.TrimSpace(report.Lang) == "" {
		report.Lang = defaultGeneratedHTMLReportLang
	}
	report.Messages = defaultOutdatedHTMLMessages()
	report.Warnings = limitHTMLReportWarnings(report.Warnings)
	report.ScannedAtDateTime = reportTimestampDateTime(report.ScannedAt, report.ScannedAtDateTime)
	root := report.Target
	report.Target = htmlReportDisplayTarget(root)
	rows := make([]outdatedRow, 0, len(report.Outdated))
	for _, row := range report.Outdated {
		row.LockFile = htmlReportDisplaySourcePath(root, row.LockFile)
		rows = append(rows, row)
	}
	report.Outdated = rows
	return report
}
