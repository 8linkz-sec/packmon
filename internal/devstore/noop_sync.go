package devstore

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/8linkz-sec/packmon/internal/db"
)

func (s *Store) ExportSync(_ context.Context, opts db.SyncExportOptions) (*db.SyncExport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	snapshot := opts.SnapshotAt.UTC()
	if snapshot.IsZero() {
		snapshot = time.Now().UTC()
	}

	ecosystems := make(map[string]struct{}, len(opts.Ecosystems))
	for _, eco := range opts.Ecosystems {
		ecosystems[strings.TrimSpace(eco)] = struct{}{}
	}

	out := &db.SyncExport{
		SyncedAt:        snapshot,
		Vulnerabilities: []db.SyncVulnerability{},
		Malicious:       make([]db.SyncMalicious, 0, len(s.malicious)),
		Truncated:       false,
	}

	out.Malicious = s.maliciousSyncRows(ecosystems, opts.Since != nil)
	slices.SortFunc(out.Malicious, func(a, b db.SyncMalicious) int {
		if a.Ecosystem != b.Ecosystem {
			return strings.Compare(a.Ecosystem, b.Ecosystem)
		}
		if a.Name != b.Name {
			return strings.Compare(a.Name, b.Name)
		}
		return strings.Compare(a.ID, b.ID)
	})

	return out, nil
}

func (s *Store) maliciousSyncRows(ecosystems map[string]struct{}, includeDeleted bool) []db.SyncMalicious {
	rows := make([]db.SyncMalicious, 0, len(s.malicious))
	for _, finding := range s.malicious {
		if !includedSyncEcosystem(ecosystems, finding.Ecosystem) {
			continue
		}
		rows = append(rows, db.SyncMalicious{
			ID: finding.ID, Ecosystem: finding.Ecosystem, Name: finding.Name,
			VersionRanges: string(finding.VersionRanges), Versions: string(finding.Versions),
			ReferenceURLs: string(finding.ReferenceURLs), RiskType: finding.RiskType,
			Severity: finding.Severity, Summary: finding.Summary, Source: finding.Source,
		})
	}
	if includeDeleted {
		for _, tombstone := range s.maliciousDel {
			if includedSyncEcosystem(ecosystems, tombstone.Ecosystem) {
				rows = append(rows, tombstone)
			}
		}
	}
	return rows
}

func includedSyncEcosystem(ecosystems map[string]struct{}, ecosystem string) bool {
	if len(ecosystems) == 0 {
		return true
	}
	_, ok := ecosystems[ecosystem]
	return ok
}

func noopMaliciousTombstone(finding db.MaliciousFinding) db.SyncMalicious {
	versions := ""
	if len(finding.Versions) > 0 {
		versions = string(finding.Versions)
	}
	versionRanges := ""
	if len(finding.VersionRanges) > 0 {
		versionRanges = string(finding.VersionRanges)
	}
	referenceURLs := ""
	if len(finding.ReferenceURLs) > 0 {
		referenceURLs = string(finding.ReferenceURLs)
	}
	return db.SyncMalicious{
		ID:            finding.ID,
		Ecosystem:     finding.Ecosystem,
		Name:          finding.Name,
		VersionRanges: versionRanges,
		Versions:      versions,
		ReferenceURLs: referenceURLs,
		RiskType:      finding.RiskType,
		Severity:      finding.Severity,
		Summary:       finding.Summary,
		Source:        finding.Source,
		Withdrawn:     true,
	}
}
