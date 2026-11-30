package ghsa

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestGHSASyncRecordsCanceledCloneFailure(t *testing.T) {
	store := &ghsaStoreStub{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := NewSyncer(nil, t.TempDir()).Sync(ctx, store)
	if result != nil || !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "pull with changed files") {
		t.Fatalf("Sync(canceled clone) = %+v, %v", result, err)
	}
	if len(store.statuses) != 1 || store.statuses[0].LastSyncStatus != db.FeedSyncStatusError {
		t.Fatalf("recorded statuses = %+v, want one terminal failure", store.statuses)
	}
}

func TestGHSAAffectedVersionsDeduplicateAcrossEntries(t *testing.T) {
	t.Parallel()
	packages := mapGHSAAffectedPackages(&ghsaAdvisory{Affected: []ghsaAffected{
		{Package: ghsaPackage{Ecosystem: "Go", Name: "example.com/lib"}, Versions: []string{"1.0.0", "1.0.0"}},
		{Package: ghsaPackage{Ecosystem: "Go", Name: "example.com/lib"}, Versions: []string{"1.0.0", "1.1.0"}},
	}})
	if len(packages) != 1 {
		t.Fatalf("affected packages = %d, want one merged package", len(packages))
	}
	var versions []string
	if err := json.Unmarshal(packages[0].VersionsAffected, &versions); err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 || versions[0] != "1.0.0" || versions[1] != "1.1.0" {
		t.Fatalf("affected versions = %q, want unique versions in first-seen order", versions)
	}
}

func TestGHSASyncMetadataRequiresBothCurrentVersions(t *testing.T) {
	t.Parallel()

	if ghsaSyncMetadataIsCurrent(nil) {
		t.Fatal("nil status must require repair")
	}
	if ghsaSyncMetadataIsCurrent(&db.FeedSyncStatus{Metadata: ghsaSyncMetadataJSON(false)}) {
		t.Fatal("stale affected-package repair version marked current")
	}
	if !ghsaSyncMetadataIsCurrent(&db.FeedSyncStatus{Metadata: ghsaSyncMetadataJSON(true)}) {
		t.Fatal("current importer and repair versions marked stale")
	}
	if ghsaSyncMetadataIsCurrent(&db.FeedSyncStatus{Metadata: []byte(`{"importer_version":0,"affected_package_repair_version":999}`)}) {
		t.Fatal("stale importer version marked current")
	}
}
