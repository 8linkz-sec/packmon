package ghsa

import (
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
)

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
