package synccontract

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/8linkz-sec/packmon/internal/db"
)

func TestResponseFromNilExportKeepsEmptyDatasetsOnWire(t *testing.T) {
	t.Parallel()

	response := ResponseFromExport(nil, "degraded", map[string]string{"osv": "unavailable"})
	if response.FeedStatus != "degraded" || response.FeedVersions["osv"] != "unavailable" {
		t.Fatalf("nil export feed state = %q, %#v", response.FeedStatus, response.FeedVersions)
	}
	if response.SyncedAt != "" || response.SyncedXID != 0 || response.Truncated || response.HasMore || response.NextCursor != nil {
		t.Fatalf("nil export pagination and timestamp = %+v, want zero values", response)
	}

	payload, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("marshal nil export response: %v", err)
	}
	for _, field := range []string{"vulnerabilities", "malicious", "reputation", "lifecycle"} {
		if !strings.Contains(string(payload), `"`+field+`":[]`) {
			t.Fatalf("nil export %s = %s, want an empty JSON array", field, payload)
		}
	}
}

func TestCursorIsZero(t *testing.T) {
	t.Parallel()

	if !(Cursor{}).IsZero() {
		t.Fatal("Cursor{}.IsZero() = false, want true")
	}
	nonZero := []Cursor{
		{Vulnerabilities: 1},
		{Malicious: 2},
		{Reputation: 3},
		{Lifecycle: 4},
		{VulnerabilitiesCursor: "v"},
		{MaliciousCursor: "m"},
		{ReputationCursor: "r"},
		{LifecycleCursor: "l"},
		{VulnerabilitiesDone: true},
		{MaliciousDone: true},
		{ReputationDone: true},
		{LifecycleDone: true},
	}
	for i, cursor := range nonZero {
		if cursor.IsZero() {
			t.Fatalf("case %d: %+v IsZero() = true, want false", i, cursor)
		}
	}
}

func TestCursorFromDBMapsAllFieldsAndNil(t *testing.T) {
	t.Parallel()

	if got := cursorFromDB(nil); got != nil {
		t.Fatalf("cursorFromDB(nil) = %+v, want nil", got)
	}

	got := cursorFromDB(&db.SyncCursor{
		Vulnerabilities:       1,
		Malicious:             2,
		Reputation:            3,
		Lifecycle:             4,
		VulnerabilitiesCursor: "vc",
		MaliciousCursor:       "mc",
		ReputationCursor:      "rc",
		LifecycleCursor:       "lc",
		VulnerabilitiesDone:   true,
		MaliciousDone:         true,
		ReputationDone:        true,
		LifecycleDone:         true,
	})
	if got == nil {
		t.Fatal("cursorFromDB(non-nil) = nil, want cursor")
	}
	want := Cursor{
		Vulnerabilities:       1,
		Malicious:             2,
		Reputation:            3,
		Lifecycle:             4,
		VulnerabilitiesCursor: "vc",
		MaliciousCursor:       "mc",
		ReputationCursor:      "rc",
		LifecycleCursor:       "lc",
		VulnerabilitiesDone:   true,
		MaliciousDone:         true,
		ReputationDone:        true,
		LifecycleDone:         true,
	}
	if *got != want {
		t.Fatalf("cursorFromDB() = %+v, want %+v", *got, want)
	}
}
