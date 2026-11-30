package socket

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestSocketStatusKeepsCountsAndDropsRawIssueDetails(t *testing.T) {
	t.Parallel()

	response := &scoreResponse{
		Issues:  []issueEntry{{Type: "malware", Description: "private provider detail"}, {Type: "quality"}},
		Package: &packageInfo{Version: " 1.2.3 "},
		Score:   &scoreData{Overall: 7.5, Supply: 4.5},
	}
	raw := normalizedSocketStatus("checked", response)
	var status socketCheckStatusResult
	if err := json.Unmarshal(raw, &status); err != nil {
		t.Fatal(err)
	}
	if status.IssueCount != 2 || status.SecurityIssueCount != 1 || status.PackageVersion != "1.2.3" || status.Score == nil || status.Score.Overall != 7.5 || status.Score.SupplyChain != 4.5 {
		t.Fatalf("normalized status = %+v", status)
	}
	if bytes.Contains(raw, []byte("private provider detail")) {
		t.Fatalf("status contains raw issue detail: %s", raw)
	}
}

func TestSocketIssueVersionsDeduplicatesAcrossProviderFields(t *testing.T) {
	t.Parallel()

	issue := issueEntry{Version: " 1 ", PackageVersion: "2", Versions: []string{"1", " 3 "}, AffectedVersions: []string{"", "2"}}
	raw := socketIssueVersions(issue, &packageInfo{Version: "3"})
	var versions []string
	if err := json.Unmarshal(raw, &versions); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(versions, []string{"1", "2", "3"}) {
		t.Fatalf("versions = %v", versions)
	}
	if got := socketIssueVersions(issueEntry{}, nil); got != nil {
		t.Fatalf("empty versions = %s, want nil", got)
	}
}
