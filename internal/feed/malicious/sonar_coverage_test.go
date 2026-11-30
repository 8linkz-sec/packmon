package malicious

import (
	"testing"
	"time"
)

func TestOpenSSFWithdrawalRequiresMarkerOrWithdrawnRoot(t *testing.T) {
	t.Parallel()

	withdrawn := time.Time{}
	for _, tc := range []struct {
		path  string
		entry *malEntry
		want  bool
	}{
		{path: "withdrawn", entry: &malEntry{}, want: true},
		{path: "withdrawn/pkg/MAL-1.json", entry: &malEntry{}, want: true},
		{path: "withdrawn-old/pkg/MAL-1.json", entry: &malEntry{}, want: false},
		{path: "malicious/pkg/MAL-1.json", entry: &malEntry{Withdrawn: &withdrawn}, want: true},
	} {
		if got := isWithdrawnEntry(tc.entry, tc.path); got != tc.want {
			t.Errorf("isWithdrawnEntry(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}
