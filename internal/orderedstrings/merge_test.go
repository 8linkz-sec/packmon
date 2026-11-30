package orderedstrings

import (
	"reflect"
	"testing"
)

func TestMergeNonEmptyPreservesFirstOccurrenceAndWhitespace(t *testing.T) {
	got := MergeNonEmpty([]string{" build ", "", "direct", " build "}, []string{"direct", "transitive", ""})
	want := []string{" build ", "direct", "transitive"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MergeNonEmpty() = %#v, want %#v", got, want)
	}
}
