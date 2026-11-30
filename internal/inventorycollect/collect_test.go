package inventorycollect

import (
	"errors"
	"os"
	"reflect"
	"testing"
)

func TestCollectContinuesAfterPerFileFailureAndPreservesWarnings(t *testing.T) {
	root := t.TempDir()
	discover := func(_ string, _ int) ([]string, []string, error) {
		return []string{"bad", "good"}, []string{"discovery warning"}, nil
	}
	parse := func(_ *os.Root, file string) ([]string, error) {
		if file == "bad" {
			return nil, errors.New("bad file")
		}
		return []string{"a", "a", "b"}, nil
	}
	dedup := func(items []string) []string { return []string{items[0], items[2]} }
	got, err := Collect(root, 3, discover, parse, dedup)
	if err != nil || got.Files != 2 || !reflect.DeepEqual(got.Items, []string{"a", "b"}) ||
		!reflect.DeepEqual(got.ParseErrors, []string{"bad file"}) || !reflect.DeepEqual(got.DiscoveryWarnings, []string{"discovery warning"}) {
		t.Fatalf("Collect() = %#v, %v", got, err)
	}
}

func TestCollectStopsBeforeParsingWhenDiscoveryOrRootOpenFails(t *testing.T) {
	parseCalled := false
	parse := func(_ *os.Root, _ string) ([]string, error) {
		parseCalled = true
		return nil, nil
	}
	dedup := func(items []string) []string { return items }
	discoveryFailure := errors.New("discovery failed")
	failedDiscovery := func(_ string, _ int) ([]string, []string, error) {
		return nil, nil, discoveryFailure
	}
	if _, err := Collect(t.TempDir(), 1, failedDiscovery, parse, dedup); !errors.Is(err, discoveryFailure) || parseCalled {
		t.Fatalf("Collect(discovery failure) = %v, parse called %t", err, parseCalled)
	}

	missingRoot := t.TempDir() + string(os.PathSeparator) + "missing"
	discover := func(_ string, _ int) ([]string, []string, error) {
		return []string{"file"}, nil, nil
	}
	if _, err := Collect(missingRoot, 1, discover, parse, dedup); err == nil || parseCalled {
		t.Fatalf("Collect(missing root) = %v, parse called %t", err, parseCalled)
	}
}

func TestCollectStopsWhenAbsoluteRootResolutionFails(t *testing.T) {
	wantErr := errors.New("cannot resolve root")
	parseCalled := false
	discover := func(_ string, _ int) ([]string, []string, error) {
		return []string{"file"}, nil, nil
	}
	parse := func(_ *os.Root, _ string) ([]string, error) {
		parseCalled = true
		return nil, nil
	}
	dedup := func(items []string) []string { return items }
	resolve := func(string) (string, error) { return "", wantErr }

	got, err := collectWithRootResolver(t.TempDir(), 1, discover, parse, dedup, resolve)
	if !errors.Is(err, wantErr) || parseCalled || got.Files != 0 {
		t.Fatalf("Collect(root resolution failure) = (%#v, %v), parse called %t", got, err, parseCalled)
	}
}
