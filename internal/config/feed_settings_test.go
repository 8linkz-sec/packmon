package config

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestF090NilConfigFeedAccessorsReturnZeroValues(t *testing.T) {
	var cfg *Config
	if got := cfg.FeedsSnapshot(); !reflect.DeepEqual(got, FeedsConfig{}) {
		t.Fatalf("FeedsSnapshot() = %+v, want zero value", got)
	}
	if got, ok := cfg.FeedSettings("osv"); ok || !reflect.DeepEqual(got, FeedSettings{}) {
		t.Fatalf("FeedSettings(osv) = %+v, %t, want zero value/false", got, ok)
	}
	if got := cfg.EffectiveFeedInterval("osv"); got != 0 {
		t.Fatalf("EffectiveFeedInterval(osv) = %s, want zero", got)
	}
	if err := cfg.SetFeedSettings(FeedSettings{Name: "osv", Mode: FeedModeSelf}); err == nil || err.Error() != "nil config" {
		t.Fatalf("SetFeedSettings() error = %v, want nil config", err)
	}
}

func TestF090FeedsSnapshotCopiesNamespaceSlices(t *testing.T) {
	cfg := &Config{Feeds: FeedsConfig{
		ReversingLabsExcludedNamespaces: []string{"npm/@private/", "maven/com.example:"},
		SocketExcludedNamespaces:        []string{"npm/@socket/", "pypi/internal-"},
	}}

	first := cfg.FeedsSnapshot()
	first.ReversingLabsExcludedNamespaces[0] = "mutated"
	first.SocketExcludedNamespaces[1] = "mutated"

	second := cfg.FeedsSnapshot()
	wantRL := []string{"npm/@private/", "maven/com.example:"}
	wantSocket := []string{"npm/@socket/", "pypi/internal-"}
	if !reflect.DeepEqual(second.ReversingLabsExcludedNamespaces, wantRL) {
		t.Fatalf("second ReversingLabs snapshot = %#v, want %#v", second.ReversingLabsExcludedNamespaces, wantRL)
	}
	if !reflect.DeepEqual(second.SocketExcludedNamespaces, wantSocket) {
		t.Fatalf("second Socket snapshot = %#v, want %#v", second.SocketExcludedNamespaces, wantSocket)
	}
	if !reflect.DeepEqual(cfg.Feeds.ReversingLabsExcludedNamespaces, wantRL) || !reflect.DeepEqual(cfg.Feeds.SocketExcludedNamespaces, wantSocket) {
		t.Fatalf("snapshot mutation changed live config: %+v", cfg.Feeds)
	}
}

func TestF090ConcurrentFeedReadersObserveCompleteTuples(t *testing.T) {
	tupleA := FeedSettings{Name: "vulncheck", Enabled: true, Mode: FeedModeSelf, SyncInterval: 15 * time.Minute, APIKey: "key-a"}
	tupleB := FeedSettings{Name: "vulncheck", Enabled: false, Mode: FeedModeExternal, SyncInterval: 2 * time.Hour, APIKey: "key-b"}
	cfg := &Config{FeedSync: FeedSyncConfig{Interval: time.Hour}}
	if err := cfg.SetFeedSettings(tupleA); err != nil {
		t.Fatalf("seed SetFeedSettings() error = %v", err)
	}

	start := make(chan struct{})
	errs := make(chan error, 1)
	report := func(err error) {
		select {
		case errs <- err:
		default:
		}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go runF090FeedWriter(cfg, &wg, start, report, tupleA, tupleB)
	for range 8 {
		wg.Add(1)
		go runF090FeedReader(cfg, &wg, start, report, tupleA, tupleB)
	}
	close(start)
	wg.Wait()
	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
}

func runF090FeedWriter(cfg *Config, wg *sync.WaitGroup, start <-chan struct{}, report func(error), tupleA, tupleB FeedSettings) {
	defer wg.Done()
	<-start
	for i := 0; i < 500; i++ {
		want := tupleA
		if i%2 != 0 {
			want = tupleB
		}
		if err := cfg.SetFeedSettings(want); err != nil {
			report(fmt.Errorf("writer SetFeedSettings: %w", err))
			return
		}
	}
}

func runF090FeedReader(cfg *Config, wg *sync.WaitGroup, start <-chan struct{}, report func(error), tupleA, tupleB FeedSettings) {
	defer wg.Done()
	<-start
	for range 500 {
		got, ok := cfg.FeedSettings("vulncheck")
		if !ok {
			report(fmt.Errorf("FeedSettings(vulncheck) returned ok=false"))
			return
		}
		if !f090FeedTupleEqual(got, tupleA) && !f090FeedTupleEqual(got, tupleB) {
			report(fmt.Errorf("reader observed mixed tuple: %+v", got))
			return
		}
	}
}

func f090FeedTupleEqual(got, want FeedSettings) bool {
	return got.Name == want.Name && got.Enabled == want.Enabled && got.Mode == want.Mode && got.SyncInterval == want.SyncInterval && got.APIKey == want.APIKey
}

func TestF090RejectedFeedUpdatePreservesStateAndNormalizedRoundTrip(t *testing.T) {
	cfg := &Config{
		FeedSync: FeedSyncConfig{Interval: 8 * time.Hour},
		Feeds: FeedsConfig{
			OSVEnabled:                      false,
			OSVMode:                         FeedModeSelf,
			OSVInterval:                     time.Hour,
			ReversingLabsEnabled:            true,
			ReversingLabsMode:               FeedModeSelf,
			ReversingLabsAPIKey:             "retained-key",
			ReversingLabsExcludedNamespaces: []string{"npm/@private/"},
			SocketExcludedNamespaces:        []string{"npm/@socket/"},
		},
	}
	before := cfg.FeedsSnapshot()
	if err := cfg.SetFeedSettings(FeedSettings{Name: " ReversingLabs ", Enabled: false, Mode: FeedModeExternal, APIKey: "replacement"}); err == nil {
		t.Fatal("SetFeedSettings(reversinglabs external) error = nil")
	}
	if after := cfg.FeedsSnapshot(); !reflect.DeepEqual(after, before) {
		t.Fatalf("rejected update changed state:\nbefore=%+v\nafter=%+v", before, after)
	}

	want := FeedSettings{Name: " OSV ", Enabled: true, Mode: FeedMode(" EXTERNAL "), SyncInterval: 3 * time.Hour}
	if err := cfg.SetFeedSettings(want); err != nil {
		t.Fatalf("SetFeedSettings(normalized OSV) error = %v", err)
	}
	got, ok := cfg.FeedSettings("  OsV  ")
	if !ok {
		t.Fatal("FeedSettings(normalized OSV) ok = false")
	}
	if got.Name != "osv" || !got.Enabled || got.Mode != FeedModeExternal || got.SyncInterval != 3*time.Hour {
		t.Fatalf("normalized OSV round trip = %+v", got)
	}
	if gotSnapshot := cfg.FeedsSnapshot(); !reflect.DeepEqual(gotSnapshot.ReversingLabsExcludedNamespaces, before.ReversingLabsExcludedNamespaces) || !reflect.DeepEqual(gotSnapshot.SocketExcludedNamespaces, before.SocketExcludedNamespaces) {
		t.Fatalf("normalized update changed unrelated namespace state: %+v", gotSnapshot)
	}
}

func TestNormalizeAndParseFeedMode(t *testing.T) {
	if got := NormalizeFeedName("  OSV  "); got != "osv" {
		t.Fatalf("NormalizeFeedName() = %q, want osv", got)
	}

	for _, raw := range []string{"self", " SELF ", "external", "EXTERNAL"} {
		mode, err := ParseFeedMode(raw)
		if err != nil {
			t.Fatalf("ParseFeedMode(%q) error = %v", raw, err)
		}
		if raw[0] == 'e' || raw[0] == 'E' || raw[1] == 'E' {
			if mode != FeedModeExternal {
				t.Fatalf("ParseFeedMode(%q) = %q, want external", raw, mode)
			}
			continue
		}
		if mode != FeedModeSelf {
			t.Fatalf("ParseFeedMode(%q) = %q, want self", raw, mode)
		}
	}

	if _, err := ParseFeedMode("invalid"); err == nil {
		t.Fatal("ParseFeedMode(invalid) error = nil, want error")
	}
}

func TestFeedModeOptions(t *testing.T) {
	selfOnly := FeedModeOptions(false)
	if len(selfOnly) != 1 || selfOnly[0].Value != FeedModeSelf || selfOnly[0].Label != string(FeedModeSelf) {
		t.Fatalf("FeedModeOptions(false) = %+v, want self option only", selfOnly)
	}

	external := FeedModeOptions(true)
	want := []FeedMode{FeedModeSelf, FeedModeExternal}
	if len(external) != len(want) {
		t.Fatalf("FeedModeOptions(true) = %+v, want %v", external, want)
	}
	for i, mode := range want {
		if external[i].Value != mode || external[i].Label != string(mode) {
			t.Fatalf("FeedModeOptions(true)[%d] = %+v, want value/label %q", i, external[i], mode)
		}
	}
}

func TestFeedSettingsMetadataComesFromDescriptorTable(t *testing.T) {
	src, err := os.ReadFile("feed_settings.go")
	if err != nil {
		t.Fatalf("read feed_settings.go: %v", err)
	}
	text := string(src)
	if !strings.Contains(text, "var feedDescriptors = []feedDescriptor") {
		t.Fatal("feed metadata should be centralized in feedDescriptors")
	}
	for _, forbidden := range []string{
		"switch NormalizeFeedName(name)",
		"names := []string{",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("feed metadata still uses duplicated pattern %q", forbidden)
		}
	}
}

func TestFeedExternalModeNamesComeFromDescriptorTable(t *testing.T) {
	want := []string{"osv", "ghsa", "openssf", "vulncheck", "cisakev", "epss", "socket"}
	if got := FeedExternalModeNames(); !reflect.DeepEqual(got, want) {
		t.Fatalf("FeedExternalModeNames() = %#v, want %#v", got, want)
	}
	for _, name := range want {
		if !FeedSupportsExternalMode(name) {
			t.Fatalf("FeedSupportsExternalMode(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"nvd", "endoflife", "reversinglabs", "malicious"} {
		if FeedSupportsExternalMode(name) {
			t.Fatalf("FeedSupportsExternalMode(%q) = true, want false", name)
		}
	}
}

type feedSettingsListCase struct {
	name            string
	wantName        string
	wantKey         string
	wantAPI         bool
	wantSupportsAPI bool
	wantSync        bool
	wantManualSync  bool
}

func TestFeedSettingsListAndEffectiveIntervals(t *testing.T) {
	cfg := &Config{
		FeedSync: FeedSyncConfig{Interval: 8 * time.Hour},
		Feeds: FeedsConfig{
			OSVEnabled:           true,
			GHSAEnabled:          true,
			OpenSSFEnabled:       true,
			VulnCheckEnabled:     true,
			CISAKEVEnabled:       true,
			EPSSEnabled:          true,
			NVDEnabled:           true,
			EndOfLifeEnabled:     true,
			SocketEnabled:        true,
			ReversingLabsEnabled: true,
			OSVMode:              FeedModeSelf,
			GHSAMode:             FeedModeExternal,
			OpenSSFMode:          FeedModeSelf,
			VulnCheckMode:        FeedModeExternal,
			CISAKEVMode:          FeedModeSelf,
			EPSSMode:             FeedModeSelf,
			NVDMode:              FeedModeExternal,
			EndOfLifeMode:        FeedModeSelf,
			SocketMode:           FeedModeExternal,
			ReversingLabsMode:    FeedModeSelf,
			OSVInterval:          30 * time.Minute,
			GHSAInterval:         time.Hour,
			VulnCheckInterval:    2 * time.Hour,
			EndOfLifeInterval:    3 * time.Hour,
			VulnCheckAPIKey:      "vc-token",
			NVDAPIKey:            "nvd-token",
			SocketAPIKey:         "socket-token",
			ReversingLabsAPIKey:  "rl-token",
		},
	}

	gotNames := make([]string, 0, len(cfg.FeedSettingsList()))
	for _, feed := range cfg.FeedSettingsList() {
		gotNames = append(gotNames, feed.Name)
	}
	wantNames := []string{"osv", "ghsa", "openssf", "vulncheck", "cisakev", "epss", "nvd", "endoflife", "socket", "reversinglabs"}
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Fatalf("FeedSettingsList names = %#v, want %#v", gotNames, wantNames)
	}

	tests := []feedSettingsListCase{
		{" OSV ", "osv", "", false, false, true, true},
		{"ghsa", "ghsa", "", false, false, true, true},
		{"openssf", "openssf", "", false, false, true, true},
		{"vulncheck", "vulncheck", "vc-token", true, true, true, true},
		{"cisakev", "cisakev", "", false, false, true, true},
		{"epss", "epss", "", false, false, true, true},
		{"nvd", "nvd", "nvd-token", false, true, true, true},
		{"endoflife", "endoflife", "", false, false, true, true},
		{"socket", "socket", "socket-token", true, true, false, false},
		{"reversinglabs", "reversinglabs", "rl-token", true, true, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.wantName, func(t *testing.T) {
			assertFeedSettingsListCase(t, cfg, tt)
		})
	}

	if _, ok := cfg.FeedSettings("unknown"); ok {
		t.Fatal("FeedSettings(unknown) ok = true, want false")
	}
	if got := (*Config)(nil).FeedSettingsList(); got != nil {
		t.Fatalf("nil Config FeedSettingsList = %#v, want nil", got)
	}
	if got := cfg.EffectiveFeedInterval("osv"); got != 30*time.Minute {
		t.Fatalf("EffectiveFeedInterval(osv) = %v, want 30m", got)
	}
	if got := cfg.EffectiveFeedInterval("epss"); got != 8*time.Hour {
		t.Fatalf("EffectiveFeedInterval(epss) = %v, want global interval", got)
	}
	if got := cfg.EffectiveFeedInterval("endoflife"); got != 3*time.Hour {
		t.Fatalf("EffectiveFeedInterval(endoflife) = %v, want 3h", got)
	}
	if got := cfg.EffectiveFeedInterval("socket"); got != 0 {
		t.Fatalf("EffectiveFeedInterval(socket) = %v, want 0", got)
	}
	if got := cfg.EffectiveFeedInterval("unknown"); got != 0 {
		t.Fatalf("EffectiveFeedInterval(unknown) = %v, want 0", got)
	}
}

func assertFeedSettingsListCase(t *testing.T, cfg *Config, tc feedSettingsListCase) {
	t.Helper()
	feed, ok := cfg.FeedSettings(tc.name)
	if !ok {
		t.Fatalf("FeedSettings(%q) ok = false, want true", tc.name)
	}
	if feed.Name != tc.wantName {
		t.Fatalf("FeedSettings(%q).Name = %q, want %q", tc.name, feed.Name, tc.wantName)
	}
	if feed.APIKey != tc.wantKey {
		t.Fatalf("FeedSettings(%q).APIKey = %q, want %q", tc.name, feed.APIKey, tc.wantKey)
	}
	if feed.RequiresAPIKey != tc.wantAPI {
		t.Fatalf("FeedSettings(%q).RequiresAPIKey = %v, want %v", tc.name, feed.RequiresAPIKey, tc.wantAPI)
	}
	if feed.SupportsAPIKey != tc.wantSupportsAPI {
		t.Fatalf("FeedSettings(%q).SupportsAPIKey = %v, want %v", tc.name, feed.SupportsAPIKey, tc.wantSupportsAPI)
	}
	if feed.SupportsSyncInterval != tc.wantSync {
		t.Fatalf("FeedSettings(%q).SupportsSyncInterval = %v, want %v", tc.name, feed.SupportsSyncInterval, tc.wantSync)
	}
	if feed.SupportsManualSync != tc.wantManualSync {
		t.Fatalf("FeedSettings(%q).SupportsManualSync = %v, want %v", tc.name, feed.SupportsManualSync, tc.wantManualSync)
	}
}

func TestSetFeedSettingsUpdatesEveryFeed(t *testing.T) {
	cfg := &Config{}

	tests := []struct {
		feed FeedSettings
		want func(t *testing.T, cfg *Config)
	}{
		{FeedSettings{Name: "osv", Enabled: true, Mode: FeedModeExternal, SyncInterval: -time.Second}, assertOSVFeedSettings},
		{FeedSettings{Name: "ghsa", Enabled: true, Mode: FeedModeSelf, SyncInterval: time.Hour}, assertGHSAFeedSettings},
		{FeedSettings{Name: "openssf", Enabled: true, Mode: FeedModeExternal, SyncInterval: 2 * time.Hour}, assertOpenSSFFeedSettings},
		{FeedSettings{Name: "vulncheck", Enabled: true, Mode: FeedModeSelf, SyncInterval: 3 * time.Hour, APIKey: " vc "}, assertVulnCheckFeedSettings},
		{FeedSettings{Name: "cisakev", Enabled: true, Mode: FeedModeExternal, SyncInterval: 4 * time.Hour}, assertCISAKEVFeedSettings},
		{FeedSettings{Name: "epss", Enabled: true, Mode: FeedModeSelf, SyncInterval: 5 * time.Hour}, assertEPSSFeedSettings},
		{FeedSettings{Name: "nvd", Enabled: true, Mode: FeedModeSelf, SyncInterval: 6 * time.Hour, APIKey: " nvd "}, assertNVDFeedSettings},
		{FeedSettings{Name: "endoflife", Enabled: true, Mode: FeedModeSelf, SyncInterval: 7 * time.Hour}, assertEndOfLifeFeedSettings},
		{FeedSettings{Name: "socket", Enabled: true, Mode: FeedModeExternal, APIKey: " socket "}, assertSocketFeedSettings},
		{FeedSettings{Name: "reversinglabs", Enabled: true, Mode: FeedModeSelf, APIKey: " rl "}, assertReversingLabsFeedSettings},
	}

	for _, tt := range tests {
		if err := cfg.SetFeedSettings(tt.feed); err != nil {
			t.Fatalf("SetFeedSettings(%q) error = %v", tt.feed.Name, err)
		}
		tt.want(t, cfg)
	}

	if err := cfg.SetFeedSettings(FeedSettings{Name: "reversinglabs", Mode: FeedModeExternal}); err == nil {
		t.Fatal("SetFeedSettings(reversinglabs external) error = nil, want error")
	}
	if err := cfg.SetFeedSettings(FeedSettings{Name: "nvd", Mode: FeedModeExternal}); err == nil {
		t.Fatal("SetFeedSettings(nvd external) error = nil, want error")
	}
	if err := cfg.SetFeedSettings(FeedSettings{Name: "unknown", Mode: FeedModeSelf}); err == nil {
		t.Fatal("SetFeedSettings(unknown) error = nil, want error")
	}
	if err := cfg.SetFeedSettings(FeedSettings{Name: "osv", Mode: FeedMode("bad")}); err == nil {
		t.Fatal("SetFeedSettings(invalid mode) error = nil, want error")
	}
}

func assertOSVFeedSettings(t *testing.T, cfg *Config) {
	t.Helper()
	if !cfg.Feeds.OSVEnabled || cfg.Feeds.OSVMode != FeedModeExternal || cfg.Feeds.OSVInterval != 0 {
		t.Fatalf("OSV settings not applied: %#v", cfg.Feeds)
	}
}

func assertGHSAFeedSettings(t *testing.T, cfg *Config) {
	t.Helper()
	if !cfg.Feeds.GHSAEnabled || cfg.Feeds.GHSAMode != FeedModeSelf || cfg.Feeds.GHSAInterval != time.Hour {
		t.Fatalf("GHSA settings not applied: %#v", cfg.Feeds)
	}
}

func assertOpenSSFFeedSettings(t *testing.T, cfg *Config) {
	t.Helper()
	if !cfg.Feeds.OpenSSFEnabled || cfg.Feeds.OpenSSFMode != FeedModeExternal || cfg.Feeds.OpenSSFInterval != 2*time.Hour {
		t.Fatalf("OpenSSF settings not applied: %#v", cfg.Feeds)
	}
}

func assertVulnCheckFeedSettings(t *testing.T, cfg *Config) {
	t.Helper()
	if !cfg.Feeds.VulnCheckEnabled || cfg.Feeds.VulnCheckMode != FeedModeSelf || cfg.Feeds.VulnCheckInterval != 3*time.Hour || cfg.Feeds.VulnCheckAPIKey != "vc" {
		t.Fatalf("VulnCheck settings not applied: %#v", cfg.Feeds)
	}
}

func assertCISAKEVFeedSettings(t *testing.T, cfg *Config) {
	t.Helper()
	if !cfg.Feeds.CISAKEVEnabled || cfg.Feeds.CISAKEVMode != FeedModeExternal || cfg.Feeds.CISAKEVInterval != 4*time.Hour {
		t.Fatalf("CISA KEV settings not applied: %#v", cfg.Feeds)
	}
}

func assertEPSSFeedSettings(t *testing.T, cfg *Config) {
	t.Helper()
	if !cfg.Feeds.EPSSEnabled || cfg.Feeds.EPSSMode != FeedModeSelf || cfg.Feeds.EPSSInterval != 5*time.Hour {
		t.Fatalf("EPSS settings not applied: %#v", cfg.Feeds)
	}
}

func assertNVDFeedSettings(t *testing.T, cfg *Config) {
	t.Helper()
	if !cfg.Feeds.NVDEnabled || cfg.Feeds.NVDMode != FeedModeSelf || cfg.Feeds.NVDInterval != 6*time.Hour || cfg.Feeds.NVDAPIKey != "nvd" {
		t.Fatalf("NVD settings not applied: %#v", cfg.Feeds)
	}
}

func assertEndOfLifeFeedSettings(t *testing.T, cfg *Config) {
	t.Helper()
	if !cfg.Feeds.EndOfLifeEnabled || cfg.Feeds.EndOfLifeMode != FeedModeSelf || cfg.Feeds.EndOfLifeInterval != 7*time.Hour {
		t.Fatalf("EndOfLife settings not applied: %#v", cfg.Feeds)
	}
}

func assertSocketFeedSettings(t *testing.T, cfg *Config) {
	t.Helper()
	if !cfg.Feeds.SocketEnabled || cfg.Feeds.SocketMode != FeedModeExternal || cfg.Feeds.SocketAPIKey != "socket" {
		t.Fatalf("Socket settings not applied: %#v", cfg.Feeds)
	}
}

func assertReversingLabsFeedSettings(t *testing.T, cfg *Config) {
	t.Helper()
	if !cfg.Feeds.ReversingLabsEnabled || cfg.Feeds.ReversingLabsMode != FeedModeSelf || cfg.Feeds.ReversingLabsAPIKey != "rl" {
		t.Fatalf("ReversingLabs settings not applied: %#v", cfg.Feeds)
	}
}

func TestSetFeedSettingsRejectsNonHTTPSReversingLabsBaseURLWithStoredAPIKey(t *testing.T) {
	cfg := &Config{
		Feeds: FeedsConfig{
			ReversingLabsBaseURL: "http://downloads.example.test/community",
		},
	}

	//nolint:gosec // G101: fixture credential, deliberately fake.
	err := cfg.SetFeedSettings(FeedSettings{Name: "reversinglabs", Enabled: true, Mode: FeedModeSelf, APIKey: "persisted-rl-key"})
	if err == nil {
		t.Fatal("SetFeedSettings(reversinglabs stored key over http) error = nil, want HTTPS validation error")
	}
	if !strings.Contains(err.Error(), "PACKMON_REVERSINGLABS_API_BASE_URL") || !strings.Contains(err.Error(), "https") {
		t.Fatalf("SetFeedSettings(reversinglabs stored key over http) error = %v, want HTTPS validation message", err)
	}
	if cfg.Feeds.ReversingLabsAPIKey != "" {
		t.Fatalf("ReversingLabsAPIKey = %q, want unchanged empty key after rejected settings", cfg.Feeds.ReversingLabsAPIKey)
	}
}

func TestValidateFeedSettingsRejectsUnsupportedModesWithoutMutation(t *testing.T) {
	cfg := &Config{Feeds: FeedsConfig{EndOfLifeMode: FeedModeSelf}}
	before := cfg.Feeds

	if err := ValidateFeedSettings(FeedSettings{Name: "endoflife", Mode: FeedModeExternal}); err == nil {
		t.Fatal("ValidateFeedSettings(endoflife external) error = nil, want error")
	}
	if err := ValidateFeedSettings(FeedSettings{Name: "nvd", Mode: FeedModeExternal}); err == nil {
		t.Fatal("ValidateFeedSettings(nvd external) error = nil, want error")
	}
	if FeedSupportsExternalMode("nvd") {
		t.Fatal("FeedSupportsExternalMode(nvd) = true, want false")
	}
	if !reflect.DeepEqual(cfg.Feeds, before) {
		t.Fatalf("ValidateFeedSettings mutated config: before=%+v after=%+v", before, cfg.Feeds)
	}
	if err := ValidateFeedSettings(FeedSettings{Name: "osv", Mode: FeedModeExternal}); err != nil {
		t.Fatalf("ValidateFeedSettings(osv external) error = %v", err)
	}
}

func TestValidateFeedSettingsRejectsUnsafeSelfSyncIntervals(t *testing.T) {
	minInterval := 15 * time.Minute

	if err := ValidateFeedSettings(FeedSettings{
		Name:         "vulncheck",
		Mode:         FeedModeSelf,
		SyncInterval: minInterval - time.Nanosecond,
	}); err == nil || !strings.Contains(err.Error(), "at least 15m0s") {
		t.Fatalf("ValidateFeedSettings(short interval) error = %v, want minimum interval error", err)
	}

	for _, interval := range []time.Duration{minInterval, minInterval + time.Minute} {
		if err := ValidateFeedSettings(FeedSettings{
			Name:         "vulncheck",
			Mode:         FeedModeSelf,
			SyncInterval: interval,
		}); err != nil {
			t.Fatalf("ValidateFeedSettings(%s) error = %v", interval, err)
		}
	}

	if err := ValidateFeedSettings(FeedSettings{
		Name:         "vulncheck",
		Mode:         FeedModeSelf,
		SyncInterval: 0,
	}); err != nil {
		t.Fatalf("ValidateFeedSettings(default interval) error = %v", err)
	}
}

func TestFeedSettingsConcurrentReadWriteRaceFree(t *testing.T) {
	cfg := &Config{
		FeedSync: FeedSyncConfig{Interval: time.Hour},
		Feeds: FeedsConfig{
			VulnCheckEnabled: true,
			VulnCheckMode:    FeedModeSelf,
			VulnCheckAPIKey:  "initial",
			OSVEnabled:       true,
			OSVMode:          FeedModeSelf,
			OSVInterval:      time.Minute,
		},
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for n := 0; n < 200; n++ {
				if err := cfg.SetFeedSettings(FeedSettings{
					Name:         "vulncheck",
					Enabled:      n%2 == 0,
					Mode:         FeedModeSelf,
					SyncInterval: 15*time.Minute + time.Duration(n)*time.Minute,
					APIKey:       "key",
				}); err != nil {
					t.Errorf("SetFeedSettings writer %d: %v", id, err)
				}
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 200; n++ {
				_, _ = cfg.FeedSettings("vulncheck")
				_ = cfg.FeedSettingsList()
				_ = cfg.EffectiveFeedInterval("vulncheck")
				_ = cfg.FeedsSnapshot()
			}
		}()
	}
	wg.Wait()
}

func TestRuntimeSettingsUpdateIgnoresEmptyValues(t *testing.T) {
	settings := NewRuntimeSettings("CRITICAL", 60, 10)
	if got := settings.BlockThreshold(); got != "CRITICAL" {
		t.Fatalf("BlockThreshold() = %q, want CRITICAL", got)
	}
	perMinute, burst := settings.RateLimit()
	if perMinute != 60 || burst != 10 {
		t.Fatalf("RateLimit() = (%d, %d), want (60, 10)", perMinute, burst)
	}

	settings.Update("", -1, 0)
	if got := settings.BlockThreshold(); got != "CRITICAL" {
		t.Fatalf("BlockThreshold after empty update = %q, want CRITICAL", got)
	}
	perMinute, burst = settings.RateLimit()
	if perMinute != 60 || burst != 10 {
		t.Fatalf("RateLimit after empty update = (%d, %d), want (60, 10)", perMinute, burst)
	}

	settings.Update("HIGH", 120, 30)
	if got := settings.BlockThreshold(); got != "HIGH" {
		t.Fatalf("BlockThreshold after update = %q, want HIGH", got)
	}
	perMinute, burst = settings.RateLimit()
	if perMinute != 120 || burst != 30 {
		t.Fatalf("RateLimit after update = (%d, %d), want (120, 30)", perMinute, burst)
	}
}
