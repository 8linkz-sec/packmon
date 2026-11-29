package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/8linkz-sec/packmon/internal/api/v1"
	"github.com/8linkz-sec/packmon/internal/auth"
	"github.com/8linkz-sec/packmon/internal/config"
	"github.com/8linkz-sec/packmon/internal/db"
	"github.com/8linkz-sec/packmon/internal/domain"
	"github.com/8linkz-sec/packmon/internal/health"
)

type f368FeedConfigStore struct {
	db.Store
	mu      sync.Mutex
	configs map[string]db.FeedConfig
	jobs    []db.RefreshJob
}

func (*f368FeedConfigStore) GetAdminAuth(context.Context) (*db.AdminAuth, error) {
	return &db.AdminAuth{PasswordIsBootstrap: false}, nil
}

func (s *f368FeedConfigStore) GetFeedConfig(_ context.Context, feedName string) (*db.FeedConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, ok := s.configs[config.NormalizeFeedName(feedName)]
	if !ok {
		return nil, nil
	}
	copyValue := stored
	return &copyValue, nil
}

func (s *f368FeedConfigStore) UpsertFeedConfigWithAudit(_ context.Context, feed *db.FeedConfig, _ *db.AdminAuditEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copyValue := *feed
	copyValue.UpdatedAt = time.Now().UTC()
	s.configs[config.NormalizeFeedName(feed.FeedName)] = copyValue
	return nil
}

func (s *f368FeedConfigStore) DeleteFeedConfigWithAudit(_ context.Context, feedName string, _ *time.Time, _ *db.AdminAuditEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.configs, config.NormalizeFeedName(feedName))
	return nil
}

func (s *f368FeedConfigStore) EnqueueRefreshWithAudit(_ context.Context, job *db.RefreshJob, audit db.RefreshEnqueueAuditBuilder) (bool, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobs = append(s.jobs, *job)
	position := len(s.jobs)
	if audit != nil {
		_ = audit(true, position)
	}
	return true, position, nil
}

func (*f368FeedConfigStore) GetPackageCheckStatus(context.Context, string, string, string) (*db.PackageCheckStatus, error) {
	return nil, nil
}

func (s *f368FeedConfigStore) refreshJobs() []db.RefreshJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]db.RefreshJob(nil), s.jobs...)
}

type f368ReputationStore struct {
	db.Store
	marked chan db.PackageReputation
}

func (s *f368ReputationStore) MarkPackageReputationDue(_ context.Context, rep *db.PackageReputation) (bool, error) {
	s.marked <- *rep
	return false, nil
}

func (*f368ReputationStore) UpsertPackageReputation(context.Context, *db.PackageReputation) error {
	return nil
}

func (*f368ReputationStore) EnqueueRefresh(context.Context, *db.RefreshJob) (bool, int, error) {
	return false, 0, nil
}

func f368RouteConfig() *config.Config {
	return &config.Config{
		Server: config.ServerConfig{Mode: config.ModeDevelopment, BlockThreshold: "CRITICAL"},
		Admin:  config.AdminConfig{SessionTimeout: time.Hour},
		Feeds: config.FeedsConfig{
			VulnCheckMode: config.FeedModeSelf,
		},
		FeedSync: config.FeedSyncConfig{Interval: time.Hour},
	}
}

func f368AdminFormRequest(t *testing.T, sm *auth.SessionManager, target string, values url.Values) *http.Request {
	t.Helper()
	rec := httptest.NewRecorder()
	session, err := sm.CreateAdmin(rec, false)
	if err != nil {
		t.Fatalf("CreateAdmin(): %v", err)
	}
	token, err := auth.CSRFToken(session)
	if err != nil {
		t.Fatalf("CSRFToken(): %v", err)
	}
	values.Set(auth.CSRFFieldName, token)
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range rec.Result().Cookies() {
		req.AddCookie(cookie)
	}
	return req
}

func f368RequestPackageRefresh(mux *http.ServeMux) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/packages/npm/left-pad/refresh", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestF368RegisterRoutesRefreshesAPIFeedHandlersAfterSaveAndReset(t *testing.T) {
	t.Run("save", func(t *testing.T) {
		assertF368SaveRefresh(t)
	})
	t.Run("reset", func(t *testing.T) {
		assertF368ResetRefresh(t)
	})
}

func assertF368SaveRefresh(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := f368RouteConfig()
	store := &f368FeedConfigStore{configs: make(map[string]db.FeedConfig)}
	mux := http.NewServeMux()
	sm := auth.NewSessionManagerWithIdleTimeout(ctx, time.Hour, auth.DefaultAdminIdleTimeout, false)
	var applied config.FeedSettings
	registerRoutes(routeDependencies{
		ctx:            ctx,
		mux:            mux,
		healthChecker:  health.NewChecker(routePinger{}),
		cfg:            cfg,
		runtime:        config.NewRuntimeSettings("CRITICAL", 60, 60),
		store:          store,
		sessionManager: sm,
		logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		applyFeedConfig: func(_ context.Context, feed config.FeedSettings) error {
			applied = feed
			return cfg.SetFeedSettings(feed)
		},
	})
	if rec := f368RequestPackageRefresh(mux); rec.Code != http.StatusConflict {
		t.Fatalf("refresh before Socket save status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}

	req := f368AdminFormRequest(t, sm, "/admin/feeds/save", url.Values{
		"feed_name": {"socket"},
		"enabled":   {"on"},
		"mode":      {"self"},
		"api_key":   {"runtime-key"},
	})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("save status = %d, want 303; body=%s", rec.Code, rec.Body.String())
	}
	if applied.Name != "socket" || applied.APIKey != "runtime-key" {
		t.Fatalf("applied feed = %+v", applied)
	}
	if rec := f368RequestPackageRefresh(mux); rec.Code != http.StatusAccepted {
		t.Fatalf("refresh after Socket save status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}
	jobs := store.refreshJobs()
	if len(jobs) != 1 || jobs[0].Source != "socket" || jobs[0].Name != "left-pad" {
		t.Fatalf("refresh jobs after Socket save = %+v", jobs)
	}
}

func assertF368ResetRefresh(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := f368RouteConfig()
	cfg.Feeds.SocketEnabled = true
	cfg.Feeds.SocketMode = config.FeedModeSelf
	cfg.Feeds.SocketAPIKey = "runtime-key"
	store := &f368FeedConfigStore{configs: make(map[string]db.FeedConfig)}
	mux := http.NewServeMux()
	sm := auth.NewSessionManagerWithIdleTimeout(ctx, time.Hour, auth.DefaultAdminIdleTimeout, false)
	var resetName string
	registerRoutes(routeDependencies{
		ctx:            ctx,
		mux:            mux,
		healthChecker:  health.NewChecker(routePinger{}),
		cfg:            cfg,
		runtime:        config.NewRuntimeSettings("CRITICAL", 60, 60),
		store:          store,
		sessionManager: sm,
		logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		resetFeedConfig: func(_ context.Context, feedName string) (config.FeedSettings, bool, error) {
			resetName = feedName
			feed, ok := cfg.FeedSettings(feedName)
			if ok {
				feed.Enabled = false
				feed.APIKey = ""
				if err := cfg.SetFeedSettings(feed); err != nil {
					return config.FeedSettings{}, false, err
				}
			}
			return feed, ok, nil
		},
	})
	if rec := f368RequestPackageRefresh(mux); rec.Code != http.StatusAccepted {
		t.Fatalf("refresh before Socket reset status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}

	req := f368AdminFormRequest(t, sm, "/admin/feeds/reset", url.Values{
		"feed_name":     {"socket"},
		"confirm_reset": {"on"},
	})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("reset status = %d, want 303; body=%s", rec.Code, rec.Body.String())
	}
	if resetName != "socket" {
		t.Fatalf("reset feed = %q, want socket", resetName)
	}
	if rec := f368RequestPackageRefresh(mux); rec.Code != http.StatusConflict {
		t.Fatalf("refresh after Socket reset status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	if jobs := store.refreshJobs(); len(jobs) != 1 {
		t.Fatalf("refresh jobs after Socket reset = %+v, want only pre-reset job", jobs)
	}
}

func TestF368FeedConfigurationAndReputationSchedulerBoundaries(t *testing.T) {
	t.Parallel()

	configureAPIFeedHandlers(nil, nil, config.FeedsConfig{}, false)
	var nilScheduler *apiReputationScheduler
	nilScheduler.ScheduleReversingLabsAsync(context.Background(), nil, nil)

	store := &f368ReputationStore{marked: make(chan db.PackageReputation, 1)}
	scheduler := newAPIReputationScheduler(store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if scheduler == nil {
		t.Fatal("newAPIReputationScheduler() = nil for reputation store")
	}
	scheduler.Configure(v1.ReputationSchedulerConfig{ReversingLabsActive: true, ReversingLabsMaxSchedulePerCheck: 1})
	scheduler.ScheduleReversingLabsAsync(context.Background(), []domain.Package{{
		Ecosystem: domain.EcosystemNPM,
		Name:      "left-pad",
		Version:   "1.0.0",
	}}, nil)
	select {
	case marked := <-store.marked:
		if marked.Name != "left-pad" || marked.Source != db.ReputationSourceReversingLabs {
			t.Fatalf("marked reputation = %+v", marked)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reputation scheduling")
	}
}
