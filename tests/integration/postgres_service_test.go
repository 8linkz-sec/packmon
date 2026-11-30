//go:build integration

package integration

import (
	"context"
	"encoding/hex"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The Docker-backed tests start one throwaway PostgreSQL container per test. The GitLab runners have no Docker
// daemon, so the integration job runs the server as a job service and names it in these variables instead. Each
// holds the URL of the server's maintenance database (for example .../postgres?sslmode=disable) with the user
// packmon and the service-generated disposable password. The server must be a
// throwaway one: serviceTestPostgresDSN drops its packmon database and the serviceTestRoles.
const (
	// testPostgresURLEnv names a server started with pg_stat_statements preloaded, like the default container.
	testPostgresURLEnv = "PACKMON_TEST_POSTGRES_URL"
)

// serviceTestPostgresDSN returns the DSN of an empty packmon database on the server envName names, or false
// when the variable is unset and the caller starts its own container. Like a new container, the server is
// reset first: the previous test's packmon database and the roles of serviceTestRoles are dropped. Tests sharing
// one server therefore run one at a time (go test -p 1, no t.Parallel).
func serviceTestPostgresDSN(t *testing.T, envName string) (string, bool) {
	t.Helper()

	raw := os.Getenv(envName)
	if raw == "" {
		return "", false
	}
	target, err := url.Parse(raw)
	if err != nil || target.Scheme != "postgres" || target.User == nil || target.User.Username() != "packmon" {
		t.Fatalf("%s must be a postgres:// URL with the user packmon", envName)
	}
	password, hasPassword := target.User.Password()
	if !hasPassword || password == "" {
		t.Fatalf("%s must contain a password", envName)
	}
	if os.Getenv("CI_JOB_ID") != "" {
		if len(password) != 64 {
			t.Fatalf("%s must contain a 32-byte random database password", envName)
		}
		if _, err := hex.DecodeString(password); err != nil {
			t.Fatalf("%s must contain a hexadecimal database password: %v", envName, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn := connectServiceTestPostgres(ctx, t, raw, envName)
	defer func() {
		if err := conn.Close(context.Background()); err != nil {
			t.Fatalf("close the %s connection: %v", envName, err)
		}
	}()
	resetServiceTestPostgres(ctx, t, conn, envName)

	target.Path = "/packmon"
	return target.String(), true
}

// serviceTestRoles are the roles the integration tests create (f103_f105_contracts_docker_test.go,
// f149_f152_migration_contracts_docker_test.go, migrator_docker_test.go). The reset drops only these, so a
// server named by mistake loses no other role; a test that creates a new role adds it here.
var serviceTestRoles = []string{"f104_limited", "packmon_f149", "packmon_migrator"}

func connectServiceTestPostgres(ctx context.Context, t *testing.T, raw, envName string) *pgx.Conn {
	t.Helper()

	for {
		conn, err := pgx.Connect(ctx, raw)
		if err == nil {
			return conn
		}
		select {
		case <-ctx.Done():
			t.Fatalf("connect to the %s server: %v", envName, err)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func resetServiceTestPostgres(ctx context.Context, t *testing.T, conn *pgx.Conn, envName string) {
	t.Helper()

	if _, err := conn.Exec(ctx, `DROP DATABASE IF EXISTS packmon WITH (FORCE)`); err != nil {
		t.Fatalf("drop the previous packmon database on the %s server: %v", envName, err)
	}
	for _, role := range serviceTestRoles {
		if _, err := conn.Exec(ctx, `DROP ROLE IF EXISTS `+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Fatalf("drop test role %q on the %s server: %v", role, envName, err)
		}
	}
	if _, err := conn.Exec(ctx, `CREATE DATABASE packmon`); err != nil {
		t.Fatalf("create the packmon database on the %s server: %v", envName, err)
	}
}

// serviceTestPostgresConnection splits a serviceTestPostgresDSN result into the host, port,
// and password values the server binary reads.
func serviceTestPostgresConnection(t *testing.T, dsn string) (string, int, string) {
	t.Helper()

	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse the %s DSN: %v", testPostgresURLEnv, err)
	}
	port := 5432
	if parsed.Port() != "" {
		if port, err = strconv.Atoi(parsed.Port()); err != nil {
			t.Fatalf("parse the %s port: %v", testPostgresURLEnv, err)
		}
	}
	password, _ := parsed.User.Password() // serviceTestPostgresDSN already checked the password.
	return parsed.Hostname(), port, password
}
