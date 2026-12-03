// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var rawMigrationsFS embed.FS

func migrationsFS() fs.FS {
	sub, err := fs.Sub(rawMigrationsFS, "migrations")
	if err != nil {
		// "migrations" is a constant valid fs path matching the embed directive above.
		panic(err)
	}

	return sub
}

const (
	testPostgresURLEnv     = "TEST_POSTGRES_URL"
	testPostgresImageEnv   = "TEST_POSTGRES_IMAGE"
	defaultPostgresImage   = "postgres:18@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"
	postgresStartupTimeout = 60 * time.Second
	postgresOpTimeout      = 30 * time.Second
	testPoolMaxConns       = 10
)

type postgresTestHarness struct {
	adminPoolCfg *pgxpool.Config
	adminPool    *pgxpool.Pool
	containerID  string
	runID        string
	templateDB   string
	dbCounter    atomic.Uint64
	cleanupOnce  sync.Once
	// mu serializes CREATE DATABASE ... TEMPLATE calls against templateDB
	// because PostgreSQL rejects concurrent template clones with SQLSTATE 55006.
	mu sync.Mutex
}

var pgHarness *postgresTestHarness

func TestMain(m *testing.M) {
	runWithPostgres(m, migrationsFS())
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}

	return hex.EncodeToString(b), nil
}

func startPostgresContainer(ctx context.Context) (string, string, error) {
	image := os.Getenv(testPostgresImageEnv)
	if image == "" {
		image = defaultPostgresImage
	}
	if strings.HasPrefix(image, "-") || strings.ContainsAny(image, " \t\r\n") {
		return "", "", fmt.Errorf("invalid %s value %q", testPostgresImageEnv, image)
	}

	password, err := randomHex(16)
	if err != nil {
		return "", "", fmt.Errorf("generate postgres password: %w", err)
	}

	args := []string{
		"run", "-d", "--rm",
		"--security-opt=no-new-privileges:true",
		"-p", "127.0.0.1::5432",
		"-e", "POSTGRES_USER=postgres",
		"-e", "POSTGRES_PASSWORD",
		"--tmpfs", "/var/lib/postgresql:rw",
		image,
		"-c", "fsync=off",
		"-c", "synchronous_commit=off",
		"-c", "full_page_writes=off",
		"-c", "max_connections=200",
	}

	//nolint:gosec // args are constructed from fixed flags and a validated image reference.
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(os.Environ(), "POSTGRES_PASSWORD="+password)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", "", fmt.Errorf("docker run %s failed: %w\nstderr:\n%s", image, err, stderr.String())
	}

	cid := strings.TrimSpace(stdout.String())
	if cid == "" {
		return "", "", fmt.Errorf("docker run %s returned empty container ID\nstderr:\n%s", image, stderr.String())
	}

	portCmd := exec.CommandContext(ctx, "docker", "port", cid, "5432/tcp")
	portOut, err := portCmd.CombinedOutput()
	if err != nil {
		stopPostgresContainer(context.WithoutCancel(ctx), cid)

		return "", "", fmt.Errorf("docker port %s failed: %w\noutput:\n%s", cid, err, string(portOut))
	}

	hostPort := ""
	for line := range strings.SplitSeq(strings.TrimSpace(string(portOut)), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			hostPort = line
			break
		}
	}
	if hostPort == "" {
		stopPostgresContainer(context.WithoutCancel(ctx), cid)

		return "", "", fmt.Errorf("docker port %s returned no host mapping", cid)
	}

	adminURL := fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", password, hostPort)

	return cid, adminURL, nil
}

func stopPostgresContainer(ctx context.Context, cid string) {
	if cid == "" {
		return
	}
	stopCtx, cancel := context.WithTimeout(ctx, postgresOpTimeout)
	defer cancel()
	_ = exec.CommandContext(stopCtx, "docker", "rm", "-f", cid).Run()
}

func containerLogs(ctx context.Context, cid string) string {
	if cid == "" {
		return ""
	}
	logCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(logCtx, "docker", "logs", cid).CombinedOutput()
	if err != nil {
		return ""
	}

	return string(out)
}

func waitForPostgres(ctx context.Context, cfg *pgx.ConnConfig, cid string) error {
	deadlineCtx, cancel := context.WithTimeout(ctx, postgresStartupTimeout)
	defer cancel()

	var lastErr error
	for {
		attemptCtx, attemptCancel := context.WithTimeout(deadlineCtx, 2*time.Second)
		conn, err := pgx.ConnectConfig(attemptCtx, cfg)
		if err == nil {
			err = conn.Ping(attemptCtx)
			_ = conn.Close(attemptCtx)
			attemptCancel()
			if err == nil {
				return nil
			}
		} else {
			attemptCancel()
		}
		lastErr = err

		select {
		case <-deadlineCtx.Done():
			logs := containerLogs(context.WithoutCancel(ctx), cid)
			if logs != "" {
				return fmt.Errorf("postgres did not become ready in time (last error: %w)\ncontainer logs:\n%s", lastErr, logs)
			}

			return fmt.Errorf("postgres did not become ready in time (last error: %w)", lastErr)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func waitForNoConnections(ctx context.Context, adminPool *pgxpool.Pool, dbName string) error {
	deadlineCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	for {
		var count int
		err := adminPool.QueryRow(deadlineCtx,
			`SELECT COUNT(*) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
			dbName,
		).Scan(&count)
		if err != nil {
			return err
		}
		if count == 0 {
			return nil
		}

		select {
		case <-deadlineCtx.Done():
			return fmt.Errorf("timed out waiting for connections to %s to close (%d remaining)", dbName, count)
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func startPostgresHarness(migrations fs.FS) (*postgresTestHarness, error) {
	ctx := context.Background()

	runID, err := randomHex(6)
	if err != nil {
		return nil, fmt.Errorf("generate run ID: %w", err)
	}

	adminURL := os.Getenv(testPostgresURLEnv)
	var cid string
	if adminURL == "" {
		cid, adminURL, err = startPostgresContainer(ctx)
		if err != nil {
			return nil, err
		}
	}

	adminPoolCfg, err := pgxpool.ParseConfig(adminURL)
	if err != nil {
		stopPostgresContainer(ctx, cid)

		return nil, fmt.Errorf("parse postgres URL: %w", err)
	}

	if err := waitForPostgres(ctx, adminPoolCfg.ConnConfig, cid); err != nil {
		stopPostgresContainer(ctx, cid)

		return nil, err
	}

	poolCfg := adminPoolCfg.Copy()
	poolCfg.MaxConns = 4
	adminPool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		stopPostgresContainer(ctx, cid)

		return nil, fmt.Errorf("create admin pool: %w", err)
	}

	h := &postgresTestHarness{
		adminPoolCfg: adminPoolCfg,
		adminPool:    adminPool,
		containerID:  cid,
		runID:        runID,
		templateDB:   "osv_test_tmpl_" + runID,
	}

	if err := h.initTemplateDB(ctx, migrations); err != nil {
		h.cleanup()

		return nil, err
	}

	return h, nil
}

func (h *postgresTestHarness) initTemplateDB(ctx context.Context, migrations fs.FS) error {
	opCtx, cancel := context.WithTimeout(ctx, postgresOpTimeout)
	defer cancel()

	if _, err := h.adminPool.Exec(opCtx, "CREATE DATABASE "+pgx.Identifier{h.templateDB}.Sanitize()); err != nil {
		return fmt.Errorf("create template database %s: %w", h.templateDB, err)
	}

	if migrations == nil {
		return nil
	}

	tmplCfg := h.adminPoolCfg.ConnConfig.Copy()
	tmplCfg.Database = h.templateDB
	sqlDB := stdlib.OpenDB(*tmplCfg)
	provider, err := goose.NewProvider(
		goose.DialectPostgres,
		sqlDB,
		migrations,
		goose.WithLogger(goose.NopLogger()),
		goose.WithDisableGlobalRegistry(true),
	)
	if err != nil {
		_ = sqlDB.Close()

		return fmt.Errorf("create goose provider: %w", err)
	}

	_, upErr := provider.Up(opCtx)
	closeErr := provider.Close()
	if err := errors.Join(upErr, closeErr); err != nil {
		return fmt.Errorf("apply migrations to template database %s: %w", h.templateDB, err)
	}

	if err := waitForNoConnections(opCtx, h.adminPool, h.templateDB); err != nil {
		return fmt.Errorf("wait for template database %s connections: %w", h.templateDB, err)
	}

	return nil
}

func (h *postgresTestHarness) cleanup() {
	h.cleanupOnce.Do(func() {
		ctx := context.Background()
		if h.adminPool != nil {
			if h.containerID == "" && h.templateDB != "" {
				dropCtx, cancel := context.WithTimeout(ctx, postgresOpTimeout)
				_, _ = h.adminPool.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{h.templateDB}.Sanitize()+" WITH (FORCE)")
				cancel()
			}
			h.adminPool.Close()
		}
		stopPostgresContainer(ctx, h.containerID)
	})
}

func runWithPostgres(m *testing.M, migrations fs.FS) {
	h, err := startPostgresHarness(migrations)
	if err != nil {
		fmt.Fprintf(os.Stderr, "PostgreSQL test setup failed: %v\n", err)
		os.Exit(1)
	}
	pgHarness = h

	sigCh := make(chan os.Signal, 1)
	doneCh := make(chan struct{})
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-sigCh:
			h.cleanup()
			os.Exit(1)
		case <-doneCh:
		}
	}()

	code := m.Run()
	signal.Stop(sigCh)
	close(doneCh)
	pgHarness = nil
	h.cleanup()
	os.Exit(code)
}

func newPostgresPoolForTesting(t *testing.T, useTemplate bool) *pgxpool.Pool {
	t.Helper()
	if pgHarness == nil {
		t.Fatal("PostgreSQL test harness is not running")
	}

	dbName := fmt.Sprintf("osv_test_%s_%d", pgHarness.runID, pgHarness.dbCounter.Add(1))

	createCtx, createCancel := context.WithTimeout(context.Background(), postgresOpTimeout)
	defer createCancel()

	createSQL := "CREATE DATABASE " + pgx.Identifier{dbName}.Sanitize()
	if useTemplate {
		createSQL += " TEMPLATE " + pgx.Identifier{pgHarness.templateDB}.Sanitize()
	}

	pgHarness.mu.Lock()
	_, err := pgHarness.adminPool.Exec(createCtx, createSQL)
	pgHarness.mu.Unlock()
	if err != nil {
		t.Fatalf("Failed to create test database %s: %v", dbName, err)
	}

	poolCfg := pgHarness.adminPoolCfg.Copy()
	poolCfg.ConnConfig.Database = dbName
	poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	poolCfg.MaxConns = testPoolMaxConns

	pool, err := pgxpool.NewWithConfig(createCtx, poolCfg)
	if err != nil {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), postgresOpTimeout)
		_, _ = pgHarness.adminPool.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize()+" WITH (FORCE)")
		dropCancel()
		t.Fatalf("Failed to create pgxpool for %s: %v", dbName, err)
	}

	t.Cleanup(func() {
		pool.Close()
		if pgHarness == nil || pgHarness.adminPool == nil {
			return
		}
		dropCtx, dropCancel := context.WithTimeout(context.Background(), postgresOpTimeout)
		defer dropCancel()
		_, _ = pgHarness.adminPool.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize()+" WITH (FORCE)")
	})

	return pool
}

func mustNewPostgresPoolForTesting(t *testing.T) *pgxpool.Pool {
	t.Helper()

	return newPostgresPoolForTesting(t, true)
}

func mustNewEmptyPostgresPoolForTesting(t *testing.T) *pgxpool.Pool {
	t.Helper()

	return newPostgresPoolForTesting(t, false)
}
