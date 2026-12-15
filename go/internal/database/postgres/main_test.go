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
	"net"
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
	testPostgresURLEnv           = "TEST_POSTGRES_URL"
	testPostgresImageEnv         = "TEST_POSTGRES_IMAGE"
	testPostgresDockerNetworkEnv = "TEST_POSTGRES_DOCKER_NETWORK"
	defaultPostgresImage         = "postgres:18@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"
	postgresStartupTimeout       = 60 * time.Second
	postgresOpTimeout            = 30 * time.Second
	testPoolMaxConns             = 10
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

type postgresTestManager struct {
	migrations fs.FS
	runCtx     func() context.Context

	mu          sync.Mutex
	initialized bool
	stopped     bool
	harness     *postgresTestHarness
	initErr     error
}

var pgManager *postgresTestManager

func (m *postgresTestManager) getHarness(ctx context.Context) (*postgresTestHarness, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.stopped {
		return nil, errors.New("postgres test harness has been stopped")
	}
	if !m.initialized {
		m.harness, m.initErr = startPostgresHarness(ctx, m.migrations)
		m.initialized = true
	}

	return m.harness, m.initErr
}

func (m *postgresTestManager) cleanup(ctx context.Context) {
	m.mu.Lock()
	m.stopped = true
	h := m.harness
	m.harness = nil
	m.mu.Unlock()

	if h != nil {
		h.cleanup(ctx)
	}
}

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

func startPostgresContainer(ctx context.Context, runID string) (string, string, error) {
	image := os.Getenv(testPostgresImageEnv)
	if image == "" {
		image = defaultPostgresImage
	}
	if strings.HasPrefix(image, "-") || strings.ContainsAny(image, " \t\r\n") {
		return "", "", fmt.Errorf("invalid %s value %q", testPostgresImageEnv, image)
	}

	dockerNetwork := os.Getenv(testPostgresDockerNetworkEnv)
	if strings.HasPrefix(dockerNetwork, "-") || strings.ContainsAny(dockerNetwork, " \t\r\n") {
		return "", "", fmt.Errorf("invalid %s value %q", testPostgresDockerNetworkEnv, dockerNetwork)
	}

	password, err := randomHex(16)
	if err != nil {
		return "", "", fmt.Errorf("generate postgres password: %w", err)
	}

	containerName := "osv-test-pg-" + runID
	// Omit --rm so that if the container exits immediately on startup, we can
	// inspect its exit status and capture its logs before removing it explicitly
	// via stopPostgresContainer.
	args := []string{
		"run", "-d",
		"--name", containerName,
		"--security-opt=no-new-privileges:true",
	}
	if dockerNetwork != "" {
		args = append(args, "--network", dockerNetwork)
	} else {
		args = append(args, "-p", "127.0.0.1::5432")
	}
	args = append(args,
		"-e", "POSTGRES_USER=postgres",
		"-e", "POSTGRES_PASSWORD",
		"--tmpfs", "/var/lib/postgresql:rw",
		image,
		"-c", "fsync=off",
		"-c", "synchronous_commit=off",
		"-c", "full_page_writes=off",
		"-c", "max_connections=200",
	)

	//nolint:gosec // args are constructed from fixed flags and validated image/network values.
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(os.Environ(), "POSTGRES_PASSWORD="+password)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// Clean up by name in case dockerd created the container before failing or being canceled.
		stopPostgresContainer(context.WithoutCancel(ctx), containerName)

		return "", "", fmt.Errorf("docker run %s failed: %w\nstderr:\n%s", image, err, stderr.String())
	}

	cid := strings.TrimSpace(stdout.String())
	if cid == "" {
		stopPostgresContainer(context.WithoutCancel(ctx), containerName)

		return "", "", fmt.Errorf("docker run %s returned empty container ID\nstderr:\n%s", image, stderr.String())
	}

	if dockerNetwork != "" {
		// On user-defined Docker networks (such as Cloud Build's "cloudbuild"
		// network), Docker's embedded DNS resolves sibling containers by name.
		adminURL := fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", password, net.JoinHostPort(containerName, "5432"))

		return cid, adminURL, nil
	}

	portCmd := exec.CommandContext(ctx, "docker", "port", cid, "5432/tcp")
	var portStdout, portStderr bytes.Buffer
	portCmd.Stdout = &portStdout
	portCmd.Stderr = &portStderr
	if err := portCmd.Run(); err != nil {
		logs := containerLogs(context.WithoutCancel(ctx), cid)
		stopPostgresContainer(context.WithoutCancel(ctx), cid)
		if logs != "" {
			return "", "", fmt.Errorf("docker port %s failed: %w\nstderr:\n%s\ncontainer logs:\n%s", cid, err, portStderr.String(), logs)
		}

		return "", "", fmt.Errorf("docker port %s failed: %w\nstderr:\n%s", cid, err, portStderr.String())
	}

	hostPort := ""
	for line := range strings.SplitSeq(strings.TrimSpace(portStdout.String()), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			hostPort = line
			break
		}
	}
	if hostPort == "" {
		logs := containerLogs(context.WithoutCancel(ctx), cid)
		stopPostgresContainer(context.WithoutCancel(ctx), cid)
		if logs != "" {
			return "", "", fmt.Errorf("docker port %s returned no host mapping\nstderr:\n%s\ncontainer logs:\n%s", cid, portStderr.String(), logs)
		}

		return "", "", fmt.Errorf("docker port %s returned no host mapping\nstderr:\n%s", cid, portStderr.String())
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

func checkContainerRunning(ctx context.Context, cid string) error {
	if cid == "" {
		return nil
	}
	inspectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(inspectCtx, "docker", "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", cid)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		return fmt.Errorf("container %s is not inspectable: %w (stderr: %s)", cid, err, strings.TrimSpace(stderr.String()))
	}

	fields := strings.Fields(stdout.String())
	if len(fields) == 0 {
		return nil
	}
	switch fields[0] {
	case "running", "created", "restarting":
		return nil
	default:
		exitCode := ""
		if len(fields) > 1 {
			exitCode = fmt.Sprintf(" (exit code %s)", fields[1])
		}

		return fmt.Errorf("postgres container exited unexpectedly with status %q%s", fields[0], exitCode)
	}
}

func waitForPostgres(ctx context.Context, cfg *pgx.ConnConfig, cid string) error {
	deadlineCtx, cancel := context.WithTimeout(ctx, postgresStartupTimeout)
	defer cancel()

	var lastErr error
	var lastInspect time.Time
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

		if cid != "" && deadlineCtx.Err() == nil && time.Since(lastInspect) >= 500*time.Millisecond {
			lastInspect = time.Now()
			if stateErr := checkContainerRunning(deadlineCtx, cid); stateErr != nil && deadlineCtx.Err() == nil {
				logs := containerLogs(context.WithoutCancel(ctx), cid)
				if logs != "" {
					return fmt.Errorf("%w (last error: %w)\ncontainer logs:\n%s", stateErr, lastErr, logs)
				}

				return fmt.Errorf("%w (last error: %w)", stateErr, lastErr)
			}
		}

		select {
		case <-deadlineCtx.Done():
			if ctx.Err() != nil {
				return fmt.Errorf("postgres startup interrupted: %w", context.Cause(ctx))
			}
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

func startPostgresHarness(ctx context.Context, migrations fs.FS) (*postgresTestHarness, error) {
	runID, err := randomHex(6)
	if err != nil {
		return nil, fmt.Errorf("generate run ID: %w", err)
	}

	adminURL := os.Getenv(testPostgresURLEnv)
	var cid string
	if adminURL == "" {
		cid, adminURL, err = startPostgresContainer(ctx, runID)
		if err != nil {
			return nil, err
		}
	}

	adminPoolCfg, err := pgxpool.ParseConfig(adminURL)
	if err != nil {
		stopPostgresContainer(context.WithoutCancel(ctx), cid)

		return nil, fmt.Errorf("parse postgres URL: %w", err)
	}

	if err := waitForPostgres(ctx, adminPoolCfg.ConnConfig, cid); err != nil {
		stopPostgresContainer(context.WithoutCancel(ctx), cid)

		return nil, err
	}

	poolCfg := adminPoolCfg.Copy()
	poolCfg.MaxConns = 4
	adminPool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		stopPostgresContainer(context.WithoutCancel(ctx), cid)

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
		h.cleanup(ctx)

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

func (h *postgresTestHarness) cleanup(ctx context.Context) {
	h.cleanupOnce.Do(func() {
		cleanupCtx := context.WithoutCancel(ctx)
		if h.adminPool != nil {
			if h.containerID == "" && h.templateDB != "" {
				dropCtx, cancel := context.WithTimeout(cleanupCtx, postgresOpTimeout)
				_, _ = h.adminPool.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{h.templateDB}.Sanitize()+" WITH (FORCE)")
				cancel()
			}
			h.adminPool.Close()
		}
		stopPostgresContainer(cleanupCtx, h.containerID)
	})
}

func runWithPostgres(m *testing.M, migrations fs.FS) {
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	mgr := &postgresTestManager{
		migrations: migrations,
		runCtx:     func() context.Context { return sigCtx },
	}
	pgManager = mgr

	doneCh := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-sigCtx.Done():
			stop()
			mgr.cleanup(sigCtx)
			os.Exit(1)
		case <-doneCh:
		}
	}()

	code := m.Run()
	close(doneCh)
	<-watcherDone
	stop()
	mgr.cleanup(sigCtx)
	pgManager = nil
	os.Exit(code)
}

func newPostgresPoolForTesting(t *testing.T, useTemplate bool) *pgxpool.Pool {
	t.Helper()
	if pgManager == nil {
		t.Fatal("PostgreSQL test harness is not running")
	}

	ctx := pgManager.runCtx()

	h, err := pgManager.getHarness(ctx)
	if err != nil {
		t.Fatalf("PostgreSQL test setup failed: %v", err)
	}

	dbName := fmt.Sprintf("osv_test_%s_%d", h.runID, h.dbCounter.Add(1))

	createCtx, createCancel := context.WithTimeout(ctx, postgresOpTimeout)
	defer createCancel()

	createSQL := "CREATE DATABASE " + pgx.Identifier{dbName}.Sanitize()
	if useTemplate {
		createSQL += " TEMPLATE " + pgx.Identifier{h.templateDB}.Sanitize()
	}

	h.mu.Lock()
	_, err = h.adminPool.Exec(createCtx, createSQL)
	h.mu.Unlock()
	if err != nil {
		t.Fatalf("Failed to create test database %s: %v", dbName, err)
	}

	poolCfg := h.adminPoolCfg.Copy()
	poolCfg.ConnConfig.Database = dbName
	poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	poolCfg.MaxConns = testPoolMaxConns

	pool, err := pgxpool.NewWithConfig(createCtx, poolCfg)
	if err != nil {
		dropCtx, dropCancel := context.WithTimeout(context.WithoutCancel(ctx), postgresOpTimeout)
		_, _ = h.adminPool.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize()+" WITH (FORCE)")
		dropCancel()
		t.Fatalf("Failed to create pgxpool for %s: %v", dbName, err)
	}

	t.Cleanup(func() {
		pool.Close()
		if h.adminPool == nil {
			return
		}
		dropCtx, dropCancel := context.WithTimeout(context.WithoutCancel(ctx), postgresOpTimeout)
		defer dropCancel()
		_, _ = h.adminPool.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize()+" WITH (FORCE)")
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
