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

// Package main implements a CLI tool to validate and sync SourceRepository
// YAML configuration files (source.yaml / source_test.yaml) to Cloud Datastore
// and PostgreSQL.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"

	"cloud.google.com/go/datastore"
	dsdb "github.com/google/osv.dev/go/internal/database/datastore"
	"github.com/google/osv.dev/go/internal/database/postgres"
	"github.com/google/osv.dev/go/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/oauth2/google"
)

const (
	// ossFuzzLegacySourceName is managed exclusively by the legacy Python OSS-Fuzz pipeline
	// and must never be created, modified, or deleted by this tool.
	ossFuzzLegacySourceName = "oss-fuzz"

	cloudSQLIAMLoginScope = "https://www.googleapis.com/auth/sqlservice.login"
)

type options struct {
	filePath        string
	project         string
	syncDatastore   bool
	syncPostgres    bool
	postgresIAMAuth bool
	seedSyncStates  bool
	dryRun          bool
	validate        bool
	verbose         bool
}

func main() {
	opts := options{}
	flag.StringVar(&opts.filePath, "file", "", "Path to source repository YAML file (e.g. source.yaml)")
	flag.StringVar(&opts.project, "project", os.Getenv("GOOGLE_CLOUD_PROJECT"), "GCP project ID for Datastore (defaults to GOOGLE_CLOUD_PROJECT)")
	flag.BoolVar(&opts.syncDatastore, "datastore", true, "Sync declarative config to Cloud Datastore")
	flag.BoolVar(&opts.syncPostgres, "postgres", false, "Sync declarative config to PostgreSQL (configured via POSTGRES_* env vars)")
	flag.BoolVar(&opts.postgresIAMAuth, "postgres-iam-auth", false, "Fetch a Cloud SQL IAM login token via ADC when POSTGRES_PASSWORD is empty")
	flag.BoolVar(&opts.seedSyncStates, "seed-sync-states", false, "Copy missing runtime sync states from Datastore into PostgreSQL (ON CONFLICT DO NOTHING)")
	flag.BoolVar(&opts.dryRun, "dry-run", true, "Preview changes without modifying Datastore or PostgreSQL")
	flag.BoolVar(&opts.validate, "validate", false, "Validate the YAML file only without connecting to databases")
	flag.BoolVar(&opts.verbose, "verbose", true, "Display detailed sync operations and field diffs")
	flag.Parse()

	if err := run(context.Background(), opts); err != nil {
		log.Fatalf("Error syncing source repositories: %v", err)
	}
}

func run(ctx context.Context, opts options) error {
	if opts.validate {
		if opts.filePath == "" {
			return errors.New("--file is required with --validate")
		}
		entries, err := loadAndParseYAML(opts.filePath, true)
		if err != nil {
			return err
		}
		log.Printf("[VALIDATE] YAML file %s is valid. Found %d source repositories.", opts.filePath, len(entries))

		return nil
	}

	if !opts.syncDatastore && !opts.syncPostgres && !opts.seedSyncStates {
		return errors.New("at least one of --datastore, --postgres, or --seed-sync-states must be enabled")
	}

	var entries []*models.SourceRepository
	if opts.syncDatastore || opts.syncPostgres {
		if opts.filePath == "" {
			return errors.New("--file is required when syncing to --datastore or --postgres")
		}
		var err error
		entries, err = loadAndParseYAML(opts.filePath, false)
		if err != nil {
			return err
		}
		if opts.verbose {
			log.Printf("Loaded %d source repositories from %s", len(entries), opts.filePath)
		}
	}

	var dsStore *dsdb.SourceRepositoryStore
	if opts.syncDatastore || opts.seedSyncStates {
		if opts.project == "" {
			return errors.New("--project (or GOOGLE_CLOUD_PROJECT) is required for Datastore access")
		}
		dsClient, err := datastore.NewClient(ctx, opts.project)
		if err != nil {
			return fmt.Errorf("failed creating Datastore client for project %s: %w", opts.project, err)
		}
		defer func() { _ = dsClient.Close() }()
		dsStore = dsdb.NewSourceRepositoryStore(dsClient)
	}

	var pgStore *postgres.SourceRepositoryStore
	if opts.syncPostgres || opts.seedSyncStates {
		pool, err := openPostgresPool(ctx, opts.postgresIAMAuth)
		if err != nil {
			return err
		}
		defer pool.Close()
		pgStore = postgres.NewSourceRepositoryStore(pool)
	}

	var syncErrs []error
	if opts.syncDatastore {
		if err := syncStore(ctx, "datastore", dsStore, entries, opts.dryRun, opts.verbose); err != nil {
			syncErrs = append(syncErrs, fmt.Errorf("datastore sync: %w", err))
		}
	}

	var pgSyncErr error
	if opts.syncPostgres {
		if err := syncStore(ctx, "postgres", pgStore, entries, opts.dryRun, opts.verbose); err != nil {
			pgSyncErr = fmt.Errorf("postgres sync: %w", err)
			syncErrs = append(syncErrs, pgSyncErr)
		}
	}

	if opts.seedSyncStates && pgSyncErr == nil {
		if err := seedSyncStates(ctx, dsStore, pgStore, opts.dryRun, opts.verbose); err != nil {
			syncErrs = append(syncErrs, fmt.Errorf("seed sync states: %w", err))
		}
	}

	return errors.Join(syncErrs...)
}

func openPostgresPool(ctx context.Context, iamAuth bool) (*pgxpool.Pool, error) {
	cfg, err := postgres.ConnConfigFromEnv()
	if err != nil {
		return nil, fmt.Errorf("reading PostgreSQL config from env: %w", err)
	}
	if iamAuth && cfg.Password == "" {
		switch cfg.SSLMode {
		case "disable", "allow", "prefer":
			return nil, fmt.Errorf("POSTGRES_SSLMODE=%q is not allowed with --postgres-iam-auth; use require, verify-ca, or verify-full", cfg.SSLMode)
		}
		ts, err := google.DefaultTokenSource(ctx, cloudSQLIAMLoginScope)
		if err != nil {
			return nil, fmt.Errorf("creating Google ADC token source for Cloud SQL IAM auth: %w", err)
		}
		tok, err := ts.Token()
		if err != nil {
			return nil, fmt.Errorf("fetching Cloud SQL IAM login token: %w", err)
		}
		cfg.Password = tok.AccessToken
	}

	pool, err := postgres.NewPool(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("creating PostgreSQL pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connecting to PostgreSQL (%s:%d/%s as %s): %w", cfg.Host, cfg.Port, cfg.Database, cfg.User, err)
	}

	return pool, nil
}
