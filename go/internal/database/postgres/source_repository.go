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
	"context"
	"errors"
	"fmt"
	"iter"
	"time"

	"github.com/google/osv.dev/go/internal/models"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
)

// pgForeignKeyViolation is PostgreSQL SQLSTATE 23503 (foreign_key_violation).
const pgForeignKeyViolation = "23503"

// sourceRepoConfig is the tagged JSONB envelope stored in source_repositories.config
// (e.g. {"git": {"url": "..."}}, {"bucket": {"name": "..."}}, {"rest": {"url": "..."}}),
// matching chk_source_repositories_config.
type sourceRepoConfig struct {
	Git    *sourceRepoGitConfig    `json:"git,omitempty"`
	Bucket *sourceRepoBucketConfig `json:"bucket,omitempty"`
	REST   *sourceRepoRESTConfig   `json:"rest,omitempty"`
}

type sourceRepoGitConfig struct {
	URL           string `json:"url"`
	Branch        string `json:"branch,omitempty"`
	DirectoryPath string `json:"directory_path,omitempty"`
}

type sourceRepoBucketConfig struct {
	Name          string `json:"name"`
	DirectoryPath string `json:"directory_path,omitempty"`
}

type sourceRepoRESTConfig struct {
	URL string `json:"url"`
}

// SourceRepositoryStore implements models.SourceRepositoryStore backed by PostgreSQL.
//
// Declarative configuration lives in source_repositories (managed via UpsertConfig
// and Delete by sourcerepo-sync) while mutable importer checkpoints live in
// source_sync_states (managed via Update and SeedSyncState). Separating the two
// tables ensures importer runs never overwrite declarative config changes.
type SourceRepositoryStore struct {
	queries *Queries
}

var _ models.SourceRepositoryStore = (*SourceRepositoryStore)(nil)

// NewSourceRepositoryStore creates a new PostgreSQL SourceRepositoryStore.
func NewSourceRepositoryStore(db DBTX) *SourceRepositoryStore {
	return &SourceRepositoryStore{
		queries: New(db),
	}
}

// Get retrieves a source repository (config joined with sync state) by name.
// Returns models.ErrNotFound if the repository does not exist.
func (s *SourceRepositoryStore) Get(ctx context.Context, name string) (*models.SourceRepository, error) {
	if !isValidPGText(name) {
		return nil, models.ErrNotFound
	}
	row, err := s.queries.GetSourceRepository(ctx, name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, models.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get source repository %q: %w", name, err)
	}

	return sourceRepoRowToModel(row)
}

// All returns an iterator over all source repositories ordered by name.
func (s *SourceRepositoryStore) All(ctx context.Context) iter.Seq2[*models.SourceRepository, error] {
	return func(yield func(*models.SourceRepository, error) bool) {
		rows, err := s.queries.ListSourceRepositories(ctx)
		if err != nil {
			yield(nil, fmt.Errorf("failed to list source repositories: %w", err))
			return
		}
		for _, row := range rows {
			repo, err := sourceRepoRowToModel(GetSourceRepositoryRow(row))
			if err != nil {
				yield(nil, fmt.Errorf("failed to convert source repository %q: %w", row.Name, err))
				return
			}
			if !yield(repo, nil) {
				return
			}
		}
	}
}

// Update persists runtime synchronization state for an existing source repository
// in source_sync_states without modifying declarative configuration in source_repositories.
// Returns models.ErrNotFound if no matching source_repositories row exists.
func (s *SourceRepositoryStore) Update(ctx context.Context, name string, repo *models.SourceRepository) error {
	if repo == nil {
		return errors.New("source repository must not be nil")
	}
	if name == "" {
		return errors.New("source repository name must not be empty")
	}
	if name != repo.Name {
		return fmt.Errorf("name mismatch: %q != %q", name, repo.Name)
	}

	params, err := extractSyncStateParams(repo)
	if err != nil {
		return err
	}
	if err := s.queries.UpsertSourceSyncState(ctx, params); err != nil {
		if isForeignKeyViolation(err) {
			return fmt.Errorf("%w: source repository %q", models.ErrNotFound, name)
		}

		return fmt.Errorf("failed to update sync state for %q: %w", name, err)
	}

	return nil
}

// UpsertConfig creates or updates the declarative configuration for a source
// repository in source_repositories without altering source_sync_states.
func (s *SourceRepositoryStore) UpsertConfig(ctx context.Context, repo *models.SourceRepository) error {
	if repo == nil {
		return errors.New("source repository must not be nil")
	}
	if repo.Name == "" {
		return errors.New("source repository name must not be empty")
	}

	params, err := buildUpsertConfigParams(repo)
	if err != nil {
		return err
	}
	if err := s.queries.UpsertSourceRepositoryConfig(ctx, params); err != nil {
		return fmt.Errorf("failed to upsert source repository config %q: %w", repo.Name, err)
	}

	return nil
}

// Delete removes a source repository and cascades deletion to its source_sync_states row.
func (s *SourceRepositoryStore) Delete(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("source repository name must not be empty")
	}
	if !isValidPGText(name) {
		return nil
	}
	if err := s.queries.DeleteSourceRepository(ctx, name); err != nil {
		return fmt.Errorf("failed to delete source repository %q: %w", name, err)
	}

	return nil
}

// SeedSyncState inserts an initial source_sync_states row if none exists yet
// (ON CONFLICT DO NOTHING), used for one-off migration from Datastore without
// overwriting state already written by live importers.
func (s *SourceRepositoryStore) SeedSyncState(ctx context.Context, repo *models.SourceRepository) error {
	if repo == nil {
		return errors.New("source repository must not be nil")
	}
	if repo.Name == "" {
		return errors.New("source repository name must not be empty")
	}

	params, err := extractSyncStateParams(repo)
	if err != nil {
		return err
	}
	if err := s.queries.SeedSourceSyncState(ctx, SeedSourceSyncStateParams(params)); err != nil {
		if isForeignKeyViolation(err) {
			return fmt.Errorf("%w: source repository %q", models.ErrNotFound, repo.Name)
		}

		return fmt.Errorf("failed to seed sync state for %q: %w", repo.Name, err)
	}

	return nil
}

func isForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgForeignKeyViolation
}

func utcTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	utc := t.UTC()

	return &utc
}

func buildUpsertConfigParams(r *models.SourceRepository) (UpsertSourceRepositoryConfigParams, error) {
	var repoType SourceRepoType
	var cfg sourceRepoConfig

	switch r.Type {
	case models.SourceRepositoryTypeGit:
		if r.Git == nil || r.Git.URL == "" {
			return UpsertSourceRepositoryConfigParams{}, fmt.Errorf("git source repository %q requires Git.URL", r.Name)
		}
		repoType = SourceRepoTypeGit
		cfg = sourceRepoConfig{
			Git: &sourceRepoGitConfig{
				URL:           r.Git.URL,
				Branch:        r.Git.Branch,
				DirectoryPath: r.Git.Path,
			},
		}
	case models.SourceRepositoryTypeBucket:
		if r.Bucket == nil || r.Bucket.Name == "" {
			return UpsertSourceRepositoryConfigParams{}, fmt.Errorf("bucket source repository %q requires Bucket.Name", r.Name)
		}
		repoType = SourceRepoTypeBucket
		cfg = sourceRepoConfig{
			Bucket: &sourceRepoBucketConfig{
				Name:          r.Bucket.Name,
				DirectoryPath: r.Bucket.Path,
			},
		}
	case models.SourceRepositoryTypeREST:
		if r.REST == nil || r.REST.URL == "" {
			return UpsertSourceRepositoryConfigParams{}, fmt.Errorf("rest source repository %q requires REST.URL", r.Name)
		}
		repoType = SourceRepoTypeRest
		cfg = sourceRepoConfig{
			REST: &sourceRepoRESTConfig{
				URL: r.REST.URL,
			},
		}
	default:
		return UpsertSourceRepositoryConfigParams{}, fmt.Errorf("unsupported source repository type %d for %q", r.Type, r.Name)
	}

	var ecos []string
	if len(r.AcceptedEcosystems) > 0 {
		ecos = make([]string, len(r.AcceptedEcosystems))
		for i, e := range r.AcceptedEcosystems {
			ecos[i] = string(e)
		}
	}

	params := UpsertSourceRepositoryConfigParams{
		Name:               r.Name,
		Type:               repoType,
		IDPrefixes:         r.IDPrefixes,
		Strictness:         r.Strictness,
		Archived:           r.Archived,
		IgnorePatterns:     r.IgnorePatterns,
		Extension:          r.Extension,
		KeyPath:            r.KeyPath,
		AcceptedEcosystems: ecos,
		Link:               r.Link,
		HumanLink:          r.HumanLink,
		WorkPool:           r.WorkPool,
		Config:             cfg,
	}
	if r.GitAnalysis != nil {
		params.IgnoreGit = r.GitAnalysis.IgnoreGit
		params.DetectCherrypicks = r.GitAnalysis.DetectCherrypicks
		params.ConsiderAllBranches = r.GitAnalysis.ConsiderAllBranches
		params.VersionsFromRepo = r.GitAnalysis.VersionsFromRepo
	}

	return params, nil
}

func extractSyncStateParams(r *models.SourceRepository) (UpsertSourceSyncStateParams, error) {
	params := UpsertSourceSyncStateParams{
		SourceName: r.Name,
	}

	switch r.Type {
	case models.SourceRepositoryTypeGit:
		if r.Git == nil {
			return UpsertSourceSyncStateParams{}, fmt.Errorf("git source repository %q missing Git config", r.Name)
		}
		params.LastSyncedCommit = r.Git.LastSyncedCommit
	case models.SourceRepositoryTypeBucket:
		if r.Bucket == nil {
			return UpsertSourceSyncStateParams{}, fmt.Errorf("bucket source repository %q missing Bucket config", r.Name)
		}
		params.LastUpdated = utcTimePtr(r.Bucket.LastUpdated)
		params.IgnoreLastImportTime = r.Bucket.IgnoreLastImportTime
		params.IgnoreDeletionThreshold = r.Bucket.IgnoreDeletionThreshold
	case models.SourceRepositoryTypeREST:
		if r.REST == nil {
			return UpsertSourceSyncStateParams{}, fmt.Errorf("rest source repository %q missing REST config", r.Name)
		}
		params.LastUpdated = utcTimePtr(r.REST.LastUpdated)
		params.RestHttpLastModified = utcTimePtr(r.REST.HTTPLastModified)
		params.IgnoreLastImportTime = r.REST.IgnoreLastImportTime
		params.IgnoreDeletionThreshold = r.REST.IgnoreDeletionThreshold
	default:
		return UpsertSourceSyncStateParams{}, fmt.Errorf("unsupported source repository type %d for %q", r.Type, r.Name)
	}

	return params, nil
}

func sourceRepoRowToModel(row GetSourceRepositoryRow) (*models.SourceRepository, error) {
	ecos := make([]osvconstants.Ecosystem, 0, len(row.AcceptedEcosystems))
	for _, e := range row.AcceptedEcosystems {
		ecos = append(ecos, osvconstants.Ecosystem(e))
	}

	msr := &models.SourceRepository{
		Name:               row.Name,
		Strictness:         row.Strictness,
		Archived:           row.Archived,
		IgnorePatterns:     row.IgnorePatterns,
		AcceptedEcosystems: ecos,
		Extension:          row.Extension,
		KeyPath:            row.KeyPath,
		GitAnalysis: &models.GitAnalysisConfig{
			IgnoreGit:           row.IgnoreGit,
			DetectCherrypicks:   row.DetectCherrypicks,
			ConsiderAllBranches: row.ConsiderAllBranches,
			VersionsFromRepo:    row.VersionsFromRepo,
		},
		Link:       row.Link,
		HumanLink:  row.HumanLink,
		IDPrefixes: row.IDPrefixes,
		WorkPool:   row.WorkPool,
	}

	switch row.Type {
	case SourceRepoTypeGit:
		if row.Config.Git == nil {
			return nil, fmt.Errorf("git source repository %q missing git config", row.Name)
		}
		msr.Type = models.SourceRepositoryTypeGit
		msr.Git = &models.SourceRepoGit{
			URL:              row.Config.Git.URL,
			Branch:           row.Config.Git.Branch,
			Path:             row.Config.Git.DirectoryPath,
			LastSyncedCommit: row.LastSyncedCommit,
		}
	case SourceRepoTypeBucket:
		if row.Config.Bucket == nil {
			return nil, fmt.Errorf("bucket source repository %q missing bucket config", row.Name)
		}
		msr.Type = models.SourceRepositoryTypeBucket
		msr.Bucket = &models.SourceRepoBucket{
			Name:                    row.Config.Bucket.Name,
			Path:                    row.Config.Bucket.DirectoryPath,
			LastUpdated:             utcTimePtr(row.LastUpdated),
			IgnoreLastImportTime:    row.IgnoreLastImportTime,
			IgnoreDeletionThreshold: row.IgnoreDeletionThreshold,
		}
	case SourceRepoTypeRest:
		if row.Config.REST == nil {
			return nil, fmt.Errorf("rest source repository %q missing rest config", row.Name)
		}
		msr.Type = models.SourceRepositoryTypeREST
		msr.REST = &models.SourceRepoREST{
			URL:                     row.Config.REST.URL,
			LastUpdated:             utcTimePtr(row.LastUpdated),
			HTTPLastModified:        utcTimePtr(row.RestHttpLastModified),
			IgnoreLastImportTime:    row.IgnoreLastImportTime,
			IgnoreDeletionThreshold: row.IgnoreDeletionThreshold,
		}
	default:
		return nil, fmt.Errorf("unknown source_repo_type %q", row.Type)
	}

	return msr, nil
}
