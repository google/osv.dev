package datastore

import (
	"context"
	"errors"
	"fmt"
	"iter"

	"cloud.google.com/go/datastore"
	"github.com/google/osv.dev/go/internal/models"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
	"google.golang.org/api/iterator"
)

type SourceRepositoryStore struct {
	client *datastore.Client
}

var _ models.SourceRepositoryStore = (*SourceRepositoryStore)(nil)

func NewSourceRepositoryStore(client *datastore.Client) *SourceRepositoryStore {
	return &SourceRepositoryStore{client: client}
}

func (s *SourceRepositoryStore) Get(ctx context.Context, name string) (*models.SourceRepository, error) {
	if name == "oss-fuzz" {
		// oss-fuzz in Datastore is handled specially - do not touch.
		return nil, models.ErrNotFound
	}
	var sr SourceRepository
	err := s.client.Get(ctx, datastore.NameKey("SourceRepository", name, nil), &sr)
	if errors.Is(err, datastore.ErrNoSuchEntity) {
		return nil, models.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get source repository: %w", err)
	}

	return sr.toModel(), nil
}

func (s *SourceRepositoryStore) Update(ctx context.Context, name string, repo *models.SourceRepository) error {
	if name != repo.Name {
		return fmt.Errorf("name mismatch: %q != %q", name, repo.Name)
	}
	if name == "oss-fuzz" {
		return errors.New("oss-fuzz repository should not be modified in go")
	}
	sr := newSourceRepositoryFromModel(repo)
	key := datastore.NameKey("SourceRepository", name, nil)
	if _, err := s.client.Put(ctx, key, sr); err != nil {
		return fmt.Errorf("failed to put source repository: %w", err)
	}

	return nil
}

// UpsertConfig creates or updates the declarative configuration for a source
// repository in Datastore while preserving any existing runtime sync state
// (last_synced_hash, last_update_date, rest_http_last_modified,
// ignore_last_import_time, ignore_deletion_threshold) when the repository type
// is unchanged. Changing the repository type resets those fields so the new
// source starts fresh.
func (s *SourceRepositoryStore) UpsertConfig(ctx context.Context, repo *models.SourceRepository) error {
	if repo == nil {
		return errors.New("source repository must not be nil")
	}
	if repo.Name == "" {
		return errors.New("source repository name must not be empty")
	}
	if repo.Name == "oss-fuzz" {
		return errors.New("oss-fuzz repository should not be modified in go")
	}

	key := datastore.NameKey("SourceRepository", repo.Name, nil)
	_, err := s.client.RunInTransaction(ctx, func(tx *datastore.Transaction) error {
		sr := newSourceRepositoryFromModel(repo)
		// Declarative config upserts must never overwrite or seed runtime sync state.
		sr.LastSyncedHash = ""
		sr.LastUpdateDate = nil
		sr.RESTHTTPLastModified = nil
		sr.IgnoreLastImportTime = false
		sr.IgnoreDeletionThreshold = false

		var existing SourceRepository
		if err := tx.Get(key, &existing); err != nil {
			if !errors.Is(err, datastore.ErrNoSuchEntity) {
				return fmt.Errorf("failed to get existing source repository: %w", err)
			}
		} else if existing.Type == sr.Type {
			sr.LastSyncedHash = existing.LastSyncedHash
			sr.LastUpdateDate = existing.LastUpdateDate
			sr.RESTHTTPLastModified = existing.RESTHTTPLastModified
			sr.IgnoreLastImportTime = existing.IgnoreLastImportTime
			sr.IgnoreDeletionThreshold = existing.IgnoreDeletionThreshold
		}
		if _, err := tx.Put(key, sr); err != nil {
			return fmt.Errorf("failed to put source repository: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to upsert source repository config %q: %w", repo.Name, err)
	}

	return nil
}

// Delete removes a source repository from Datastore.
func (s *SourceRepositoryStore) Delete(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("source repository name must not be empty")
	}
	if name == "oss-fuzz" {
		return errors.New("oss-fuzz repository should not be deleted in go")
	}
	key := datastore.NameKey("SourceRepository", name, nil)
	if err := s.client.Delete(ctx, key); err != nil {
		return fmt.Errorf("failed to delete source repository %q: %w", name, err)
	}

	return nil
}

func (s *SourceRepositoryStore) All(ctx context.Context) iter.Seq2[*models.SourceRepository, error] {
	return func(yield func(*models.SourceRepository, error) bool) {
		q := datastore.NewQuery("SourceRepository")
		it := s.client.Run(ctx, q)
		for {
			var sr SourceRepository
			_, err := it.Next(&sr)
			if errors.Is(err, iterator.Done) {
				return
			}
			if err != nil {
				yield(nil, fmt.Errorf("failed to get source repository: %w", err))
				return
			}
			if sr.Name == "oss-fuzz" {
				// oss-fuzz in Datastore is handled specially - do not touch.
				continue
			}
			if !yield(sr.toModel(), nil) {
				return
			}
		}
	}
}

func (sr *SourceRepository) toModel() *models.SourceRepository {
	ecos := make([]osvconstants.Ecosystem, 0, len(sr.AcceptedEcosystems))
	for _, e := range sr.AcceptedEcosystems {
		ecos = append(ecos, osvconstants.Ecosystem(e))
	}
	msr := &models.SourceRepository{
		Name:               sr.Name,
		Type:               sr.Type,
		Strictness:         sr.StrictValidation,
		Archived:           sr.Archived,
		IgnorePatterns:     sr.IgnorePatterns,
		AcceptedEcosystems: ecos,
		Extension:          sr.Extension,
		KeyPath:            sr.KeyPath,
		GitAnalysis: &models.GitAnalysisConfig{
			IgnoreGit:           sr.IgnoreGit,
			DetectCherrypicks:   sr.DetectCherrypicks,
			ConsiderAllBranches: sr.ConsiderAllBranches,
			VersionsFromRepo:    sr.VersionsFromRepo,
		},
		Link:       sr.Link,
		HumanLink:  sr.HumanLink,
		IDPrefixes: sr.DBPrefix,
		WorkPool:   sr.WorkPool,
	}
	switch sr.Type {
	case models.SourceRepositoryTypeGit:
		msr.Git = &models.SourceRepoGit{
			URL:              sr.RepoURL,
			Branch:           sr.RepoBranch,
			Path:             sr.DirectoryPath,
			LastSyncedCommit: sr.LastSyncedHash,
		}
	case models.SourceRepositoryTypeBucket:
		msr.Bucket = &models.SourceRepoBucket{
			Name:                    sr.Bucket,
			Path:                    sr.DirectoryPath,
			LastUpdated:             sr.LastUpdateDate,
			IgnoreLastImportTime:    sr.IgnoreLastImportTime,
			IgnoreDeletionThreshold: sr.IgnoreDeletionThreshold,
		}
	case models.SourceRepositoryTypeREST:
		msr.REST = &models.SourceRepoREST{
			URL:                     sr.RESTAPIURL,
			LastUpdated:             sr.LastUpdateDate,
			HTTPLastModified:        sr.RESTHTTPLastModified,
			IgnoreLastImportTime:    sr.IgnoreLastImportTime,
			IgnoreDeletionThreshold: sr.IgnoreDeletionThreshold,
		}
	}

	return msr
}

func newSourceRepositoryFromModel(r *models.SourceRepository) *SourceRepository {
	ecos := make([]string, 0, len(r.AcceptedEcosystems))
	for _, e := range r.AcceptedEcosystems {
		ecos = append(ecos, string(e))
	}
	sr := &SourceRepository{
		Name:               r.Name,
		Type:               r.Type,
		StrictValidation:   r.Strictness,
		Archived:           r.Archived,
		IgnorePatterns:     r.IgnorePatterns,
		AcceptedEcosystems: ecos,
		Extension:          r.Extension,
		KeyPath:            r.KeyPath,
		Link:               r.Link,
		HumanLink:          r.HumanLink,
		DBPrefix:           r.IDPrefixes,
		WorkPool:           r.WorkPool,
	}

	if r.GitAnalysis != nil {
		sr.IgnoreGit = r.GitAnalysis.IgnoreGit
		sr.DetectCherrypicks = r.GitAnalysis.DetectCherrypicks
		sr.ConsiderAllBranches = r.GitAnalysis.ConsiderAllBranches
		sr.VersionsFromRepo = r.GitAnalysis.VersionsFromRepo
	}
	if r.Git != nil {
		sr.RepoURL = r.Git.URL
		sr.RepoBranch = r.Git.Branch
		sr.DirectoryPath = r.Git.Path
		sr.LastSyncedHash = r.Git.LastSyncedCommit
	}
	if r.Bucket != nil {
		sr.Bucket = r.Bucket.Name
		sr.DirectoryPath = r.Bucket.Path
		sr.LastUpdateDate = r.Bucket.LastUpdated
		sr.IgnoreLastImportTime = r.Bucket.IgnoreLastImportTime
		sr.IgnoreDeletionThreshold = r.Bucket.IgnoreDeletionThreshold
	}
	if r.REST != nil {
		sr.RESTAPIURL = r.REST.URL
		sr.LastUpdateDate = r.REST.LastUpdated
		sr.RESTHTTPLastModified = r.REST.HTTPLastModified
		sr.IgnoreLastImportTime = r.REST.IgnoreLastImportTime
		sr.IgnoreDeletionThreshold = r.REST.IgnoreDeletionThreshold
	}

	return sr
}
