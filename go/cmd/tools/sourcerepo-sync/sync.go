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

package main

import (
	"cmp"
	"context"
	"fmt"
	"iter"
	"log"
	"slices"
	"strings"

	"github.com/google/osv.dev/go/internal/models"
)

// configSyncStore is the narrow declarative sync interface satisfied by both
// datastore.SourceRepositoryStore and postgres.SourceRepositoryStore.
type configSyncStore interface {
	All(ctx context.Context) iter.Seq2[*models.SourceRepository, error]
	UpsertConfig(ctx context.Context, repo *models.SourceRepository) error
	Delete(ctx context.Context, name string) error
}

// syncStateSeeder is satisfied by postgres.SourceRepositoryStore for one-off
// seeding of runtime sync states from Datastore.
type syncStateSeeder interface {
	All(ctx context.Context) iter.Seq2[*models.SourceRepository, error]
	SeedSyncState(ctx context.Context, repo *models.SourceRepository) error
}

type syncStats struct {
	created   int
	updated   int
	deleted   int
	unchanged int
}

// runMode formats dryRun as a log-label prefix ("DRY RUN" or "LIVE").
func runMode(dryRun bool) string {
	if dryRun {
		return "DRY RUN"
	}

	return "LIVE"
}

func syncStore(ctx context.Context, storeName string, store configSyncStore, desired []*models.SourceRepository, dryRun, verbose bool) error {
	remote := make(map[string]*models.SourceRepository)
	for repo, err := range store.All(ctx) {
		if err != nil {
			return fmt.Errorf("listing existing source repositories: %w", err)
		}
		if repo.Name == ossFuzzLegacySourceName {
			continue
		}
		remote[repo.Name] = repo
	}

	desiredByName := make(map[string]*models.SourceRepository, len(desired))
	desiredNames := make([]string, 0, len(desired))
	for _, repo := range desired {
		desiredByName[repo.Name] = repo
		desiredNames = append(desiredNames, repo.Name)
	}
	slices.Sort(desiredNames)

	var stats syncStats

	for _, name := range desiredNames {
		local := desiredByName[name]
		existing, exists := remote[name]
		if !exists {
			stats.created++
			if verbose {
				log.Printf("[%s] Creating source repository %q (type=%d)", storeName, name, local.Type)
			}
			if !dryRun {
				if err := store.UpsertConfig(ctx, local); err != nil {
					return fmt.Errorf("creating %q: %w", name, err)
				}
			}

			continue
		}

		diffs := configDiffs(existing, local)
		if len(diffs) == 0 {
			stats.unchanged++
			continue
		}

		stats.updated++
		if verbose {
			log.Printf("[%s] Updating source repository %q: %s", storeName, name, strings.Join(diffs, "; "))
		}
		if !dryRun {
			if err := store.UpsertConfig(ctx, local); err != nil {
				return fmt.Errorf("updating %q: %w", name, err)
			}
		}
	}

	var toDelete []string
	for name := range remote {
		if name == ossFuzzLegacySourceName {
			continue
		}
		if _, exists := desiredByName[name]; !exists {
			toDelete = append(toDelete, name)
		}
	}
	slices.Sort(toDelete)

	for _, name := range toDelete {
		stats.deleted++
		if verbose {
			log.Printf("[%s] Deleting source repository %q", storeName, name)
		}
		if !dryRun {
			if err := store.Delete(ctx, name); err != nil {
				return fmt.Errorf("deleting %q: %w", name, err)
			}
		}
	}

	log.Printf("[%s][%s] Sync completed: %d created, %d updated, %d deleted, %d unchanged.",
		runMode(dryRun), storeName, stats.created, stats.updated, stats.deleted, stats.unchanged)

	return nil
}

// seedSyncStates copies runtime sync state from Datastore into PostgreSQL for any
// source repository present in PostgreSQL that does not yet have a sync state row
// (ON CONFLICT DO NOTHING).
func seedSyncStates(ctx context.Context, dsStore configSyncStore, pgStore syncStateSeeder, dryRun, verbose bool) error {
	pgRepos := make(map[string]*models.SourceRepository)
	for repo, err := range pgStore.All(ctx) {
		if err != nil {
			return fmt.Errorf("listing PostgreSQL source repositories: %w", err)
		}
		pgRepos[repo.Name] = repo
	}

	dsRepos := make([]*models.SourceRepository, 0)
	for repo, err := range dsStore.All(ctx) {
		if err != nil {
			return fmt.Errorf("listing Datastore source repositories: %w", err)
		}
		if repo.Name == ossFuzzLegacySourceName {
			continue
		}
		dsRepos = append(dsRepos, repo)
	}
	slices.SortFunc(dsRepos, func(a, b *models.SourceRepository) int {
		return cmp.Compare(a.Name, b.Name)
	})

	var seeded, skippedEmpty, skippedMissing, skippedExisting int
	for _, dsRepo := range dsRepos {
		if !hasSyncState(dsRepo) {
			skippedEmpty++
			continue
		}
		pgRepo, exists := pgRepos[dsRepo.Name]
		if !exists {
			skippedMissing++
			if verbose {
				log.Printf("[seed] Skipping %q: not present in PostgreSQL source_repositories", dsRepo.Name)
			}

			continue
		}
		if pgRepo.Type != dsRepo.Type {
			skippedMissing++
			log.Printf("[seed] Skipping %q: type mismatch (datastore=%d postgres=%d)", dsRepo.Name, dsRepo.Type, pgRepo.Type)

			continue
		}
		if hasSyncState(pgRepo) {
			skippedExisting++
			continue
		}

		seeded++
		if verbose {
			log.Printf("[seed] Seeding sync state for %q (type=%d)", dsRepo.Name, dsRepo.Type)
		}
		if !dryRun {
			if err := pgStore.SeedSyncState(ctx, dsRepo); err != nil {
				return fmt.Errorf("seeding sync state for %q: %w", dsRepo.Name, err)
			}
		}
	}

	log.Printf("[%s][seed] Sync state seeding completed: %d seeded, %d already present, %d empty in Datastore, %d missing/mismatched in Postgres.",
		runMode(dryRun), seeded, skippedExisting, skippedEmpty, skippedMissing)

	return nil
}

func hasSyncState(r *models.SourceRepository) bool {
	switch r.Type {
	case models.SourceRepositoryTypeGit:
		return r.Git != nil && r.Git.LastSyncedCommit != ""
	case models.SourceRepositoryTypeBucket:
		return r.Bucket != nil && (r.Bucket.LastUpdated != nil || r.Bucket.IgnoreLastImportTime || r.Bucket.IgnoreDeletionThreshold)
	case models.SourceRepositoryTypeREST:
		return r.REST != nil && (r.REST.LastUpdated != nil || r.REST.HTTPLastModified != nil || r.REST.IgnoreLastImportTime || r.REST.IgnoreDeletionThreshold)
	default:
		return false
	}
}

// appendDiff appends a human-readable change entry (for verbose logging only) when oldVal != newVal.
func appendDiff[T comparable](diffs []string, field, verb string, oldVal, newVal T) []string {
	if oldVal != newVal {
		return append(diffs, fmt.Sprintf("%s: "+verb+" -> "+verb, field, oldVal, newVal))
	}

	return diffs
}

func appendSliceDiff[T comparable](diffs []string, field string, oldVal, newVal []T) []string {
	if !slices.Equal(oldVal, newVal) {
		return append(diffs, fmt.Sprintf("%s: %v -> %v", field, oldVal, newVal))
	}

	return diffs
}

// configDiffs compares only the declarative configuration fields of remote and desired,
// ignoring runtime sync state fields (LastSyncedCommit, LastUpdated, HTTPLastModified,
// IgnoreLastImportTime, IgnoreDeletionThreshold).
// The returned strings are human-readable descriptions for verbose logging only;
// an empty slice indicates the declarative configs match.
func configDiffs(remote, desired *models.SourceRepository) []string {
	var diffs []string
	diffs = appendDiff(diffs, "type", "%d", remote.Type, desired.Type)
	diffs = appendSliceDiff(diffs, "db_prefix", remote.IDPrefixes, desired.IDPrefixes)
	diffs = appendDiff(diffs, "strict_validation", "%t", remote.Strictness, desired.Strictness)
	diffs = appendDiff(diffs, "archived", "%t", remote.Archived, desired.Archived)
	diffs = appendSliceDiff(diffs, "ignore_patterns", remote.IgnorePatterns, desired.IgnorePatterns)
	diffs = appendDiff(diffs, "extension", "%q", remote.Extension, desired.Extension)
	diffs = appendDiff(diffs, "key_path", "%q", remote.KeyPath, desired.KeyPath)
	diffs = appendSliceDiff(diffs, "accepted_ecosystems", remote.AcceptedEcosystems, desired.AcceptedEcosystems)
	diffs = appendDiff(diffs, "link", "%q", remote.Link, desired.Link)
	diffs = appendDiff(diffs, "human_link", "%q", remote.HumanLink, desired.HumanLink)
	diffs = appendDiff(diffs, "work_pool", "%q", remote.WorkPool, desired.WorkPool)

	var rGitA, dGitA models.GitAnalysisConfig
	if remote.GitAnalysis != nil {
		rGitA = *remote.GitAnalysis
	}
	if desired.GitAnalysis != nil {
		dGitA = *desired.GitAnalysis
	}
	diffs = appendDiff(diffs, "ignore_git", "%t", rGitA.IgnoreGit, dGitA.IgnoreGit)
	diffs = appendDiff(diffs, "detect_cherrypicks", "%t", rGitA.DetectCherrypicks, dGitA.DetectCherrypicks)
	diffs = appendDiff(diffs, "consider_all_branches", "%t", rGitA.ConsiderAllBranches, dGitA.ConsiderAllBranches)
	diffs = appendDiff(diffs, "versions_from_repo", "%t", rGitA.VersionsFromRepo, dGitA.VersionsFromRepo)

	if remote.Type != desired.Type {
		return diffs
	}

	switch desired.Type {
	case models.SourceRepositoryTypeGit:
		var rGit, dGit models.SourceRepoGit
		if remote.Git != nil {
			rGit = *remote.Git
		}
		if desired.Git != nil {
			dGit = *desired.Git
		}
		diffs = appendDiff(diffs, "repo_url", "%q", rGit.URL, dGit.URL)
		diffs = appendDiff(diffs, "repo_branch", "%q", rGit.Branch, dGit.Branch)
		diffs = appendDiff(diffs, "directory_path", "%q", rGit.Path, dGit.Path)
	case models.SourceRepositoryTypeBucket:
		var rBkt, dBkt models.SourceRepoBucket
		if remote.Bucket != nil {
			rBkt = *remote.Bucket
		}
		if desired.Bucket != nil {
			dBkt = *desired.Bucket
		}
		diffs = appendDiff(diffs, "bucket", "%q", rBkt.Name, dBkt.Name)
		diffs = appendDiff(diffs, "directory_path", "%q", rBkt.Path, dBkt.Path)
	case models.SourceRepositoryTypeREST:
		var rREST, dREST models.SourceRepoREST
		if remote.REST != nil {
			rREST = *remote.REST
		}
		if desired.REST != nil {
			dREST = *desired.REST
		}
		diffs = appendDiff(diffs, "rest_api_url", "%q", rREST.URL, dREST.URL)
	}

	return diffs
}
