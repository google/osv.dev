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
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv.dev/go/internal/models"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
)

func TestSourceRepositoryStore_UpsertConfigAndGet(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := mustNewPostgresPoolForTesting(t)
	store := NewSourceRepositoryStore(pool)

	tests := []struct {
		name  string
		input *models.SourceRepository
		want  *models.SourceRepository
	}{
		{
			name: "Git repository with full metadata",
			input: &models.SourceRepository{
				Name:               "test-git",
				Type:               models.SourceRepositoryTypeGit,
				IDPrefixes:         []string{"TEST-"},
				Strictness:         true,
				Archived:           true,
				IgnorePatterns:     []string{"^ignored/.*"},
				Extension:          ".json",
				KeyPath:            "OSV",
				AcceptedEcosystems: []osvconstants.Ecosystem{"Go", "PyPI"},
				Link:               "https://github.com/example/repo/blob/main/",
				HumanLink:          "https://example.com/{{ .ID }}",
				WorkPool:           "reimport",
				Git: &models.SourceRepoGit{
					URL:    "https://github.com/example/repo.git",
					Branch: "main",
					Path:   "advisories",
					// Sync state fields on UpsertConfig must not be persisted.
					LastSyncedCommit: "should-be-ignored",
				},
				GitAnalysis: &models.GitAnalysisConfig{
					IgnoreGit:           true,
					DetectCherrypicks:   true,
					ConsiderAllBranches: true,
					VersionsFromRepo:    true,
				},
			},
			want: &models.SourceRepository{
				Name:               "test-git",
				Type:               models.SourceRepositoryTypeGit,
				IDPrefixes:         []string{"TEST-"},
				Strictness:         true,
				Archived:           true,
				IgnorePatterns:     []string{"^ignored/.*"},
				Extension:          ".json",
				KeyPath:            "OSV",
				AcceptedEcosystems: []osvconstants.Ecosystem{"Go", "PyPI"},
				Link:               "https://github.com/example/repo/blob/main/",
				HumanLink:          "https://example.com/{{ .ID }}",
				WorkPool:           "reimport",
				Git: &models.SourceRepoGit{
					URL:    "https://github.com/example/repo.git",
					Branch: "main",
					Path:   "advisories",
				},
				GitAnalysis: &models.GitAnalysisConfig{
					IgnoreGit:           true,
					DetectCherrypicks:   true,
					ConsiderAllBranches: true,
					VersionsFromRepo:    true,
				},
			},
		},
		{
			name: "Bucket repository with defaults",
			input: &models.SourceRepository{
				Name:       "cve-osv",
				Type:       models.SourceRepositoryTypeBucket,
				IDPrefixes: []string{"CVE-"},
				Extension:  ".json",
				WorkPool:   "cves",
				Bucket: &models.SourceRepoBucket{
					Name: "cve-osv-conversion",
					Path: "osv-output",
				},
			},
			want: &models.SourceRepository{
				Name:        "cve-osv",
				Type:        models.SourceRepositoryTypeBucket,
				IDPrefixes:  []string{"CVE-"},
				Extension:   ".json",
				WorkPool:    "cves",
				GitAnalysis: &models.GitAnalysisConfig{},
				Bucket: &models.SourceRepoBucket{
					Name: "cve-osv-conversion",
					Path: "osv-output",
				},
			},
		},
		{
			name: "REST repository",
			input: &models.SourceRepository{
				Name:       "chainguard",
				Type:       models.SourceRepositoryTypeREST,
				IDPrefixes: []string{"CGA-"},
				Strictness: true,
				Extension:  ".json",
				REST: &models.SourceRepoREST{
					URL: "https://advisories.cgr.dev/chainguard/v3/osv/index.json",
				},
			},
			want: &models.SourceRepository{
				Name:        "chainguard",
				Type:        models.SourceRepositoryTypeREST,
				IDPrefixes:  []string{"CGA-"},
				Strictness:  true,
				Extension:   ".json",
				GitAnalysis: &models.GitAnalysisConfig{},
				REST: &models.SourceRepoREST{
					URL: "https://advisories.cgr.dev/chainguard/v3/osv/index.json",
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := store.UpsertConfig(ctx, tc.input); err != nil {
				t.Fatalf("UpsertConfig() error = %v", err)
			}

			got, err := store.Get(ctx, tc.input.Name)
			if err != nil {
				t.Fatalf("Get() error = %v", err)
			}
			if diff := cmp.Diff(tc.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Get() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestSourceRepositoryStore_GetNotFoundAndInvalidText(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := mustNewPostgresPoolForTesting(t)
	store := NewSourceRepositoryStore(pool)

	for _, name := range []string{"does-not-exist", "bad\x00name", "invalid\xffutf8"} {
		_, err := store.Get(ctx, name)
		if !errors.Is(err, models.ErrNotFound) {
			t.Errorf("Get(%q) error = %v, want ErrNotFound", name, err)
		}
	}
}

func TestSourceRepositoryStore_UpdateSyncStateAndIsolation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := mustNewPostgresPoolForTesting(t)
	store := NewSourceRepositoryStore(pool)

	t1 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 10, 11, 30, 0, 0, time.UTC)

	gitRepo := &models.SourceRepository{
		Name:       "git-src",
		Type:       models.SourceRepositoryTypeGit,
		Strictness: true,
		WorkPool:   "default",
		Git:        &models.SourceRepoGit{URL: "https://github.com/example/git-src.git", Path: "vulns"},
	}
	bucketRepo := &models.SourceRepository{
		Name:     "bucket-src",
		Type:     models.SourceRepositoryTypeBucket,
		WorkPool: "cves",
		Bucket:   &models.SourceRepoBucket{Name: "my-bucket", Path: "osv"},
	}
	restRepo := &models.SourceRepository{
		Name: "rest-src",
		Type: models.SourceRepositoryTypeREST,
		REST: &models.SourceRepoREST{URL: "https://example.com/osv/index.json"},
	}

	for _, r := range []*models.SourceRepository{gitRepo, bucketRepo, restRepo} {
		if err := store.UpsertConfig(ctx, r); err != nil {
			t.Fatalf("UpsertConfig(%s) error = %v", r.Name, err)
		}
	}

	// Update sync state on Git repo with intentionally stale declarative fields —
	// declarative config in source_repositories must NOT be overwritten.
	staleGitUpdate := &models.SourceRepository{
		Name:       "git-src",
		Type:       models.SourceRepositoryTypeGit,
		Strictness: false, // stale compared to DB (true)
		WorkPool:   "wrong-pool",
		Git: &models.SourceRepoGit{
			URL:              "https://github.com/wrong/url.git",
			LastSyncedCommit: "abc123def456",
		},
	}
	if err := store.Update(ctx, "git-src", staleGitUpdate); err != nil {
		t.Fatalf("Update(git-src) error = %v", err)
	}

	gotGit, err := store.Get(ctx, "git-src")
	if err != nil {
		t.Fatalf("Get(git-src) error = %v", err)
	}
	if gotGit.Git.LastSyncedCommit != "abc123def456" {
		t.Errorf("LastSyncedCommit = %q, want abc123def456", gotGit.Git.LastSyncedCommit)
	}
	if !gotGit.Strictness || gotGit.WorkPool != "default" || gotGit.Git.URL != "https://github.com/example/git-src.git" {
		t.Errorf("Update() unexpectedly modified declarative config: %+v / %+v", gotGit, gotGit.Git)
	}

	// Updating declarative config via UpsertConfig must NOT clobber sync state.
	gitRepo.Archived = true
	gitRepo.Git.Branch = "release"
	if err := store.UpsertConfig(ctx, gitRepo); err != nil {
		t.Fatalf("UpsertConfig(git-src update) error = %v", err)
	}
	gotGit, err = store.Get(ctx, "git-src")
	if err != nil {
		t.Fatalf("Get(git-src after UpsertConfig) error = %v", err)
	}
	if !gotGit.Archived || gotGit.Git.Branch != "release" {
		t.Errorf("UpsertConfig() did not apply config changes: archived=%v branch=%q", gotGit.Archived, gotGit.Git.Branch)
	}
	if gotGit.Git.LastSyncedCommit != "abc123def456" {
		t.Errorf("UpsertConfig() clobbered LastSyncedCommit: got %q, want abc123def456", gotGit.Git.LastSyncedCommit)
	}

	// Clearing LastSyncedCommit (as reimport-tui does) must persist empty string.
	gotGit.Git.LastSyncedCommit = ""
	if err := store.Update(ctx, "git-src", gotGit); err != nil {
		t.Fatalf("Update(git-src clear commit) error = %v", err)
	}
	gotGit, err = store.Get(ctx, "git-src")
	if err != nil {
		t.Fatalf("Get(git-src after clear) error = %v", err)
	}
	if gotGit.Git.LastSyncedCommit != "" {
		t.Errorf("LastSyncedCommit after clear = %q, want empty", gotGit.Git.LastSyncedCommit)
	}

	// Bucket sync state update.
	bucketRepo.Bucket.LastUpdated = &t1
	bucketRepo.Bucket.IgnoreLastImportTime = true
	bucketRepo.Bucket.IgnoreDeletionThreshold = true
	if err := store.Update(ctx, "bucket-src", bucketRepo); err != nil {
		t.Fatalf("Update(bucket-src) error = %v", err)
	}
	gotBucket, err := store.Get(ctx, "bucket-src")
	if err != nil {
		t.Fatalf("Get(bucket-src) error = %v", err)
	}
	if gotBucket.Bucket.LastUpdated == nil || !gotBucket.Bucket.LastUpdated.Equal(t1) {
		t.Errorf("Bucket.LastUpdated = %v, want %v", gotBucket.Bucket.LastUpdated, t1)
	}
	if !gotBucket.Bucket.IgnoreLastImportTime || !gotBucket.Bucket.IgnoreDeletionThreshold {
		t.Errorf("Bucket flags = (%v, %v), want (true, true)",
			gotBucket.Bucket.IgnoreLastImportTime, gotBucket.Bucket.IgnoreDeletionThreshold)
	}

	// REST sync state update including HTTPLastModified.
	restRepo.REST.LastUpdated = &t1
	restRepo.REST.HTTPLastModified = &t2
	restRepo.REST.IgnoreLastImportTime = true
	restRepo.REST.IgnoreDeletionThreshold = true
	if err := store.Update(ctx, "rest-src", restRepo); err != nil {
		t.Fatalf("Update(rest-src) error = %v", err)
	}
	gotREST, err := store.Get(ctx, "rest-src")
	if err != nil {
		t.Fatalf("Get(rest-src) error = %v", err)
	}
	if gotREST.REST.LastUpdated == nil || !gotREST.REST.LastUpdated.Equal(t1) {
		t.Errorf("REST.LastUpdated = %v, want %v", gotREST.REST.LastUpdated, t1)
	}
	if gotREST.REST.HTTPLastModified == nil || !gotREST.REST.HTTPLastModified.Equal(t2) {
		t.Errorf("REST.HTTPLastModified = %v, want %v", gotREST.REST.HTTPLastModified, t2)
	}
	if !gotREST.REST.IgnoreLastImportTime || !gotREST.REST.IgnoreDeletionThreshold {
		t.Errorf("REST flags = (%v, %v), want (true, true)",
			gotREST.REST.IgnoreLastImportTime, gotREST.REST.IgnoreDeletionThreshold)
	}
}

func TestSourceRepositoryStore_UpdateErrors(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := mustNewPostgresPoolForTesting(t)
	store := NewSourceRepositoryStore(pool)

	// Missing source_repositories row -> ErrNotFound via FK violation.
	err := store.Update(ctx, "missing", &models.SourceRepository{
		Name: "missing",
		Type: models.SourceRepositoryTypeGit,
		Git:  &models.SourceRepoGit{LastSyncedCommit: "abc"},
	})
	if !errors.Is(err, models.ErrNotFound) {
		t.Errorf("Update(missing) error = %v, want ErrNotFound", err)
	}

	// Name mismatch.
	if err := store.Update(ctx, "wrong", &models.SourceRepository{Name: "right"}); err == nil {
		t.Error("Update(name mismatch) expected error, got nil")
	}

	// Nil repo.
	if err := store.Update(ctx, "x", nil); err == nil {
		t.Error("Update(nil) expected error, got nil")
	}
}

func TestSourceRepositoryStore_SeedSyncStateDoesNotOverwrite(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := mustNewPostgresPoolForTesting(t)
	store := NewSourceRepositoryStore(pool)

	repo := &models.SourceRepository{
		Name: "git-seed",
		Type: models.SourceRepositoryTypeGit,
		Git:  &models.SourceRepoGit{URL: "https://github.com/example/seed.git", LastSyncedCommit: "seed-commit"},
	}
	if err := store.UpsertConfig(ctx, repo); err != nil {
		t.Fatalf("UpsertConfig() error = %v", err)
	}

	// First seed inserts initial state.
	if err := store.SeedSyncState(ctx, repo); err != nil {
		t.Fatalf("SeedSyncState(1) error = %v", err)
	}
	got, err := store.Get(ctx, "git-seed")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if got.Git.LastSyncedCommit != "seed-commit" {
		t.Fatalf("LastSyncedCommit after first seed = %q, want seed-commit", got.Git.LastSyncedCommit)
	}

	// Live update advances commit; subsequent SeedSyncState must NOT regress it.
	got.Git.LastSyncedCommit = "live-commit"
	if err := store.Update(ctx, "git-seed", got); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if err := store.SeedSyncState(ctx, repo); err != nil {
		t.Fatalf("SeedSyncState(2) error = %v", err)
	}
	got, err = store.Get(ctx, "git-seed")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if got.Git.LastSyncedCommit != "live-commit" {
		t.Errorf("SeedSyncState() overwrote live state: got %q, want live-commit", got.Git.LastSyncedCommit)
	}
}

func TestSourceRepositoryStore_AllAndDeleteAndTypeChange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := mustNewPostgresPoolForTesting(t)
	store := NewSourceRepositoryStore(pool)

	repos := []*models.SourceRepository{
		{Name: "z-repo", Type: models.SourceRepositoryTypeREST, REST: &models.SourceRepoREST{URL: "https://example.com/z"}},
		{Name: "a-repo", Type: models.SourceRepositoryTypeGit, Git: &models.SourceRepoGit{URL: "https://example.com/a.git"}},
		{Name: "m-repo", Type: models.SourceRepositoryTypeBucket, Bucket: &models.SourceRepoBucket{Name: "m-bucket"}},
	}
	for _, r := range repos {
		if err := store.UpsertConfig(ctx, r); err != nil {
			t.Fatalf("UpsertConfig(%s) error = %v", r.Name, err)
		}
	}

	// Attach sync state to m-repo before deleting to verify ON DELETE CASCADE.
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	repos[2].Bucket.LastUpdated = &now
	if err := store.Update(ctx, "m-repo", repos[2]); err != nil {
		t.Fatalf("Update(m-repo) error = %v", err)
	}

	var names []string
	for r, err := range store.All(ctx) {
		if err != nil {
			t.Fatalf("All() error = %v", err)
		}
		names = append(names, r.Name)
	}
	if diff := cmp.Diff([]string{"a-repo", "m-repo", "z-repo"}, names); diff != "" {
		t.Errorf("All() order mismatch (-want +got):\n%s", diff)
	}

	// Type change (Git -> REST) via UpsertConfig works atomically.
	if err := store.UpsertConfig(ctx, &models.SourceRepository{
		Name: "a-repo",
		Type: models.SourceRepositoryTypeREST,
		REST: &models.SourceRepoREST{URL: "https://example.com/a-rest"},
	}); err != nil {
		t.Fatalf("UpsertConfig(type change) error = %v", err)
	}
	gotA, err := store.Get(ctx, "a-repo")
	if err != nil {
		t.Fatalf("Get(a-repo) error = %v", err)
	}
	if gotA.Type != models.SourceRepositoryTypeREST || gotA.REST == nil || gotA.REST.URL != "https://example.com/a-rest" || gotA.Git != nil {
		t.Errorf("Get(a-repo) after type change = %+v", gotA)
	}

	// Delete removes both source_repositories and source_sync_states.
	if err := store.Delete(ctx, "m-repo"); err != nil {
		t.Fatalf("Delete(m-repo) error = %v", err)
	}
	if _, err := store.Get(ctx, "m-repo"); !errors.Is(err, models.ErrNotFound) {
		t.Errorf("Get(m-repo) after Delete error = %v, want ErrNotFound", err)
	}
	var stateCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM source_sync_states WHERE source_name = 'm-repo'`).Scan(&stateCount); err != nil {
		t.Fatalf("count source_sync_states: %v", err)
	}
	if stateCount != 0 {
		t.Errorf("expected cascaded delete of source_sync_states, got %d rows", stateCount)
	}
}

func TestSourceRepositoryConfigCheckConstraint(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := mustNewPostgresPoolForTesting(t)

	invalidCases := []struct {
		name     string
		repoType string
		cfgJSON  string
	}{
		{name: "scalar config", repoType: "git", cfgJSON: `"git"`},
		{name: "array config", repoType: "git", cfgJSON: `["git"]`},
		{name: "mismatched envelope key", repoType: "git", cfgJSON: `{"bucket": {"name": "b"}}`},
		{name: "extra top-level key", repoType: "git", cfgJSON: `{"git": {"url": "https://x.git"}, "bucket": {"name": "b"}}`},
		{name: "git missing url", repoType: "git", cfgJSON: `{"git": {"branch": "main"}}`},
		{name: "git empty url", repoType: "git", cfgJSON: `{"git": {"url": ""}}`},
		{name: "git unexpected inner key", repoType: "git", cfgJSON: `{"git": {"url": "https://x.git", "name": "oops"}}`},
		{name: "git non-string url", repoType: "git", cfgJSON: `{"git": {"url": 123}}`},
		{name: "bucket missing name", repoType: "bucket", cfgJSON: `{"bucket": {"directory_path": "osv"}}`},
		{name: "bucket unexpected inner key", repoType: "bucket", cfgJSON: `{"bucket": {"name": "b", "url": "https://x.git"}}`},
		{name: "rest with directory_path", repoType: "rest", cfgJSON: `{"rest": {"url": "https://x", "directory_path": "osv"}}`},
		{name: "rest missing url", repoType: "rest", cfgJSON: `{"rest": {}}`},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := pool.Exec(ctx,
				`INSERT INTO source_repositories (name, type, config) VALUES ($1, $2::source_repo_type, $3::jsonb)`,
				"bad-"+tc.name, tc.repoType, tc.cfgJSON,
			)
			if err == nil {
				t.Errorf("expected chk_source_repositories_config violation for %s, got nil", tc.name)
			}
		})
	}
}

func TestSourceRepoSyncRolePrivileges(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := mustNewPostgresPoolForTesting(t)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("Begin() error = %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SET LOCAL ROLE sourcerepo_sync_role`); err != nil {
		t.Fatalf("SET LOCAL ROLE sourcerepo_sync_role error = %v", err)
	}

	syncStore := NewSourceRepositoryStore(tx)
	repo := &models.SourceRepository{
		Name: "role-test",
		Type: models.SourceRepositoryTypeGit,
		Git: &models.SourceRepoGit{
			URL:              "https://github.com/example/role-test.git",
			LastSyncedCommit: "seed-sha",
		},
	}

	// Allowed: UpsertConfig, Get, All, SeedSyncState (insert + ON CONFLICT DO NOTHING), Delete (with CASCADE).
	if err := syncStore.UpsertConfig(ctx, repo); err != nil {
		t.Fatalf("UpsertConfig() as sourcerepo_sync_role error = %v", err)
	}
	if err := syncStore.SeedSyncState(ctx, repo); err != nil {
		t.Fatalf("SeedSyncState(1) as sourcerepo_sync_role error = %v", err)
	}
	if err := syncStore.SeedSyncState(ctx, repo); err != nil {
		t.Fatalf("SeedSyncState(2 / conflict no-op) as sourcerepo_sync_role error = %v", err)
	}
	got, err := syncStore.Get(ctx, "role-test")
	if err != nil {
		t.Fatalf("Get() as sourcerepo_sync_role error = %v", err)
	}
	if got.Git.LastSyncedCommit != "seed-sha" {
		t.Fatalf("LastSyncedCommit = %q, want seed-sha", got.Git.LastSyncedCommit)
	}

	// Denied: Update (UPDATE on source_sync_states) must fail with permission denied.
	if _, err := tx.Exec(ctx, `SAVEPOINT sp_update_state`); err != nil {
		t.Fatalf("SAVEPOINT error = %v", err)
	}
	if err := syncStore.Update(ctx, "role-test", repo); err == nil {
		t.Error("Update() as sourcerepo_sync_role unexpectedly succeeded; want permission denied")
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sp_update_state`); err != nil {
		t.Fatalf("ROLLBACK TO SAVEPOINT error = %v", err)
	}

	// Denied: reading unrelated tables (vulnerabilities) must fail with permission denied.
	if _, err := tx.Exec(ctx, `SAVEPOINT sp_read_vulns`); err != nil {
		t.Fatalf("SAVEPOINT error = %v", err)
	}
	var vulnCount int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM vulnerabilities`).Scan(&vulnCount); err == nil {
		t.Error("SELECT on vulnerabilities as sourcerepo_sync_role unexpectedly succeeded; want permission denied")
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sp_read_vulns`); err != nil {
		t.Fatalf("ROLLBACK TO SAVEPOINT error = %v", err)
	}

	// Allowed: Delete on source_repositories cascades to source_sync_states via table owner.
	if err := syncStore.Delete(ctx, "role-test"); err != nil {
		t.Fatalf("Delete() as sourcerepo_sync_role error = %v", err)
	}
}
