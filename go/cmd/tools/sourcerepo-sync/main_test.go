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
	"context"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv.dev/go/internal/models"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
)

type memSyncStore struct {
	repos    map[string]*models.SourceRepository
	upserted []string
	deleted  []string
	seeded   []string
}

func newMemSyncStore(initial ...*models.SourceRepository) *memSyncStore {
	s := &memSyncStore{repos: make(map[string]*models.SourceRepository, len(initial))}
	for _, r := range initial {
		s.repos[r.Name] = cloneRepo(r)
	}

	return s
}

func cloneRepo(r *models.SourceRepository) *models.SourceRepository {
	cp := *r
	if r.GitAnalysis != nil {
		ga := *r.GitAnalysis
		cp.GitAnalysis = &ga
	}
	if r.Git != nil {
		g := *r.Git
		cp.Git = &g
	}
	if r.Bucket != nil {
		b := *r.Bucket
		if b.LastUpdated != nil {
			t := *b.LastUpdated
			b.LastUpdated = &t
		}
		cp.Bucket = &b
	}
	if r.REST != nil {
		re := *r.REST
		if re.LastUpdated != nil {
			t := *re.LastUpdated
			re.LastUpdated = &t
		}
		if re.HTTPLastModified != nil {
			t := *re.HTTPLastModified
			re.HTTPLastModified = &t
		}
		cp.REST = &re
	}

	return &cp
}

func (m *memSyncStore) All(_ context.Context) iter.Seq2[*models.SourceRepository, error] {
	return func(yield func(*models.SourceRepository, error) bool) {
		for _, r := range m.repos {
			if !yield(cloneRepo(r), nil) {
				return
			}
		}
	}
}

func (m *memSyncStore) UpsertConfig(_ context.Context, repo *models.SourceRepository) error {
	m.upserted = append(m.upserted, repo.Name)
	next := cloneRepo(repo)
	if existing, ok := m.repos[repo.Name]; ok && existing.Type == next.Type {
		// Preserve sync state when the type is unchanged (matching datastore.SourceRepositoryStore;
		// note postgres.SourceRepositoryStore leaves source_sync_states untouched on type change).
		switch next.Type {
		case models.SourceRepositoryTypeGit:
			if existing.Git != nil && next.Git != nil {
				next.Git.LastSyncedCommit = existing.Git.LastSyncedCommit
			}
		case models.SourceRepositoryTypeBucket:
			if existing.Bucket != nil && next.Bucket != nil {
				next.Bucket.LastUpdated = existing.Bucket.LastUpdated
				next.Bucket.IgnoreLastImportTime = existing.Bucket.IgnoreLastImportTime
				next.Bucket.IgnoreDeletionThreshold = existing.Bucket.IgnoreDeletionThreshold
			}
		case models.SourceRepositoryTypeREST:
			if existing.REST != nil && next.REST != nil {
				next.REST.LastUpdated = existing.REST.LastUpdated
				next.REST.HTTPLastModified = existing.REST.HTTPLastModified
				next.REST.IgnoreLastImportTime = existing.REST.IgnoreLastImportTime
				next.REST.IgnoreDeletionThreshold = existing.REST.IgnoreDeletionThreshold
			}
		}
	}
	m.repos[repo.Name] = next

	return nil
}

func (m *memSyncStore) Delete(_ context.Context, name string) error {
	m.deleted = append(m.deleted, name)
	delete(m.repos, name)

	return nil
}

func (m *memSyncStore) SeedSyncState(_ context.Context, repo *models.SourceRepository) error {
	m.seeded = append(m.seeded, repo.Name)
	target, ok := m.repos[repo.Name]
	if !ok {
		return models.ErrNotFound
	}
	if hasSyncState(target) {
		// ON CONFLICT DO NOTHING
		return nil
	}
	switch repo.Type {
	case models.SourceRepositoryTypeGit:
		target.Git.LastSyncedCommit = repo.Git.LastSyncedCommit
	case models.SourceRepositoryTypeBucket:
		target.Bucket.LastUpdated = repo.Bucket.LastUpdated
		target.Bucket.IgnoreLastImportTime = repo.Bucket.IgnoreLastImportTime
		target.Bucket.IgnoreDeletionThreshold = repo.Bucket.IgnoreDeletionThreshold
	case models.SourceRepositoryTypeREST:
		target.REST.LastUpdated = repo.REST.LastUpdated
		target.REST.HTTPLastModified = repo.REST.HTTPLastModified
		target.REST.IgnoreLastImportTime = repo.REST.IgnoreLastImportTime
		target.REST.IgnoreDeletionThreshold = repo.REST.IgnoreDeletionThreshold
	}

	return nil
}

func TestParseYAMLEntries_Valid(t *testing.T) {
	yamlData := `
---
- name: 'git-source'
  type: 0
  repo_url: 'https://github.com/example/vulns.git'
  repo_branch: 'main'
  directory_path: 'osv'
  extension: '.json'
  key_path: 'OSV'
  db_prefix: ['EX-']
  accepted_ecosystems: ['PyPI']
  ignore_patterns: ['EX-0000.*']
  link: 'https://github.com/example/vulns/blob/main/'
  human_link: 'https://example.com/{{ .ID | lower }}'
  work_pool: 'cves'
  strict_validation: True
  archived: True
  ignore_git: False
  detect_cherrypicks: True
  consider_all_branches: True
  versions_from_repo: True

- name: 'bucket-source'
  type: 1
  bucket: 'my-bucket'
  directory_path: 'advisories'
  extension: '.json'
  db_prefix: ['BKT-']
  accepted_ecosystems: ['*']
  link: 'https://storage.googleapis.com/my-bucket/'

- name: 'rest-source'
  type: 2
  rest_api_url: 'https://example.com/osv/all.json'
  extension: '.json'
  db_prefix: ['RST-']
  accepted_ecosystems: []
  link: 'https://example.com/osv/'
`

	got, err := parseYAMLEntries([]byte(yamlData), true)
	if err != nil {
		t.Fatalf("parseYAMLEntries() error = %v", err)
	}

	want := []*models.SourceRepository{
		{
			Name:               "git-source",
			Type:               models.SourceRepositoryTypeGit,
			IDPrefixes:         []string{"EX-"},
			Strictness:         true,
			Archived:           true,
			IgnorePatterns:     []string{"EX-0000.*"},
			Extension:          ".json",
			KeyPath:            "OSV",
			AcceptedEcosystems: []osvconstants.Ecosystem{"PyPI"},
			Link:               "https://github.com/example/vulns/blob/main/",
			HumanLink:          "https://example.com/{{ .ID | lower }}",
			WorkPool:           "cves",
			Git: &models.SourceRepoGit{
				URL:    "https://github.com/example/vulns.git",
				Branch: "main",
				Path:   "osv",
			},
			GitAnalysis: &models.GitAnalysisConfig{
				IgnoreGit:           false,
				DetectCherrypicks:   true,
				ConsiderAllBranches: true,
				VersionsFromRepo:    true,
			},
		},
		{
			Name:               "bucket-source",
			Type:               models.SourceRepositoryTypeBucket,
			IDPrefixes:         []string{"BKT-"},
			Extension:          ".json",
			AcceptedEcosystems: []osvconstants.Ecosystem{"*"},
			Link:               "https://storage.googleapis.com/my-bucket/",
			Bucket: &models.SourceRepoBucket{
				Name: "my-bucket",
				Path: "advisories",
			},
			GitAnalysis: &models.GitAnalysisConfig{},
		},
		{
			Name:               "rest-source",
			Type:               models.SourceRepositoryTypeREST,
			IDPrefixes:         []string{"RST-"},
			Extension:          ".json",
			AcceptedEcosystems: []osvconstants.Ecosystem{},
			Link:               "https://example.com/osv/",
			REST: &models.SourceRepoREST{
				URL: "https://example.com/osv/all.json",
			},
			GitAnalysis: &models.GitAnalysisConfig{},
		},
	}

	if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("parseYAMLEntries() mismatch (-want +got):\n%s", diff)
	}
}

func TestParseYAMLEntries_Errors(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantSub string
	}{
		{
			name:    "empty name",
			yaml:    "- name: ''\n  type: 0\n  repo_url: 'https://example.com/a.git'\n",
			wantSub: "invalid or empty source name",
		},
		{
			name:    "null string name",
			yaml:    "- name: 'null'\n  type: 0\n  repo_url: 'https://example.com/a.git'\n",
			wantSub: "invalid or empty source name",
		},
		{
			name:    "reserved oss-fuzz name",
			yaml:    "- name: 'oss-fuzz'\n  type: 0\n  repo_url: 'https://example.com/a.git'\n",
			wantSub: "reserved legacy source",
		},
		{
			name: "duplicate name",
			yaml: `
- name: 'dup'
  type: 0
  repo_url: 'https://example.com/a.git'
- name: 'dup'
  type: 0
  repo_url: 'https://example.com/b.git'
`,
			wantSub: "duplicate source name",
		},
		{
			name:    "missing type",
			yaml:    "- name: 'no-type'\n  repo_url: 'https://example.com/a.git'\n",
			wantSub: "missing required field 'type'",
		},
		{
			name:    "invalid type",
			yaml:    "- name: 'bad-type'\n  type: 9\n",
			wantSub: "unsupported type 9",
		},
		{
			name:    "git missing repo_url",
			yaml:    "- name: 'g'\n  type: 0\n",
			wantSub: "git source requires 'repo_url'",
		},
		{
			name:    "git with bucket",
			yaml:    "- name: 'g'\n  type: 0\n  repo_url: 'https://example.com/a.git'\n  bucket: 'b'\n",
			wantSub: "git source must not set 'bucket'",
		},
		{
			name:    "bucket missing bucket",
			yaml:    "- name: 'b'\n  type: 1\n",
			wantSub: "bucket source requires 'bucket'",
		},
		{
			name:    "bucket with repo_url",
			yaml:    "- name: 'b'\n  type: 1\n  bucket: 'bkt'\n  repo_url: 'https://example.com'\n",
			wantSub: "bucket source must not set 'repo_url'",
		},
		{
			name:    "rest missing rest_api_url",
			yaml:    "- name: 'r'\n  type: 2\n",
			wantSub: "rest source requires 'rest_api_url'",
		},
		{
			name:    "rest with directory_path",
			yaml:    "- name: 'r'\n  type: 2\n  rest_api_url: 'https://example.com/all.json'\n  directory_path: 'osv'\n",
			wantSub: "rest source must not set 'directory_path'",
		},
		{
			name:    "link missing trailing slash",
			yaml:    "- name: 'g'\n  type: 0\n  repo_url: 'https://example.com/a.git'\n  link: 'https://example.com/a'\n",
			wantSub: "must end with '/'",
		},
		{
			name:    "invalid human_link template",
			yaml:    "- name: 'g'\n  type: 0\n  repo_url: 'https://example.com/a.git'\n  human_link: 'https://example.com/{{ .ID | bogus }}'\n",
			wantSub: "invalid human_link template",
		},
		{
			name:    "invalid ignore_pattern regex",
			yaml:    "- name: 'g'\n  type: 0\n  repo_url: 'https://example.com/a.git'\n  ignore_patterns: ['[unclosed']\n",
			wantSub: "invalid ignore_pattern",
		},
		{
			name:    "dynamic field rejected",
			yaml:    "- name: 'g'\n  type: 0\n  repo_url: 'https://example.com/a.git'\n  last_synced_hash: 'abc'\n",
			wantSub: "last_synced_hash",
		},
		{
			name:    "legacy editable field rejected",
			yaml:    "- name: 'g'\n  type: 0\n  repo_url: 'https://example.com/a.git'\n  editable: False\n",
			wantSub: "editable",
		},
		{
			name:    "unknown field rejected",
			yaml:    "- name: 'g'\n  type: 0\n  repo_url: 'https://example.com/a.git'\n  bogus_key: 123\n",
			wantSub: "bogus_key",
		},
		{
			name:    "empty file rejected",
			yaml:    "",
			wantSub: "YAML file is empty",
		},
		{
			name:    "empty list rejected",
			yaml:    "[]\n",
			wantSub: "contains no source repositories",
		},
		{
			name:    "null document rejected",
			yaml:    "null\n",
			wantSub: "contains no source repositories",
		},
		{
			name:    "unknown work_pool rejected",
			yaml:    "- name: 'g'\n  type: 0\n  repo_url: 'https://example.com/a.git'\n  work_pool: 'typo'\n",
			wantSub: "unknown work_pool",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseYAMLEntries([]byte(tt.yaml), true)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantSub)
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Errorf("error = %q, want substring %q", err.Error(), tt.wantSub)
			}
		})
	}
}

func TestValidateRepoSourceYAMLFiles(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..", "..")
	for _, filename := range []string{"source.yaml", "source_test.yaml"} {
		t.Run(filename, func(t *testing.T) {
			path := filepath.Join(repoRoot, filename)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("reading %s: %v", path, err)
			}
			entries, err := parseYAMLEntries(data, true)
			if err != nil {
				t.Fatalf("%s failed validation:\n%v", filename, err)
			}
			if len(entries) == 0 {
				t.Fatalf("%s parsed 0 entries", filename)
			}
		})
	}
}

func TestSyncStore(t *testing.T) {
	ctx := context.Background()
	lastMod := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	unchanged := &models.SourceRepository{
		Name:        "alpha",
		Type:        models.SourceRepositoryTypeGit,
		IDPrefixes:  []string{"ALPHA-"},
		Extension:   ".json",
		Git:         &models.SourceRepoGit{URL: "https://example.com/alpha.git", LastSyncedCommit: "abc123"},
		GitAnalysis: &models.GitAnalysisConfig{},
	}
	toUpdate := &models.SourceRepository{
		Name:        "beta",
		Type:        models.SourceRepositoryTypeBucket,
		IDPrefixes:  []string{"BETA-"},
		WorkPool:    "",
		Bucket:      &models.SourceRepoBucket{Name: "beta-bucket", LastUpdated: &lastMod, IgnoreDeletionThreshold: true},
		GitAnalysis: &models.GitAnalysisConfig{},
	}
	toDelete := &models.SourceRepository{
		Name:        "gamma",
		Type:        models.SourceRepositoryTypeREST,
		REST:        &models.SourceRepoREST{URL: "https://example.com/gamma.json"},
		GitAnalysis: &models.GitAnalysisConfig{},
	}
	ossFuzz := &models.SourceRepository{
		Name:        "oss-fuzz",
		Type:        models.SourceRepositoryTypeGit,
		Git:         &models.SourceRepoGit{URL: "https://example.com/oss-fuzz.git"},
		GitAnalysis: &models.GitAnalysisConfig{},
	}

	desired := []*models.SourceRepository{
		{
			Name:        "alpha",
			Type:        models.SourceRepositoryTypeGit,
			IDPrefixes:  []string{"ALPHA-"},
			Extension:   ".json",
			Git:         &models.SourceRepoGit{URL: "https://example.com/alpha.git"},
			GitAnalysis: &models.GitAnalysisConfig{},
		},
		{
			Name:        "beta",
			Type:        models.SourceRepositoryTypeBucket,
			IDPrefixes:  []string{"BETA-"},
			WorkPool:    "cves",
			Bucket:      &models.SourceRepoBucket{Name: "beta-bucket"},
			GitAnalysis: &models.GitAnalysisConfig{},
		},
		{
			Name:        "delta",
			Type:        models.SourceRepositoryTypeREST,
			IDPrefixes:  []string{"DELTA-"},
			REST:        &models.SourceRepoREST{URL: "https://example.com/delta.json"},
			GitAnalysis: &models.GitAnalysisConfig{},
		},
	}

	t.Run("dry-run makes no mutations", func(t *testing.T) {
		store := newMemSyncStore(unchanged, toUpdate, toDelete, ossFuzz)
		if err := syncStore(ctx, "mem", store, desired, true, true); err != nil {
			t.Fatalf("syncStore() error = %v", err)
		}
		if len(store.upserted) != 0 || len(store.deleted) != 0 {
			t.Errorf("expected no mutations in dry-run, got upserted=%v deleted=%v", store.upserted, store.deleted)
		}
	})

	t.Run("live sync creates, updates, deletes, and preserves oss-fuzz and sync state", func(t *testing.T) {
		store := newMemSyncStore(unchanged, toUpdate, toDelete, ossFuzz)
		if err := syncStore(ctx, "mem", store, desired, false, true); err != nil {
			t.Fatalf("syncStore() error = %v", err)
		}

		if diff := cmp.Diff([]string{"beta", "delta"}, store.upserted); diff != "" {
			t.Errorf("upserted mismatch (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string{"gamma"}, store.deleted); diff != "" {
			t.Errorf("deleted mismatch (-want +got):\n%s", diff)
		}

		// oss-fuzz must still exist untouched.
		if _, ok := store.repos["oss-fuzz"]; !ok {
			t.Errorf("expected oss-fuzz to be preserved")
		}
		// alpha was unchanged so not upserted, and still has its commit hash.
		if got := store.repos["alpha"].Git.LastSyncedCommit; got != "abc123" {
			t.Errorf("alpha LastSyncedCommit = %q, want abc123", got)
		}
		// beta was updated with work_pool while preserving runtime sync state.
		if got := store.repos["beta"].WorkPool; got != "cves" {
			t.Errorf("beta WorkPool = %q, want cves", got)
		}
		if !store.repos["beta"].Bucket.IgnoreDeletionThreshold || store.repos["beta"].Bucket.LastUpdated == nil {
			t.Errorf("beta runtime sync state was not preserved: %+v", store.repos["beta"].Bucket)
		}
		// delta was created.
		if _, ok := store.repos["delta"]; !ok {
			t.Errorf("expected delta to be created")
		}
		// gamma was deleted.
		if _, ok := store.repos["gamma"]; ok {
			t.Errorf("expected gamma to be deleted")
		}

		// Re-running should be a complete no-op.
		store.upserted = nil
		store.deleted = nil
		if err := syncStore(ctx, "mem", store, desired, false, true); err != nil {
			t.Fatalf("second syncStore() error = %v", err)
		}
		if len(store.upserted) != 0 || len(store.deleted) != 0 {
			t.Errorf("expected idempotent second run, got upserted=%v deleted=%v", store.upserted, store.deleted)
		}
	})
}

func TestSeedSyncStates(t *testing.T) {
	ctx := context.Background()
	dsTime := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	dsStore := newMemSyncStore(
		&models.SourceRepository{
			Name: "needs-seed",
			Type: models.SourceRepositoryTypeREST,
			REST: &models.SourceRepoREST{
				URL:                     "https://example.com/1.json",
				LastUpdated:             &dsTime,
				HTTPLastModified:        &dsTime,
				IgnoreDeletionThreshold: true,
			},
		},
		&models.SourceRepository{
			Name: "already-has-state",
			Type: models.SourceRepositoryTypeGit,
			Git:  &models.SourceRepoGit{URL: "https://example.com/2.git", LastSyncedCommit: "ds-older"},
		},
		&models.SourceRepository{
			Name: "empty-ds-state",
			Type: models.SourceRepositoryTypeGit,
			Git:  &models.SourceRepoGit{URL: "https://example.com/3.git"},
		},
		&models.SourceRepository{
			Name: "missing-in-pg",
			Type: models.SourceRepositoryTypeGit,
			Git:  &models.SourceRepoGit{URL: "https://example.com/4.git", LastSyncedCommit: "abc"},
		},
		&models.SourceRepository{
			Name: "oss-fuzz",
			Type: models.SourceRepositoryTypeGit,
			Git:  &models.SourceRepoGit{URL: "https://example.com/oss-fuzz.git", LastSyncedCommit: "xyz"},
		},
	)

	pgInitial := []*models.SourceRepository{
		{
			Name: "needs-seed",
			Type: models.SourceRepositoryTypeREST,
			REST: &models.SourceRepoREST{URL: "https://example.com/1.json"},
		},
		{
			Name: "already-has-state",
			Type: models.SourceRepositoryTypeGit,
			Git:  &models.SourceRepoGit{URL: "https://example.com/2.git", LastSyncedCommit: "pg-newer"},
		},
		{
			Name: "empty-ds-state",
			Type: models.SourceRepositoryTypeGit,
			Git:  &models.SourceRepoGit{URL: "https://example.com/3.git"},
		},
	}

	t.Run("dry-run does not seed", func(t *testing.T) {
		pgStore := newMemSyncStore(pgInitial...)
		if err := seedSyncStates(ctx, dsStore, pgStore, true, true); err != nil {
			t.Fatalf("seedSyncStates() error = %v", err)
		}
		if len(pgStore.seeded) != 0 {
			t.Errorf("expected no seeding in dry-run, got %v", pgStore.seeded)
		}
	})

	t.Run("live seed copies only missing states and preserves existing", func(t *testing.T) {
		pgStore := newMemSyncStore(pgInitial...)
		pgStore.repos["already-has-state"].Git.LastSyncedCommit = "pg-newer"
		if err := seedSyncStates(ctx, dsStore, pgStore, false, true); err != nil {
			t.Fatalf("seedSyncStates() error = %v", err)
		}
		if diff := cmp.Diff([]string{"needs-seed"}, pgStore.seeded); diff != "" {
			t.Errorf("seeded mismatch (-want +got):\n%s", diff)
		}
		seededRepo := pgStore.repos["needs-seed"]
		if seededRepo.REST.LastUpdated == nil || !seededRepo.REST.LastUpdated.Equal(dsTime) || !seededRepo.REST.IgnoreDeletionThreshold {
			t.Errorf("needs-seed sync state not copied: %+v", seededRepo.REST)
		}
		if got := pgStore.repos["already-has-state"].Git.LastSyncedCommit; got != "pg-newer" {
			t.Errorf("already-has-state overwritten: got %q, want pg-newer", got)
		}
		// Ensure maps.Keys doesn't include oss-fuzz or missing-in-pg.
		for k := range maps.Keys(pgStore.repos) {
			if k == "oss-fuzz" || k == "missing-in-pg" {
				t.Errorf("unexpected repo in pgStore: %q", k)
			}
		}
	})
}

func TestOpenPostgresPool_RejectsWeakSSLWithIAMAuth(t *testing.T) {
	for _, mode := range []string{"", "disable", "allow", "prefer"} {
		t.Run("sslmode="+mode, func(t *testing.T) {
			t.Setenv("POSTGRES_HOST", "127.0.0.1")
			t.Setenv("POSTGRES_PASSWORD", "")
			t.Setenv("POSTGRES_SSLMODE", mode)
			_, err := openPostgresPool(context.Background(), true)
			if err == nil || !strings.Contains(err.Error(), "POSTGRES_SSLMODE") {
				t.Fatalf("openPostgresPool(iamAuth=true, sslmode=%q) error = %v, want POSTGRES_SSLMODE error", mode, err)
			}
		})
	}
}
