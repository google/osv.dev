package datastore

import (
	"context"
	"errors"
	"testing"
	"time"

	"cloud.google.com/go/datastore"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv.dev/go/internal/models"
	"github.com/google/osv.dev/go/testutils"
)

func TestSourceRepositoryStore_Update(t *testing.T) {
	ctx := context.Background()
	dsClient := testutils.MustNewDatastoreClientForTesting(t)
	store := NewSourceRepositoryStore(dsClient)

	testTime := time.Date(2023, 10, 26, 0, 0, 0, 0, time.UTC)
	testTime2 := time.Date(2023, 10, 27, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		repoName  string
		inputRepo *models.SourceRepository
		want      *SourceRepository
		wantErr   bool
	}{
		{
			name:     "Update Git Repository",
			repoName: "test-git-repo",
			inputRepo: &models.SourceRepository{
				Name:           "test-git-repo",
				Type:           models.SourceRepositoryTypeGit,
				Strictness:     true,
				Archived:       true,
				IgnorePatterns: []string{"abc"},
				Extension:      ".json",
				KeyPath:        "key",
				Link:           "http://link.com",
				HumanLink:      "http://human.link.com",
				IDPrefixes:     []string{"TEST"},
				Git: &models.SourceRepoGit{
					URL:              "http://git.url",
					Branch:           "main",
					Path:             "test/path",
					LastSyncedCommit: "commit-hash",
				},
				GitAnalysis: &models.GitAnalysisConfig{
					IgnoreGit:           true,
					DetectCherrypicks:   true,
					ConsiderAllBranches: true,
					VersionsFromRepo:    true,
				},
			},
			want: &SourceRepository{
				Name:                "test-git-repo",
				Type:                models.SourceRepositoryTypeGit,
				StrictValidation:    true,
				Archived:            true,
				IgnorePatterns:      []string{"abc"},
				Extension:           ".json",
				KeyPath:             "key",
				Link:                "http://link.com",
				HumanLink:           "http://human.link.com",
				DBPrefix:            []string{"TEST"},
				RepoURL:             "http://git.url",
				RepoBranch:          "main",
				DirectoryPath:       "test/path",
				LastSyncedHash:      "commit-hash",
				IgnoreGit:           true,
				DetectCherrypicks:   true,
				ConsiderAllBranches: true,
				VersionsFromRepo:    true,
			},
		},
		{
			name:     "Update Bucket Repository",
			repoName: "test-bucket-repo",
			inputRepo: &models.SourceRepository{
				Name: "test-bucket-repo",
				Type: models.SourceRepositoryTypeBucket,
				Bucket: &models.SourceRepoBucket{
					Name:                    "test-bucket",
					Path:                    "test/path",
					LastUpdated:             &testTime,
					IgnoreLastImportTime:    true,
					IgnoreDeletionThreshold: true,
				},
			},
			want: &SourceRepository{
				Name:                    "test-bucket-repo",
				Type:                    models.SourceRepositoryTypeBucket,
				Bucket:                  "test-bucket",
				DirectoryPath:           "test/path",
				LastUpdateDate:          &testTime,
				IgnoreLastImportTime:    true,
				IgnoreDeletionThreshold: true,
			},
		},
		{
			name:     "Update REST Repository",
			repoName: "test-rest-repo",
			inputRepo: &models.SourceRepository{
				Name: "test-rest-repo",
				Type: models.SourceRepositoryTypeREST,
				REST: &models.SourceRepoREST{
					URL:                     "http://rest.url",
					LastUpdated:             &testTime,
					HTTPLastModified:        &testTime2,
					IgnoreLastImportTime:    true,
					IgnoreDeletionThreshold: true,
				},
			},
			want: &SourceRepository{
				Name:                    "test-rest-repo",
				Type:                    models.SourceRepositoryTypeREST,
				RESTAPIURL:              "http://rest.url",
				LastUpdateDate:          &testTime,
				RESTHTTPLastModified:    &testTime2,
				IgnoreLastImportTime:    true,
				IgnoreDeletionThreshold: true,
			},
		},
		{
			name:     "Name Mismatch",
			repoName: "wrong-name",
			inputRepo: &models.SourceRepository{
				Name: "correct-name",
				Type: models.SourceRepositoryTypeGit,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.Update(ctx, tt.repoName, tt.inputRepo)
			if (err != nil) != tt.wantErr {
				t.Errorf("Update() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}

			var got SourceRepository
			key := datastore.NameKey("SourceRepository", tt.repoName, nil)
			if err := dsClient.Get(ctx, key, &got); err != nil {
				t.Fatalf("Failed to get entity from datastore: %v", err)
			}

			if diff := cmp.Diff(tt.want, &got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Datastore entity mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestSourceRepositoryStore_Get(t *testing.T) {
	ctx := context.Background()
	dsClient := testutils.MustNewDatastoreClientForTesting(t)
	store := NewSourceRepositoryStore(dsClient)

	testTime := time.Date(2023, 10, 26, 0, 0, 0, 0, time.UTC)

	// Prepare data
	repo := &models.SourceRepository{
		Name:           "test-repo",
		Type:           models.SourceRepositoryTypeGit,
		Strictness:     true,
		Archived:       true,
		IgnorePatterns: []string{"abc"},
		Extension:      ".json",
		KeyPath:        "key",
		Link:           "http://link.com",
		HumanLink:      "http://human.link.com",
		IDPrefixes:     []string{"TEST"},
		Git: &models.SourceRepoGit{
			URL:              "http://git.url",
			Branch:           "main",
			Path:             "test/path",
			LastSyncedCommit: "commit-hash",
		},
		GitAnalysis: &models.GitAnalysisConfig{
			IgnoreGit:           true,
			DetectCherrypicks:   true,
			ConsiderAllBranches: true,
			VersionsFromRepo:    true,
		},
	}

	// Helper to create entity in Datastore directly or via Update (we use Update since we tested it)
	if err := store.Update(ctx, repo.Name, repo); err != nil {
		t.Fatalf("Failed to setup test data: %v", err)
	}

	tests := []struct {
		name    string
		getRepo string
		want    *models.SourceRepository
		wantErr bool
	}{
		{
			name:    "Get Existing Repository",
			getRepo: "test-repo",
			want:    repo,
		},
		{
			name:    "Get Non-Existent Repository",
			getRepo: "non-existent",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := store.Get(ctx, tt.getRepo)
			if (err != nil) != tt.wantErr {
				t.Errorf("Get() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr {
				if !errors.Is(err, models.ErrNotFound) {
					t.Errorf("Get() error = %v, want models.ErrNotFound", err)
				}

				return
			}

			if diff := cmp.Diff(tt.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Get() mismatch (-want +got):\n%s", diff)
			}
		})
	}

	// Test Bucket Repo toDomain conversion specifically for pointer handling
	bucketRepo := &models.SourceRepository{
		Name: "test-bucket-repo",
		Type: models.SourceRepositoryTypeBucket,
		Bucket: &models.SourceRepoBucket{
			Name:        "test-bucket",
			LastUpdated: &testTime,
		},
		GitAnalysis: &models.GitAnalysisConfig{},
	}
	if err := store.Update(ctx, bucketRepo.Name, bucketRepo); err != nil {
		t.Fatalf("Failed to setup bucket test data: %v", err)
	}

	gotBucket, err := store.Get(ctx, "test-bucket-repo")
	if err != nil {
		t.Fatalf("Failed to get bucket repo: %v", err)
	}
	if diff := cmp.Diff(bucketRepo, gotBucket, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("Get() Bucket repo mismatch (-want +got):\n%s", diff)
	}

	testTime2 := time.Date(2023, 10, 27, 0, 0, 0, 0, time.UTC)
	restRepo := &models.SourceRepository{
		Name: "test-rest-repo",
		Type: models.SourceRepositoryTypeREST,
		REST: &models.SourceRepoREST{
			URL:              "http://rest.url",
			LastUpdated:      &testTime,
			HTTPLastModified: &testTime2,
		},
		GitAnalysis: &models.GitAnalysisConfig{},
	}
	if err := store.Update(ctx, restRepo.Name, restRepo); err != nil {
		t.Fatalf("Failed to setup REST test data: %v", err)
	}

	gotREST, err := store.Get(ctx, "test-rest-repo")
	if err != nil {
		t.Fatalf("Failed to get REST repo: %v", err)
	}
	if diff := cmp.Diff(restRepo, gotREST, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("Get() REST repo mismatch (-want +got):\n%s", diff)
	}
}

func TestSourceRepositoryStore_All(t *testing.T) {
	ctx := context.Background()
	dsClient := testutils.MustNewDatastoreClientForTesting(t)
	store := NewSourceRepositoryStore(dsClient)

	repos := []*models.SourceRepository{
		{
			Name: "repo-1",
			Type: models.SourceRepositoryTypeGit,
			Git: &models.SourceRepoGit{
				URL: "http://git.url/1",
			},
			GitAnalysis: &models.GitAnalysisConfig{},
		},
		{
			Name: "repo-2",
			Type: models.SourceRepositoryTypeBucket,
			Bucket: &models.SourceRepoBucket{
				Name: "bucket-2",
			},
			GitAnalysis: &models.GitAnalysisConfig{},
		},
	}

	for _, r := range repos {
		if err := store.Update(ctx, r.Name, r); err != nil {
			t.Fatalf("Failed to setup test data: %v", err)
		}
	}

	got := make([]*models.SourceRepository, 0, len(repos))
	for r, err := range store.All(ctx) {
		if err != nil {
			t.Fatalf("All() iterator error: %v", err)
		}
		got = append(got, r)
	}

	sortOpt := cmpopts.SortSlices(func(a, b *models.SourceRepository) bool {
		return a.Name < b.Name
	})

	if diff := cmp.Diff(repos, got, cmpopts.EquateEmpty(), sortOpt); diff != "" {
		t.Errorf("All() mismatch (-want +got):\n%s", diff)
	}
}

func TestSourceRepositoryStore_ArchivedOmitEmpty(t *testing.T) {
	ctx := context.Background()
	dsClient := testutils.MustNewDatastoreClientForTesting(t)
	store := NewSourceRepositoryStore(dsClient)

	active := &models.SourceRepository{
		Name: "active-repo",
		Type: models.SourceRepositoryTypeGit,
		Git:  &models.SourceRepoGit{URL: "http://git.url/active"},
	}
	if err := store.Update(ctx, active.Name, active); err != nil {
		t.Fatalf("Update(active) error = %v", err)
	}

	var props datastore.PropertyList
	if err := dsClient.Get(ctx, datastore.NameKey("SourceRepository", active.Name, nil), &props); err != nil {
		t.Fatalf("Get(active PropertyList) error = %v", err)
	}
	for _, p := range props {
		if p.Name == "archived" {
			t.Errorf("expected non-archived SourceRepository to omit 'archived' property, got %v", p.Value)
		}
	}
}

func TestSourceRepositoryStore_UpsertConfigPreservesSyncState(t *testing.T) {
	ctx := context.Background()
	dsClient := testutils.MustNewDatastoreClientForTesting(t)
	store := NewSourceRepositoryStore(dsClient)

	lastUpdated := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	httpLastMod := time.Date(2026, 12, 9, 8, 30, 0, 0, time.UTC)

	t.Run("Git preserves last_synced_hash", func(t *testing.T) {
		initial := &models.SourceRepository{
			Name:       "upsert-git",
			Type:       models.SourceRepositoryTypeGit,
			IDPrefixes: []string{"GIT-"},
			Extension:  ".json",
			Git: &models.SourceRepoGit{
				URL:              "https://example.com/old.git",
				Branch:           "main",
				Path:             "old",
				LastSyncedCommit: "deadbeef1234",
			},
			GitAnalysis: &models.GitAnalysisConfig{},
		}
		if err := store.Update(ctx, initial.Name, initial); err != nil {
			t.Fatalf("Update() error = %v", err)
		}

		updated := &models.SourceRepository{
			Name:       "upsert-git",
			Type:       models.SourceRepositoryTypeGit,
			IDPrefixes: []string{"GIT-", "GIT2-"},
			Strictness: true,
			Archived:   true,
			Extension:  ".yaml",
			WorkPool:   "cves",
			Git: &models.SourceRepoGit{
				URL:              "https://example.com/new.git",
				Branch:           "osv",
				Path:             "new",
				LastSyncedCommit: "should-be-ignored",
			},
			GitAnalysis: &models.GitAnalysisConfig{
				ConsiderAllBranches: true,
			},
		}
		if err := store.UpsertConfig(ctx, updated); err != nil {
			t.Fatalf("UpsertConfig() error = %v", err)
		}

		got, err := store.Get(ctx, "upsert-git")
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}
		want := *updated
		wantGit := *updated.Git
		wantGit.LastSyncedCommit = "deadbeef1234"
		want.Git = &wantGit
		if diff := cmp.Diff(&want, got, cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("UpsertConfig() mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("REST preserves timestamps and runtime flags", func(t *testing.T) {
		initial := &models.SourceRepository{
			Name: "upsert-rest",
			Type: models.SourceRepositoryTypeREST,
			REST: &models.SourceRepoREST{
				URL:                     "https://example.com/old.json",
				LastUpdated:             &lastUpdated,
				HTTPLastModified:        &httpLastMod,
				IgnoreLastImportTime:    true,
				IgnoreDeletionThreshold: true,
			},
			GitAnalysis: &models.GitAnalysisConfig{},
		}
		if err := store.Update(ctx, initial.Name, initial); err != nil {
			t.Fatalf("Update() error = %v", err)
		}

		updated := &models.SourceRepository{
			Name:       "upsert-rest",
			Type:       models.SourceRepositoryTypeREST,
			Strictness: true,
			REST: &models.SourceRepoREST{
				URL: "https://example.com/new.json",
			},
			GitAnalysis: &models.GitAnalysisConfig{IgnoreGit: true},
		}
		if err := store.UpsertConfig(ctx, updated); err != nil {
			t.Fatalf("UpsertConfig() error = %v", err)
		}

		got, err := store.Get(ctx, "upsert-rest")
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}
		want := *updated
		want.REST = &models.SourceRepoREST{
			URL:                     "https://example.com/new.json",
			LastUpdated:             &lastUpdated,
			HTTPLastModified:        &httpLastMod,
			IgnoreLastImportTime:    true,
			IgnoreDeletionThreshold: true,
		}
		if diff := cmp.Diff(&want, got, cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("UpsertConfig() mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("Create ignores input sync state", func(t *testing.T) {
		created := &models.SourceRepository{
			Name: "upsert-new",
			Type: models.SourceRepositoryTypeBucket,
			Bucket: &models.SourceRepoBucket{
				Name:                    "new-bucket",
				Path:                    "vulns",
				LastUpdated:             &lastUpdated,
				IgnoreDeletionThreshold: true,
			},
			GitAnalysis: &models.GitAnalysisConfig{},
		}
		if err := store.UpsertConfig(ctx, created); err != nil {
			t.Fatalf("UpsertConfig() error = %v", err)
		}

		got, err := store.Get(ctx, "upsert-new")
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}
		if got.Bucket.LastUpdated != nil || got.Bucket.IgnoreDeletionThreshold {
			t.Errorf("expected zero sync state on create, got %+v", got.Bucket)
		}
	})

	t.Run("Type change resets sync state", func(t *testing.T) {
		initial := &models.SourceRepository{
			Name: "upsert-retype",
			Type: models.SourceRepositoryTypeGit,
			Git: &models.SourceRepoGit{
				URL:              "https://example.com/repo.git",
				LastSyncedCommit: "abc123",
			},
			GitAnalysis: &models.GitAnalysisConfig{},
		}
		if err := store.Update(ctx, initial.Name, initial); err != nil {
			t.Fatalf("Update() error = %v", err)
		}

		retyped := &models.SourceRepository{
			Name: "upsert-retype",
			Type: models.SourceRepositoryTypeREST,
			REST: &models.SourceRepoREST{
				URL: "https://example.com/all.json",
			},
			GitAnalysis: &models.GitAnalysisConfig{},
		}
		if err := store.UpsertConfig(ctx, retyped); err != nil {
			t.Fatalf("UpsertConfig() error = %v", err)
		}

		var raw SourceRepository
		if err := dsClient.Get(ctx, datastore.NameKey("SourceRepository", "upsert-retype", nil), &raw); err != nil {
			t.Fatalf("Get() raw error = %v", err)
		}
		if raw.LastSyncedHash != "" {
			t.Errorf("expected LastSyncedHash cleared on type change, got %q", raw.LastSyncedHash)
		}
	})

	t.Run("Rejects oss-fuzz", func(t *testing.T) {
		err := store.UpsertConfig(ctx, &models.SourceRepository{
			Name: "oss-fuzz",
			Type: models.SourceRepositoryTypeGit,
			Git:  &models.SourceRepoGit{URL: "https://example.com/oss-fuzz.git"},
		})
		if err == nil {
			t.Fatal("expected error for oss-fuzz, got nil")
		}
	})
}

func TestSourceRepositoryStore_Delete(t *testing.T) {
	ctx := context.Background()
	dsClient := testutils.MustNewDatastoreClientForTesting(t)
	store := NewSourceRepositoryStore(dsClient)

	repo := &models.SourceRepository{
		Name:        "delete-me",
		Type:        models.SourceRepositoryTypeGit,
		Git:         &models.SourceRepoGit{URL: "https://example.com/delete.git"},
		GitAnalysis: &models.GitAnalysisConfig{},
	}
	if err := store.UpsertConfig(ctx, repo); err != nil {
		t.Fatalf("UpsertConfig() error = %v", err)
	}
	if err := store.Delete(ctx, "delete-me"); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if _, err := store.Get(ctx, "delete-me"); !errors.Is(err, models.ErrNotFound) {
		t.Fatalf("Get() after Delete() error = %v, want models.ErrNotFound", err)
	}

	if err := store.Delete(ctx, "oss-fuzz"); err == nil {
		t.Fatal("Delete(oss-fuzz) expected error, got nil")
	}
	if err := store.Delete(ctx, ""); err == nil {
		t.Fatal("Delete(\"\") expected error, got nil")
	}
}
