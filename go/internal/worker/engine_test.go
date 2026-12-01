package worker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	gitterpb "github.com/google/osv.dev/go/internal/gitter/pb/repository"
	"github.com/google/osv.dev/go/internal/models"
	"github.com/google/osv.dev/go/internal/worker/pipeline/registry"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/util/yaml"
)

type mockRelationsStore struct {
	models.UnimplementedRelationsStore
}

func (m mockRelationsStore) GetAliases(_ context.Context, _ string) (*models.GetAliasResult, error) {
	return nil, models.ErrNotFound
}

func (m mockRelationsStore) GetRelated(_ context.Context, _ string) (*models.GetRelatedResult, error) {
	return nil, models.ErrNotFound
}

func (m mockRelationsStore) GetUpstream(_ context.Context, _ string) (*models.GetUpstreamResult, error) {
	return nil, models.ErrNotFound
}

type mockSourceRepoStore struct {
	models.SourceRepositoryStore

	repo *models.SourceRepository
}

func (m mockSourceRepoStore) Get(_ context.Context, _ string) (*models.SourceRepository, error) {
	return m.repo, nil
}

type mockVulnerabilityStore struct {
	models.VulnerabilityStore

	existing    *osvschema.Vulnerability
	existingRef *models.VulnSourceRef
	written     *models.WriteRequest
}

func (m *mockVulnerabilityStore) GetFull(_ context.Context, _ string) (*osvschema.Vulnerability, error) {
	if m.existing == nil {
		return nil, models.ErrNotFound
	}

	return m.existing, nil
}

func (m *mockVulnerabilityStore) GetWithMetadata(_ context.Context, _ string) (*osvschema.Vulnerability, *models.VulnSourceRef, error) {
	if m.existing == nil {
		return nil, nil, models.ErrNotFound
	}

	return m.existing, m.existingRef, nil
}

func (m *mockVulnerabilityStore) Write(_ context.Context, req models.WriteRequest) error {
	m.written = &req
	return nil
}

func TestPipeline_EndToEnd_PortedFromPython(t *testing.T) {
	ctx := context.Background()

	// 1. Mock gitter response to simulate git analysis
	mockResp := &gitterpb.AffectedCommitsResponse{
		Commits: []*gitterpb.Commit{
			{Hash: []byte("4c155795426727ea05575bd5904321def23c03f4")},
			{Hash: []byte("b1c95a196f22d06fcf80df8c6691cd113d8fefff")},
			{Hash: []byte("eefe8ec3f1f90d0e684890e810f3f21e8500a4cd")},
			{Hash: []byte("febfac1940086bc1f6d3dc33fda0a1d1ba336209")},
			{Hash: []byte("ff8cc32ba60ad9cbb3b23f0a82aad96ebe9ff76b")},
		},
		Tags: []*gitterpb.Ref{
			{Label: "branch_1_cherrypick_regress"},
			{Label: "v0.1.1"},
		},
		CherryPickedEvents: []*gitterpb.Event{
			{EventType: gitterpb.EventType_INTRODUCED, Hash: "febfac1940086bc1f6d3dc33fda0a1d1ba336209"},
			{EventType: gitterpb.EventType_FIXED, Hash: "b9b3fd4732695b83c3068b7b6a14bb372ec31f98"},
		},
	}
	mockRespBytes, _ := proto.Marshal(mockResp)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(mockRespBytes)
	}))
	defer server.Close()

	mockVulnStore := &mockVulnerabilityStore{
		existing: &osvschema.Vulnerability{
			Id:        "OSV-123",
			Published: timestamppb.New(time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)),
			Modified:  timestamppb.New(time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)),
		},
	}

	engine := &Engine{
		Pipeline:     registry.List,
		GitterHost:   server.URL,
		GitterClient: server.Client(),
		Stores: Stores{
			SourceRepo: mockSourceRepoStore{
				repo: &models.SourceRepository{
					Name:               "source",
					AcceptedEcosystems: []osvconstants.Ecosystem{"*"},
					GitAnalysis: &models.GitAnalysisConfig{
						IgnoreGit: false,
					},
				},
			},
			Vulnerability: mockVulnStore,
			Relations:     mockRelationsStore{},
		},
	}

	// 2. Load input YAML (OSV-123.yaml)
	inputPath := filepath.Join("testdata", "OSV-123.yaml")
	inputBytes, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatalf("Failed to read input file: %v", err)
	}

	var vuln osvschema.Vulnerability
	jsonBytes, err := yaml.ToJSON(inputBytes)
	if err != nil {
		t.Fatalf("Failed to convert YAML to JSON: %v", err)
	}
	if err := protojson.Unmarshal(jsonBytes, &vuln); err != nil {
		t.Fatalf("Failed to unmarshal protojson: %v", err)
	}

	task := Task{
		Type:         TaskUpdate,
		SourceID:     "source",
		PathInSource: "OSV-123.yaml",
		Vuln:         &vuln,
	}

	// 3. Run handleUpdate
	if err := engine.handleUpdate(ctx, task); err != nil {
		t.Fatalf("handleUpdate failed: %v", err)
	}

	// 4. Verify results from mock store
	if mockVulnStore.written == nil {
		t.Fatalf("Expected vulnerability to be written, but it wasn't")
	}

	enriched := mockVulnStore.written.Enriched

	expectedVuln := &osvschema.Vulnerability{
		Id:            "OSV-123",
		Summary:       "A vulnerability",
		Details:       "Blah blah blah\nBlah\n", //nolint:dupword
		SchemaVersion: osvconstants.SchemaVersion,
		Published:     timestamppb.New(time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)),
		Severity: []*osvschema.Severity{
			{
				Type:  osvschema.Severity_CVSS_V3,
				Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
			},
		},
		Credits: []*osvschema.Credit{
			{
				Name: "Foo bar",
				Contact: []string{
					"mailto:foo@bar.com",
				},
			},
		},
		References: []*osvschema.Reference{
			{
				Type: osvschema.Reference_WEB,
				Url:  "https://ref.com/ref",
			},
		},
		Affected: []*osvschema.Affected{
			{
				Package: &osvschema.Package{
					Ecosystem: "Go",
					Name:      "blah.com/package",
					Purl:      "pkg:golang/blah.com/package",
				},
				Ranges: []*osvschema.Range{
					{
						Type: osvschema.Range_GIT,
						Repo: "https://osv-test/repo/url",
						Events: []*osvschema.Event{
							{Introduced: "eefe8ec3f1f90d0e684890e810f3f21e8500a4cd"},
							{Fixed: "8d8242f545e9cec3e6d0d2e3f5bde8be1c659735"},
							{Introduced: "febfac1940086bc1f6d3dc33fda0a1d1ba336209"},
							{Fixed: "b9b3fd4732695b83c3068b7b6a14bb372ec31f98"},
						},
					},
				},
				Versions: []string{"branch-v0.1.1", "branch_1_cherrypick_regress", "v0.1.1"},
			},
		},
	}

	var errConstruct error
	expectedVuln.DatabaseSpecific, errConstruct = structpb.NewStruct(map[string]any{"specific": 1337.0})
	if errConstruct != nil {
		t.Fatalf("Failed to construct expected database_specific: %v", errConstruct)
	}

	opts := []cmp.Option{
		protocmp.Transform(),
		protocmp.IgnoreFields(&osvschema.Vulnerability{}, "modified"),
	}

	if diff := cmp.Diff(expectedVuln, enriched, opts...); diff != "" {
		t.Errorf("Vulnerability mismatch (-want +got):\n%s", diff)
	}

	// Verify that the modified date was pushed forward
	existingModified := time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)
	if !enriched.GetModified().AsTime().After(existingModified) {
		t.Errorf("Expected modified date to be after %v, got %v", existingModified, enriched.GetModified().AsTime())
	}
}

func mustNewStruct(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(m)
	if err != nil {
		t.Fatalf("Failed to construct struct: %v", err)
	}

	return s
}

func TestIsSemanticallyDifferent(t *testing.T) {
	cvesMap := func(t *testing.T, cveID string) *structpb.Struct {
		t.Helper()
		return mustNewStruct(t, map[string]any{
			"cves_map": map[string]any{"cves": []any{map[string]any{"id": cveID}}},
		})
	}
	baseVuln := func(t *testing.T) *osvschema.Vulnerability {
		t.Helper()
		return &osvschema.Vulnerability{
			Id:            "USN-0000-1",
			SchemaVersion: "1.7.0",
			Summary:       "summary",
			Published:     timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
			Modified:      timestamppb.New(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)),
			Upstream:      []string{"CVE-2026-0001"},
			Affected: []*osvschema.Affected{
				{
					Package: &osvschema.Package{
						Ecosystem: "Ubuntu:22.04:LTS",
						Name:      "linux",
						Purl:      "pkg:deb/ubuntu/linux?arch=source&distro=jammy",
					},
					Versions:         []string{"1.0", "2.0"},
					DatabaseSpecific: cvesMap(t, "CVE-2026-0001"),
				},
			},
		}
	}

	tests := []struct {
		name   string
		mutate func(t *testing.T, v *osvschema.Vulnerability)
		want   bool
	}{
		{
			name:   "identical",
			mutate: func(*testing.T, *osvschema.Vulnerability) {},
			want:   false,
		},
		{
			name: "only ignored fields differ",
			mutate: func(_ *testing.T, v *osvschema.Vulnerability) {
				v.Modified = timestamppb.New(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
				v.Published = nil
				v.SchemaVersion = "1.0.0"
			},
			want: false,
		},
		{
			name: "empty and unset lists are equal",
			mutate: func(_ *testing.T, v *osvschema.Vulnerability) {
				v.Aliases = []string{}
			},
			want: false,
		},
		{
			name: "summary differs",
			mutate: func(_ *testing.T, v *osvschema.Vulnerability) {
				v.Summary = "other summary"
			},
			want: true,
		},
		{
			name: "purl differs",
			mutate: func(_ *testing.T, v *osvschema.Vulnerability) {
				v.Affected[0].Package.Purl = "pkg:deb/ubuntu/linux@1.0?arch=source&distro=jammy"
			},
			want: true,
		},
		{
			name: "versions order differs",
			mutate: func(_ *testing.T, v *osvschema.Vulnerability) {
				v.Affected[0].Versions = []string{"2.0", "1.0"}
			},
			want: true,
		},
		{
			name: "nested database_specific differs",
			mutate: func(t *testing.T, v *osvschema.Vulnerability) {
				t.Helper()
				v.Affected[0].DatabaseSpecific = cvesMap(t, "CVE-2026-9999")
			},
			want: true,
		},
		{
			name: "withdrawn added",
			mutate: func(_ *testing.T, v *osvschema.Vulnerability) {
				v.Withdrawn = timestamppb.New(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vuln1 := baseVuln(t)
			vuln2 := baseVuln(t)
			tc.mutate(t, vuln2)

			e := &Engine{}
			if got := e.isSemanticallyDifferent(vuln1, vuln2); got != tc.want {
				t.Errorf("isSemanticallyDifferent() = %v, want %v", got, tc.want)
			}
			if got := e.isSemanticallyDifferent(vuln2, vuln1); got != tc.want {
				t.Errorf("isSemanticallyDifferent() with swapped args = %v, want %v", got, tc.want)
			}

			// The comparison must not modify either input.
			wantVuln2 := baseVuln(t)
			tc.mutate(t, wantVuln2)
			if !proto.Equal(vuln1, baseVuln(t)) || !proto.Equal(vuln2, wantVuln2) {
				t.Errorf("isSemanticallyDifferent() modified its inputs")
			}
		})
	}
}

func TestHandleUpdate_RejectsInvalidIDAndPrefix(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name string
		vuln *osvschema.Vulnerability
	}{
		{
			name: "nil vuln",
			vuln: nil,
		},
		{
			name: "path traversal ID",
			vuln: &osvschema.Vulnerability{Id: "MAL-../../etc/passwd"},
		},
		{
			name: "disallowed source prefix",
			vuln: &osvschema.Vulnerability{Id: "PYSEC-2026-1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockVulnStore := &mockVulnerabilityStore{}
			engine := &Engine{
				Stores: Stores{
					SourceRepo: mockSourceRepoStore{
						repo: &models.SourceRepository{
							Name:       "malicious-packages",
							IDPrefixes: []string{"MAL-"},
						},
					},
					Vulnerability: mockVulnStore,
				},
			}

			err := engine.handleUpdate(ctx, Task{
				Type:         TaskUpdate,
				SourceID:     "malicious-packages",
				PathInSource: "osv/MAL-2026-1.json",
				Vuln:         tt.vuln,
			})
			if !errors.Is(err, models.ErrInvalidArgument) {
				t.Fatalf("handleUpdate() error = %v, want wrapping models.ErrInvalidArgument", err)
			}
			if !isNonRetryableTaskError(err) {
				t.Errorf("isNonRetryableTaskError(%v) = false, want true", err)
			}
			if mockVulnStore.written != nil {
				t.Errorf("expected no write on rejected update, got %+v", mockVulnStore.written)
			}
		})
	}
}

func TestHandleDelete_RejectsCrossSourceAndInvalidPath(t *testing.T) {
	ctx := context.Background()

	t.Run("cross-source delete with matching relative path is skipped", func(t *testing.T) {
		mockVulnStore := &mockVulnerabilityStore{
			existing: &osvschema.Vulnerability{
				Id:       "PYSEC-2026-10",
				Modified: timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
			},
			existingRef: &models.VulnSourceRef{
				ID:     "PYSEC-2026-10",
				Source: "python",
				Path:   "vulns/PYSEC-2026-10.yaml",
			},
		}
		engine := &Engine{
			Stores: Stores{
				Vulnerability: mockVulnStore,
			},
		}

		err := engine.handleDelete(ctx, Task{
			Type:         TaskDelete,
			SourceID:     "r",
			PathInSource: "vulns/PYSEC-2026-10.yaml",
		})
		if err != nil {
			t.Fatalf("handleDelete() unexpected error: %v", err)
		}
		if mockVulnStore.written != nil {
			t.Fatalf("expected cross-source delete not to write withdrawn record, got %+v", mockVulnStore.written)
		}
	})

	t.Run("same-source matching path withdraws record", func(t *testing.T) {
		mockVulnStore := &mockVulnerabilityStore{
			existing: &osvschema.Vulnerability{
				Id:       "PYSEC-2026-10",
				Modified: timestamppb.New(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
			},
			existingRef: &models.VulnSourceRef{
				ID:     "PYSEC-2026-10",
				Source: "python",
				Path:   "vulns/PYSEC-2026-10.yaml",
			},
		}
		engine := &Engine{
			Stores: Stores{
				Vulnerability: mockVulnStore,
			},
		}

		err := engine.handleDelete(ctx, Task{
			Type:         TaskDelete,
			SourceID:     "python",
			PathInSource: "vulns/PYSEC-2026-10.yaml",
		})
		if err != nil {
			t.Fatalf("handleDelete() unexpected error: %v", err)
		}
		if mockVulnStore.written == nil || mockVulnStore.written.Enriched.GetWithdrawn() == nil {
			t.Fatalf("expected same-source delete to write withdrawn record, got %+v", mockVulnStore.written)
		}
	})

	t.Run("invalid ID derived from path returns ErrInvalidArgument", func(t *testing.T) {
		mockVulnStore := &mockVulnerabilityStore{}
		engine := &Engine{
			Stores: Stores{
				Vulnerability: mockVulnStore,
			},
		}

		err := engine.handleDelete(ctx, Task{
			Type:         TaskDelete,
			SourceID:     "python",
			PathInSource: "vulns/bad name.yaml",
		})
		if !errors.Is(err, models.ErrInvalidArgument) {
			t.Fatalf("handleDelete() error = %v, want wrapping models.ErrInvalidArgument", err)
		}
	})
}

func TestIsNonRetryableTaskError(t *testing.T) {
	if !isNonRetryableTaskError(models.ErrSourceMismatch) {
		t.Errorf("expected ErrSourceMismatch to be non-retryable")
	}
	if !isNonRetryableTaskError(models.ErrInvalidArgument) {
		t.Errorf("expected ErrInvalidArgument to be non-retryable")
	}
	if isNonRetryableTaskError(errors.New("transient network timeout")) {
		t.Errorf("expected transient error to be retryable")
	}
}
