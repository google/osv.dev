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
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/osv.dev/go/internal/metrics"
	"github.com/google/osv.dev/go/internal/models"
	"github.com/google/osv.dev/go/testutils"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type mockSourceRepoStore struct {
	models.SourceRepositoryStore

	repos []*models.SourceRepository
}

func (m *mockSourceRepoStore) All(_ context.Context) iter.Seq2[*models.SourceRepository, error] {
	return func(yield func(*models.SourceRepository, error) bool) {
		for _, r := range m.repos {
			if !yield(r, nil) {
				return
			}
		}
	}
}

type mockJobDataStore struct {
	data map[string]any
}

func (m *mockJobDataStore) Get(_ context.Context, key string, dst any) error {
	val, ok := m.data[key]
	if !ok {
		return models.ErrNotFound
	}
	switch d := dst.(type) {
	case *[]string:
		*d = val.([]string)
	case *models.ReconcilerSummary:
		*d = val.(models.ReconcilerSummary)
	case *models.DeleterSummary:
		*d = val.(models.DeleterSummary)
	}

	return nil
}

func (m *mockJobDataStore) Set(_ context.Context, key string, val any) error {
	m.data[key] = val

	return nil
}

type mockImportFindingsStore struct {
	models.ImportFindingsStore

	findings []*models.ImportFinding
}

func (m *mockImportFindingsStore) ListAll(_ context.Context) ([]*models.ImportFinding, error) {
	return m.findings, nil
}

func TestCollectMetrics(t *testing.T) {
	ctx := context.Background()
	gcsMock := testutils.NewMockStorage()

	lastUpdated := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	sourceRepoStore := &mockSourceRepoStore{
		repos: []*models.SourceRepository{
			{
				Name:       "ghsa",
				Type:       models.SourceRepositoryTypeBucket,
				IDPrefixes: []string{"GHSA-"},
				Bucket: &models.SourceRepoBucket{
					Name:        "ghsa-bucket",
					LastUpdated: &lastUpdated,
				},
			},
			{
				Name:       "pypa",
				Type:       models.SourceRepositoryTypeGit,
				IDPrefixes: []string{"PYSEC-"},
				Git: &models.SourceRepoGit{
					URL: "https://github.com/pypa/advisory-database",
				},
			},
			{
				Name:       "curl",
				Type:       models.SourceRepositoryTypeREST,
				IDPrefixes: []string{"CURL-"},
				REST: &models.SourceRepoREST{
					URL:         "https://curl.se/docs/vuln.json",
					LastUpdated: &lastUpdated,
				},
			},
			{
				Name:       "android",
				Type:       models.SourceRepositoryTypeBucket,
				IDPrefixes: []string{"A-", "ASB-A", "PUB-A"},
			},
			{
				Name:       "uvi",
				Type:       models.SourceRepositoryTypeGit,
				Archived:   true,
				IDPrefixes: []string{"GSD-"},
			},
		},
	}

	jobDataStore := &mockJobDataStore{
		data: map[string]any{
			models.JobDataRecordCheckerInvalidRecords: []string{"GHSA-1111", "GHSA-2222", "ASB-A-153358911"},
			models.JobDataReconcilerSummary: models.ReconcilerSummary{
				UpToDateCount: 100,
				MissingCount:  5,
				OutdatedCount: 3,
			},
			models.JobDataDeleterSummary: models.DeleterSummary{
				RefusedBySource: map[string]int64{"ghsa": 42},
			},
		},
	}

	importFindingsStore := &mockImportFindingsStore{
		findings: []*models.ImportFinding{
			{
				BugID:    "GHSA-1111",
				Source:   "ghsa",
				Findings: []models.ImportFindings{models.ImportFindingsInvalidRange, models.ImportFindingsInvalidAliases},
			},
			{
				BugID:    "ASB-A-153358911",
				Findings: []models.ImportFindings{models.ImportFindingsInvalidPackage},
			},
		},
	}

	_ = gcsMock.WriteObject(ctx, "all.zip", []byte("zip-bytes-12345"), nil)
	_ = gcsMock.WriteObject(ctx, "modified_id.csv", []byte("2026-10-15T06:00:00Z,PyPI/PYSEC-2026-1\n2026-10-15T00:00:00Z,PyPI/GHSA-1111\n2026-10-15T00:00:00Z,npm/GHSA-1111\n2026-10-14T12:00:00Z,PyPI/GHSA-2222\n2022-01-01T00:00:00Z,Linux/GSD-2022-1\n"), nil)
	_ = gcsMock.WriteObject(ctx, "ecosystems.txt", []byte("PyPI\n"), nil)
	_ = gcsMock.WriteObject(ctx, "PyPI/all.zip", []byte("pypi-zip"), nil)
	_ = gcsMock.WriteObject(ctx, "PyPI/modified_id.csv", []byte("2026-10-15T00:00:00Z,GHSA-1111\n2026-10-15T00:00:00Z,GHSA-2222\n"), nil)

	cveConversionMock := testutils.NewMockStorage()
	_ = cveConversionMock.WriteObject(ctx, "metadata/cve5/outcomes/conversion-summary.json", []byte(`{
		"converter": "cve5",
		"outcome_counts": {"Successful": 120, "NoRepos": 30},
		"version_sources": {"AFFECTED_FIELD": 95, "REFERENCES": 25},
		"reference_types": {"FIX": 110, "ADVISORY": 80},
		"resolved_ranges": 140,
		"unresolved_ranges": 35,
		"cna_scorecards": [
			{"cna": "github_m", "total_cves": 100, "outcomes": {"Successful": 90, "NoRepos": 10}}
		]
	}`), nil)
	_ = cveConversionMock.WriteObject(ctx, "metadata/nvd/outcomes/nvd-conversion-outcomes-all-2026-10-15T12:00.csv", []byte("CVEID,Outcome\nCVE-2026-0001,Successful\nCVE-2026-0002,NoCommitRanges\nCVE-2026-0003,Successful\n"), nil)

	collector := NewCollector(Stores{
		SourceRepo:          sourceRepoStore,
		JobData:             jobDataStore,
		ImportFindings:      importFindingsStore,
		VulnBucket:          gcsMock,
		CVEConversionBucket: cveConversionMock,
	})

	collector.CollectMetrics(ctx)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	w := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(w, req)
	body, err := io.ReadAll(w.Result().Body)
	if err != nil {
		t.Fatalf("Failed to read /metrics body: %v", err)
	}
	metricsText := string(body)

	wantMetrics := []string{
		`osv_importer_last_new_record_timestamp_seconds{source="ghsa"} 1.7920224e+09`,
		`osv_importer_last_new_record_timestamp_seconds{source="pypa"} 1.792044e+09`,
		`osv_importer_last_new_record_timestamp_seconds{source="curl"} 1.7920656e+09`,
		`osv_recordchecker_drift{type="gcs_missing_or_stale"} 3`,
		`osv_recordchecker_invalid_records{source="ghsa"} 2`,
		`osv_recordchecker_invalid_records{source="android"} 1`,
		`osv_reconciler_records_reconciled{status="missing"} 5`,
		`osv_deleter_refused_deletions{source="ghsa"} 42`,
		`osv_data_quality_findings{rule_code="RNG:001",severity="error",source="ghsa"} 1`,
		`osv_data_quality_findings{rule_code="PKG:001",severity="error",source="android"} 1`,
		`osv_dataset_total_vulnerabilities{ecosystem="all"} 4`,
		`osv_dataset_total_vulnerabilities{ecosystem="PyPI"} 2`,
		`osv_export_zip_size_bytes{ecosystem="all"} 15`,
		`osv_cve_conversion_outcomes{converter="cve5",outcome="Successful"} 120`,
		`osv_cve_conversion_outcomes{converter="nvd",outcome="Successful"} 2`,
		`osv_cve_conversion_outcomes{converter="nvd",outcome="NoCommitRanges"} 1`,
		`osv_cve_range_sources{converter="cve5",source="AFFECTED_FIELD"} 95`,
		`osv_cve_reference_types{converter="cve5",ref_type="FIX"} 110`,
		`osv_cve_resolved_ranges{converter="cve5",status="resolved"} 140`,
		`osv_cve_cna_outcomes{cna="github_m",outcome="Successful"} 90`,
	}
	for _, want := range wantMetrics {
		if !strings.Contains(metricsText, want) {
			t.Errorf("Expected /metrics output to contain %q, got:\n%s", want, metricsText)
		}
	}
	if strings.Contains(metricsText, `osv_importer_last_new_record_timestamp_seconds{source="uvi"}`) {
		t.Errorf("Expected archived source uvi to be excluded from importer staleness metric, got:\n%s", metricsText)
	}

	// Verify stale outcome series are cleared when a subsequent run omits a previous outcome.
	_ = cveConversionMock.WriteObject(ctx, "metadata/cve5/outcomes/conversion-summary.json", []byte(`{
		"converter": "cve5",
		"outcome_counts": {"Successful": 150},
		"version_sources": {"AFFECTED_FIELD": 150},
		"reference_types": {"FIX": 150},
		"resolved_ranges": 160,
		"unresolved_ranges": 0
	}`), nil)
	collector.CollectMetrics(ctx)

	w2 := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(w2, req)
	updatedBody, err := io.ReadAll(w2.Result().Body)
	if err != nil {
		t.Fatalf("Failed to read updated /metrics body: %v", err)
	}
	updatedText := string(updatedBody)
	if strings.Contains(updatedText, `osv_cve_conversion_outcomes{converter="cve5",outcome="NoRepos"}`) {
		t.Errorf("Expected stale cve5 NoRepos outcome series to be cleared, got:\n%s", updatedText)
	}
}

func TestCollectCVEConversionMetrics_SkipsWhenUnconfigured(t *testing.T) {
	// Ensure environments without OSV_CVE_CONVERSION_BUCKET (e.g. private) safely skip collection.
	metrics.CVEConversionOutcomesTotal.Reset()
	collector := NewCollector(Stores{})
	collector.collectCVEConversionMetrics(t.Context())

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	w := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(w, req)
	body, err := io.ReadAll(w.Result().Body)
	if err != nil {
		t.Fatalf("Failed to read /metrics body: %v", err)
	}
	if strings.Contains(string(body), "osv_cve_conversion_outcomes{") {
		t.Errorf("Expected no osv_cve_conversion_outcomes metrics when CVEConversionBucket is nil, got:\n%s", string(body))
	}
}
