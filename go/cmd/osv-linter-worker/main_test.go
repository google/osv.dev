package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/osv.dev/go/internal/linter"
	internalmodels "github.com/google/osv.dev/go/internal/models"
)

type fakeImportFindingsStore struct {
	internalmodels.UnimplementedImportFindingsStore

	mu          sync.Mutex
	existing    map[string]*internalmodels.ImportFinding
	existingGCS map[string]uint32
	uploadedGCS map[string][]byte
	deletedGCS  []string
}

func newFakeImportFindingsStore(initial map[string]*internalmodels.ImportFinding) *fakeImportFindingsStore {
	cloned := make(map[string]*internalmodels.ImportFinding, len(initial))
	maps.Copy(cloned, initial)

	return &fakeImportFindingsStore{
		existing:    cloned,
		uploadedGCS: make(map[string][]byte),
	}
}

func (s *fakeImportFindingsStore) ListIDs(_ context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Collect(maps.Keys(s.existing)), nil
}

func (s *fakeImportFindingsStore) GetMulti(_ context.Context, bugIDs []string) ([]*internalmodels.ImportFinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]*internalmodels.ImportFinding, len(bugIDs))
	for i, id := range bugIDs {
		out[i] = s.existing[id]
	}

	return out, nil
}

func (s *fakeImportFindingsStore) PutMulti(_ context.Context, findings []*internalmodels.ImportFinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, f := range findings {
		if f != nil {
			cp := *f
			cp.Findings = slices.Clone(f.Findings)
			s.existing[f.BugID] = &cp
		}
	}

	return nil
}

func (s *fakeImportFindingsStore) DeleteMulti(_ context.Context, bugIDs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, id := range bugIDs {
		delete(s.existing, id)
	}

	return nil
}

func (s *fakeImportFindingsStore) ListResultSources(_ context.Context) (map[string]uint32, error) {
	return s.existingGCS, nil
}

func (s *fakeImportFindingsStore) UploadResult(_ context.Context, source string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.uploadedGCS[source] = slices.Clone(data)

	return nil
}

func (s *fakeImportFindingsStore) DeleteResult(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.deletedGCS = append(s.deletedGCS, name)

	return nil
}

func TestProcessLinterResult_HybridSuppressions(t *testing.T) {
	t.Parallel()

	oldFirstSeen := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	store := newFakeImportFindingsStore(map[string]*internalmodels.ImportFinding{
		// Previously stored before suppressions existed; should be deleted from Datastore now.
		"CGA-ONLY-ZERO": {
			BugID:     "CGA-ONLY-ZERO",
			Source:    "chainguard",
			Findings:  []internalmodels.ImportFindings{internalmodels.ImportFindingsInvalidRange},
			FirstSeen: oldFirstSeen,
		},
		// Mixed record previously had InvalidJSON + InvalidRange; should update to InvalidJSON only and keep FirstSeen.
		"CGA-MIXED": {
			BugID:     "CGA-MIXED",
			Source:    "chainguard",
			Findings:  []internalmodels.ImportFindings{internalmodels.ImportFindingsInvalidJSON, internalmodels.ImportFindingsInvalidRange},
			FirstSeen: oldFirstSeen,
		},
		// Previously attributed to shorter prefix "generic-asb" with identical findings;
		// should update Source to longest-prefix match "android" while preserving FirstSeen.
		"ASB-A-2026-01": {
			BugID:     "ASB-A-2026-01",
			Source:    "generic-asb",
			Findings:  []internalmodels.ImportFindings{internalmodels.ImportFindingsInvalidRecord},
			FirstSeen: oldFirstSeen,
		},
	})

	prefixToSource := map[string]string{
		"CGA-":      "chainguard",
		"GHSA-":     "ghsa",
		"ASB-":      "generic-asb",
		"ASB-A-":    "android",
		"SUSE-":     "suse",
		"openSUSE-": "suse",
	}

	linterJSON := `{
		"tmp/CGA-ONLY-ZERO.json": [
			{"Code": "RNG:002", "Message": "overlapping event: \"0\""}
		],
		"tmp/CGA-MIXED.json": [
			{"Code": "RNG:002", "Message": "overlapping event: \"0\""},
			{"Code": "SCH:001", "Message": "Record does not conform to schema"}
		],
		"tmp/CGA-REAL-OVERLAP.json": [
			{"Code": "RNG:002", "Message": "overlapping event: \"1.2.3\""}
		],
		"tmp/GHSA-ZERO-OVERLAP.json": [
			{"Code": "RNG:002", "Message": "overlapping event: \"0\""}
		],
		"tmp/ASB-A-2026-01.json": [
			{"Code": "REC:001", "Message": "Invalid Affected"}
		],
		"tmp/SUSE-SU-2024:0001-1.json": [
			{"Code": "REC:003", "Message": "Invalid Upstream: upstream should not contain related IDs"}
		],
		"tmp/openSUSE-SU-2024:0002-1.json": [
			{"Code": "REC:003", "Message": "Invalid Upstream: upstream should not contain related IDs"},
			{"Code": "REC:003", "Message": "Invalid Upstream: upstream should not contain itself"}
		]
	}`

	results, err := decodeLinterOutput(strings.NewReader(linterJSON))
	if err != nil {
		t.Fatalf("decodeLinterOutput failed: %v", err)
	}

	err = processLinterResult(t.Context(), store, results, prefixToSource, linter.DefaultRegistry(), false)
	if err != nil {
		t.Fatalf("processLinterResult failed: %v", err)
	}

	// 1. Fully suppressed Chainguard and SUSE records must not exist in Datastore.
	if _, exists := store.existing["CGA-ONLY-ZERO"]; exists {
		t.Error("expected CGA-ONLY-ZERO to be deleted from Datastore ImportFindings")
	}
	if _, exists := store.existing["SUSE-SU-2024:0001-1"]; exists {
		t.Error("expected SUSE-SU-2024:0001-1 to be excluded from Datastore ImportFindings")
	}
	if opensuseRec, ok := store.existing["openSUSE-SU-2024:0002-1"]; !ok || !slices.Equal(opensuseRec.Findings, []internalmodels.ImportFindings{internalmodels.ImportFindingsInvalidUpstream}) {
		t.Errorf("expected openSUSE-SU-2024:0002-1 to keep non-suppressed REC:003 finding in Datastore, got %+v", opensuseRec)
	}

	// 2. Mixed Chainguard record keeps only InvalidJSON in Datastore while preserving FirstSeen.
	mixed, ok := store.existing["CGA-MIXED"]
	if !ok {
		t.Fatal("expected CGA-MIXED to remain in Datastore ImportFindings")
	}
	if !slices.Equal(mixed.Findings, []internalmodels.ImportFindings{internalmodels.ImportFindingsInvalidJSON}) {
		t.Errorf("CGA-MIXED findings = %v, want [ImportFindingsInvalidJSON]", mixed.Findings)
	}
	if !mixed.FirstSeen.Equal(oldFirstSeen) {
		t.Errorf("CGA-MIXED FirstSeen = %v, want %v", mixed.FirstSeen, oldFirstSeen)
	}

	// 3. Non-zero overlap on Chainguard and zero overlap on GHSA remain active in Datastore.
	if realOverlap, ok := store.existing["CGA-REAL-OVERLAP"]; !ok || !slices.Equal(realOverlap.Findings, []internalmodels.ImportFindings{internalmodels.ImportFindingsInvalidRange}) {
		t.Errorf("expected CGA-REAL-OVERLAP active InvalidRange in Datastore, got %+v", realOverlap)
	}
	if ghsaOverlap, ok := store.existing["GHSA-ZERO-OVERLAP"]; !ok || !slices.Equal(ghsaOverlap.Findings, []internalmodels.ImportFindings{internalmodels.ImportFindingsInvalidRange}) {
		t.Errorf("expected GHSA-ZERO-OVERLAP active InvalidRange in Datastore, got %+v", ghsaOverlap)
	}
	if androidRec, ok := store.existing["ASB-A-2026-01"]; !ok || androidRec.Source != "android" || !androidRec.FirstSeen.Equal(oldFirstSeen) {
		t.Errorf("expected longest-prefix match ASB-A-2026-01 to update Source -> android while preserving FirstSeen %v, got %+v", oldFirstSeen, androidRec)
	}

	// 4. GCS chainguard/result.json still retains suppressed findings tagged with Suppressed=true and SuppressedReason.
	var cgaGCS map[string][]map[string]any
	if err := json.Unmarshal(store.uploadedGCS["chainguard"], &cgaGCS); err != nil {
		t.Fatalf("failed unmarshaling uploaded chainguard GCS JSON: %v", err)
	}
	onlyZeroGCS := cgaGCS["tmp/CGA-ONLY-ZERO.json"]
	if len(onlyZeroGCS) != 1 || onlyZeroGCS[0]["Suppressed"] != true || onlyZeroGCS[0]["SuppressedReason"] == "" {
		t.Errorf("expected tmp/CGA-ONLY-ZERO.json in GCS with Suppressed=true and reason, got %+v", onlyZeroGCS)
	}
	mixedGCS := cgaGCS["tmp/CGA-MIXED.json"]
	if len(mixedGCS) != 2 || mixedGCS[0]["Suppressed"] != true || mixedGCS[1]["Suppressed"] != nil {
		t.Errorf("unexpected tmp/CGA-MIXED.json suppression tags in GCS: %+v", mixedGCS)
	}
	realGCS := cgaGCS["tmp/CGA-REAL-OVERLAP.json"]
	if len(realGCS) != 1 || realGCS[0]["Suppressed"] != nil {
		t.Errorf("expected tmp/CGA-REAL-OVERLAP.json not to be tagged Suppressed, got %+v", realGCS)
	}
}

func TestResolveConfig(t *testing.T) {
	tests := []struct {
		name                 string
		env                  map[string]string
		projectOverride      string
		datastoreDBOverride  string
		vulnBucketOverride   string
		linterBucketOverride string
		want                 workerConfig
	}{
		{
			name: "defaults when unset",
			want: workerConfig{
				gcpProject:         "oss-vdb-test",
				datastoreDB:        "",
				vulnBucket:         "osv-test-vulnerabilities",
				linterExportBucket: "osv-test-public-import-logs",
			},
		},
		{
			name: "environment variables override defaults",
			env: map[string]string{
				"GOOGLE_CLOUD_PROJECT":       "oss-vdb",
				"DATASTORE_DATABASE_ID":      "custom-db",
				"OSV_VULNERABILITIES_BUCKET": "osv-vulnerabilities",
				"OSV_LINTER_BUCKET":          "osv-public-import-logs",
			},
			want: workerConfig{
				gcpProject:         "oss-vdb",
				datastoreDB:        "custom-db",
				vulnBucket:         "osv-vulnerabilities",
				linterExportBucket: "osv-public-import-logs",
			},
		},
		{
			name: "legacy GCP_PROJECT fallback when GOOGLE_CLOUD_PROJECT unset",
			env: map[string]string{
				"GCP_PROJECT": "legacy-project",
			},
			want: workerConfig{
				gcpProject:         "legacy-project",
				datastoreDB:        "",
				vulnBucket:         "osv-test-vulnerabilities",
				linterExportBucket: "osv-test-public-import-logs",
			},
		},
		{
			name: "GOOGLE_CLOUD_PROJECT takes precedence over GCP_PROJECT",
			env: map[string]string{
				"GOOGLE_CLOUD_PROJECT": "primary-project",
				"GCP_PROJECT":          "legacy-project",
			},
			want: workerConfig{
				gcpProject:         "primary-project",
				datastoreDB:        "",
				vulnBucket:         "osv-test-vulnerabilities",
				linterExportBucket: "osv-test-public-import-logs",
			},
		},
		{
			name: "flags override environment variables",
			env: map[string]string{
				"GOOGLE_CLOUD_PROJECT":       "env-project",
				"DATASTORE_DATABASE_ID":      "env-db",
				"OSV_VULNERABILITIES_BUCKET": "env-vuln-bucket",
				"OSV_LINTER_BUCKET":          "env-linter-bucket",
			},
			projectOverride:      "flag-project",
			datastoreDBOverride:  "flag-db",
			vulnBucketOverride:   "flag-vuln-bucket",
			linterBucketOverride: "flag-linter-bucket",
			want: workerConfig{
				gcpProject:         "flag-project",
				datastoreDB:        "flag-db",
				vulnBucket:         "flag-vuln-bucket",
				linterExportBucket: "flag-linter-bucket",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GOOGLE_CLOUD_PROJECT", "")
			t.Setenv("GCP_PROJECT", "")
			t.Setenv("DATASTORE_DATABASE_ID", "")
			t.Setenv("OSV_VULNERABILITIES_BUCKET", "")
			t.Setenv("OSV_LINTER_BUCKET", "")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}

			got := resolveConfig(tc.projectOverride, tc.datastoreDBOverride, tc.vulnBucketOverride, tc.linterBucketOverride)
			if got != tc.want {
				t.Errorf("resolveConfig() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestUnzip(t *testing.T) {
	tmp := t.TempDir()
	writeZip := func(name string, entries map[string]string) string {
		p := filepath.Join(tmp, name)
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		for k, v := range entries {
			if w, err := zw.Create(k); err != nil {
				t.Fatal(err)
			} else if _, err := w.Write([]byte(v)); err != nil {
				t.Fatal(err)
			}
		}
		if err := errors.Join(zw.Close(), f.Close()); err != nil {
			t.Fatal(err)
		}

		return p
	}

	want := map[string]string{"./": "", "empty-dir/": ""}
	for i := range 16 {
		want[fmt.Sprintf("eco%d/VULN-%02d.json", i%2, i)] = fmt.Sprintf(`{"id":"VULN-%02d"}`, i)
	}
	dest := filepath.Join(tmp, "out")
	if err := unzip(t.Context(), writeZip("all.zip", want), dest); err != nil {
		t.Fatalf("unzip() error: %v", err)
	}
	for name, content := range want {
		p := filepath.Join(dest, name)
		if strings.HasSuffix(name, "/") {
			if info, err := os.Stat(p); err != nil || !info.IsDir() {
				t.Fatalf("expected dir %q (err=%v)", name, err)
			}

			continue
		}
		if got, err := os.ReadFile(p); err != nil || string(got) != content {
			t.Fatalf("extracted %q = %q (err=%v), want %q", name, string(got), err, content)
		}
	}
	for _, bad := range []string{"../escaped.json", "/abs.json"} {
		if err := unzip(t.Context(), writeZip("bad.zip", map[string]string{bad: "x"}), filepath.Join(tmp, "badout")); err == nil {
			t.Fatalf("unzip(%q) succeeded, want error", bad)
		}
	}
	if _, err := os.Stat(filepath.Join(tmp, "escaped.json")); !os.IsNotExist(err) {
		t.Fatal("traversal zip created escaped file")
	}
}

func TestUploadRecordToStore_SkipUnchangedCRC32C(t *testing.T) {
	unchanged := []linterFinding{{Code: "SCH:001", Message: "same"}}
	unchangedBytes, err := json.MarshalIndent(map[string][]linterFinding{"tmp/UNCHANGED-1.json": unchanged}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	stalePath := filepath.Join(linterResultDir, "stale", "result.json")
	store := newFakeImportFindingsStore(nil)
	store.existingGCS = map[string]uint32{
		filepath.Join(linterResultDir, "unchanged", "result.json"): crc32.Checksum(unchangedBytes, castagnoliTable),
		filepath.Join(linterResultDir, "changed", "result.json"):   12345,
		stalePath: 99999,
	}
	results := map[string][]linterFinding{
		"tmp/UNCHANGED-1.json": unchanged,
		"tmp/CHANGED-1.json":   {{Code: "REC:001", Message: "updated"}},
	}
	prefixes := sortPrefixesLongestFirst(map[string]string{"UNCHANGED-": "unchanged", "CHANGED-": "changed"})

	if err := uploadRecordToStore(t.Context(), store, results, prefixes, false); err != nil {
		t.Fatalf("uploadRecordToStore() error: %v", err)
	}
	if _, ok := store.uploadedGCS["unchanged"]; ok {
		t.Error("expected unchanged source to be skipped")
	}
	if _, ok := store.uploadedGCS["changed"]; !ok {
		t.Error("expected changed source to be uploaded")
	}
	if !slices.Equal(store.deletedGCS, []string{stalePath}) {
		t.Errorf("deletedGCS = %v, want [%s]", store.deletedGCS, stalePath)
	}
}

func TestRunAndDecodeLinter(t *testing.T) {
	if got, err := decodeLinterOutput(strings.NewReader(`{}`)); err != nil || len(got) != 0 {
		t.Fatalf("decodeLinterOutput({}) = %v, %v; want empty map, nil", got, err)
	}
	for _, in := range []string{"", "{invalid"} {
		if _, err := decodeLinterOutput(strings.NewReader(in)); err == nil {
			t.Errorf("decodeLinterOutput(%q) succeeded, want error", in)
		}
	}

	tmp := t.TempDir()
	okBin := filepath.Join(tmp, "ok.sh")
	//nolint:gosec // G306: executable test helper script
	if err := os.WriteFile(okBin, []byte("#!/bin/sh\nprintf '{\"tmp/GHSA-1.json\":[{\"Code\":\"REC:001\",\"Message\":\"bad\"}]}'\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	got, err := runLinter(okBin, tmp, 0)
	if err != nil || len(got["tmp/GHSA-1.json"]) != 1 || got["tmp/GHSA-1.json"][0].Code != "REC:001" {
		t.Fatalf("runLinter(exit 1) = %+v, %v", got, err)
	}

	failBin := filepath.Join(tmp, "fail.sh")
	//nolint:gosec // G306: executable test helper script
	if err := os.WriteFile(failBin, []byte("#!/bin/sh\nexit 2\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := runLinter(failBin, tmp, 1); err == nil {
		t.Fatal("runLinter(exit 2, empty stdout) succeeded, want error")
	} else if _, ok := errors.AsType[*exec.ExitError](err); !ok {
		t.Errorf("expected wrapped *exec.ExitError, got %v", err)
	}
}
