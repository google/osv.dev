package importer

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/osv.dev/go/internal/models"
	"github.com/google/osv.dev/go/osv/clients"
	"github.com/google/osv.dev/go/testutils"
	"github.com/klauspost/compress/zstd"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestSendToWorker(t *testing.T) {
	mockPublisher := &testutils.MockPublisher{}
	config := Config{
		Publisher: mockPublisher,
	}
	ctx := context.Background()
	item := WorkItem{
		SourceRepository: "test-repo",
		SourcePath:       "test-path.json",
		IsReimport:       false,
	}
	hash := "some-hash"
	modifiedTime := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)
	rawJSON := []byte(`{"id":"CVE-2023-1234","modified":"2023-01-01T00:00:00Z"}`)

	err := sendToWorker(ctx, config, item, hash, modifiedTime, rawJSON)
	if err != nil {
		t.Errorf("Expected no error, got %v", err)
	}

	if len(mockPublisher.Messages) != 1 {
		t.Fatalf("Expected 1 message published, got %d", len(mockPublisher.Messages))
	}

	msg := mockPublisher.Messages[0]
	if msg.Attributes["type"] != "update" {
		t.Errorf("Expected type=update, got %s", msg.Attributes["type"])
	}
	if msg.Attributes["source"] != "test-repo" {
		t.Errorf("Expected source=test-repo, got %s", msg.Attributes["source"])
	}
	if msg.Attributes["path"] != "test-path.json" {
		t.Errorf("Expected path=test-path.json, got %s", msg.Attributes["path"])
	}
	if msg.Attributes["original_sha256"] != "some-hash" {
		t.Errorf("Expected original_sha256=some-hash, got %s", msg.Attributes["original_sha256"])
	}
	if msg.Attributes["deleted"] != "false" {
		t.Errorf("Expected deleted=false, got %s", msg.Attributes["deleted"])
	}
	if msg.Attributes["req_timestamp"] == "" {
		t.Errorf("Expected req_timestamp to be set")
	}
	if msg.Attributes["src_timestamp"] != "1672531200" {
		t.Errorf("Expected src_timestamp=1672531200, got %s", msg.Attributes["src_timestamp"])
	}
	if msg.Attributes["content_encoding"] != "zstd" {
		t.Errorf("Expected content_encoding=zstd, got %s", msg.Attributes["content_encoding"])
	}
	if msg.Attributes["format"] != "json" {
		t.Errorf("Expected format=json, got %s", msg.Attributes["format"])
	}
	if len(msg.Data) == 0 {
		t.Errorf("Expected vulnerability data to be present")
	}
	var data []byte
	data, err = zstd.DecodeTo(data, msg.Data)
	if err != nil {
		t.Errorf("Failed to decode vulnerability: %v", err)
	}
	var parsedVuln osvschema.Vulnerability
	if err := protojson.Unmarshal(data, &parsedVuln); err != nil {
		t.Errorf("Failed to unmarshal vulnerability: %v", err)
	}
	if parsedVuln.GetId() != "CVE-2023-1234" {
		t.Errorf("Expected vulnerability ID CVE-2023-1234, got %s", parsedVuln.GetId())
	}
	if parsedVuln.GetModified().AsTime() != modifiedTime {
		t.Errorf("Expected vulnerability modified time %v, got %v", modifiedTime, parsedVuln.GetModified().AsTime())
	}
}

func TestSendToWorker_TooBig(t *testing.T) {
	mockPublisher := &testutils.MockPublisher{}
	config := Config{
		Publisher: mockPublisher,
	}
	ctx := context.Background()
	item := WorkItem{
		SourceRepository: "test-repo",
		SourcePath:       "test-path.json",
		IsReimport:       false,
	}
	hash := "big-hash"
	modifiedTime := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)
	// need to make a large amount of uncompressable data
	buf := make([]byte, 20_000_000)
	if _, err := rand.Read(buf); err != nil {
		// apparently impossible - rand.Read says it crashes if it errors
		t.Fatalf("Failed to generate random data: %v", err)
	}
	var sb strings.Builder
	sb.WriteString(`{"id":"CVE-2023-9999","modified":"2023-01-01T00:00:00Z","summary":"`)
	enc := base64.NewEncoder(base64.StdEncoding, &sb)
	if _, err := enc.Write(buf); err != nil {
		t.Fatalf("Failed to encode data: %v", err)
	}
	enc.Close()
	sb.WriteString(`"}`)
	rawJSON := []byte(sb.String())

	err := sendToWorker(ctx, config, item, hash, modifiedTime, rawJSON)
	if err != nil {
		t.Errorf("Expected no error, got %v", err)
	}

	if len(mockPublisher.Messages) != 1 {
		t.Fatalf("Expected 1 message published, got %d", len(mockPublisher.Messages))
	}

	msg := mockPublisher.Messages[0]
	if msg.Attributes["type"] != "update" {
		t.Errorf("Expected type=update, got %s", msg.Attributes["type"])
	}
	if msg.Attributes["source"] != "test-repo" {
		t.Errorf("Expected source=test-repo, got %s", msg.Attributes["source"])
	}
	if msg.Attributes["path"] != "test-path.json" {
		t.Errorf("Expected path=test-path.json, got %s", msg.Attributes["path"])
	}
	if msg.Attributes["original_sha256"] != "big-hash" {
		t.Errorf("Expected original_sha256=big-hash, got %s", msg.Attributes["original_sha256"])
	}
	if msg.Attributes["deleted"] != "false" {
		t.Errorf("Expected deleted=false, got %s", msg.Attributes["deleted"])
	}
	if msg.Attributes["req_timestamp"] == "" {
		t.Errorf("Expected req_timestamp to be set")
	}
	if msg.Attributes["src_timestamp"] != "1672531200" {
		t.Errorf("Expected src_timestamp=1672531200, got %s", msg.Attributes["src_timestamp"])
	}
	if msg.Attributes["content_encoding"] != "" {
		t.Errorf("Expected content_encoding=zstd, got %s", msg.Attributes["content_encoding"])
	}
	if len(msg.Data) != 0 {
		t.Errorf("Expected no vulnerability data, got %d bytes", len(msg.Data))
	}
}

func TestImporterWorker(t *testing.T) {
	mockPublisher := &testutils.MockPublisher{}
	config := Config{
		Publisher: mockPublisher,
		VulnerabilityStore: &mockVulnerabilityStore{
			RawMods: map[string]time.Time{
				"CVE-2023-1237": time.Date(2023, time.January, 5, 0, 0, 0, 0, time.UTC),
			},
		},
	}
	ctx := t.Context()
	ch := make(chan WorkItem, 10)

	// Test 1: JSON format
	ch <- WorkItem{
		Context: ctx,
		SourceRecord: mockSourceRecord{
			DataToRead: []byte(`{"id": "CVE-2023-1234", "modified": "2023-01-01T00:00:00Z"}`),
		},
		Format:                 RecordFormatJSON,
		CompareAgainstDatabase: true,
		SourceRepository:       "repo1",
		SourcePath:             "1.json",
	}

	// Test 2: YAML format
	ch <- WorkItem{
		Context: ctx,
		SourceRecord: mockSourceRecord{
			DataToRead: []byte("id: CVE-2023-1235\nmodified: 2023-01-02T00:00:00Z\n"),
		},
		Format:           RecordFormatYAML,
		SourceRepository: "repo2",
		SourcePath:       "2.yaml",
	}

	// Test 3: KeyPath extraction
	ch <- WorkItem{
		Context: ctx,
		SourceRecord: mockSourceRecord{
			DataToRead: []byte(`{"data": {"id": "CVE-2023-1236", "modified": "2023-01-03T00:00:00Z"}}`),
		},
		Format:           RecordFormatJSON,
		KeyPath:          "data",
		SourceRepository: "repo3",
		SourcePath:       "3.json",
	}

	// Test 4: Skip older record
	ch <- WorkItem{
		Context: ctx,
		SourceRecord: mockSourceRecord{
			DataToRead: []byte(`{"id": "CVE-2023-1237", "modified": "2023-01-04T00:00:00Z"}`),
		},
		Format:                 RecordFormatJSON,
		CompareAgainstDatabase: true,
		SourceRepository:       "repo4",
		SourcePath:             "4.json",
	}
	// Test 5: Skip record equal time
	ch <- WorkItem{
		Context: ctx,
		SourceRecord: mockSourceRecord{
			DataToRead: []byte(`{"id": "CVE-2023-1237", "modified": "2023-01-05T00:00:00Z"}`),
		},
		Format:                 RecordFormatJSON,
		CompareAgainstDatabase: true,
		SourceRepository:       "repo4",
		SourcePath:             "4.json",
	}
	// Test 6: Don't skip newer record
	ch <- WorkItem{
		Context: ctx,
		SourceRecord: mockSourceRecord{
			DataToRead: []byte(`{"id": "CVE-2023-1237", "modified": "2023-01-06T00:00:00Z"}`),
		},
		Format:                 RecordFormatJSON,
		CompareAgainstDatabase: true,
		SourceRepository:       "repo4",
		SourcePath:             "4.json",
	}
	// Test 7: Replace raw NUL bytes and escaped \u0000 (while preserving \\u0000)
	ch <- WorkItem{
		Context: ctx,
		SourceRecord: mockSourceRecord{
			DataToRead: []byte("{\"id\": \"CVE-2023-1238\", \"modified\": \"2023-01-07T00:00:00Z\", \"summary\": \"nul\x00byte\", \"details\": \"esc\\u0000and\\\\u0000\"}"),
		},
		Format:           RecordFormatJSON,
		SourceRepository: "repo5",
		SourcePath:       "5.json",
	}
	close(ch)

	importerWorker(ctx, ch, config)

	// Since Test 4&5 are skipped (modified before last update), we expect 5 messages
	if len(mockPublisher.Messages) != 5 {
		t.Fatalf("Expected 5 messages published, got %d", len(mockPublisher.Messages))
	}

	// Message 1 verification
	if mockPublisher.Messages[0].Attributes["path"] != "1.json" {
		t.Errorf("Expected path 1.json, got %s", mockPublisher.Messages[0].Attributes["path"])
	}

	// Message 2 verification
	if mockPublisher.Messages[1].Attributes["path"] != "2.yaml" {
		t.Errorf("Expected path 2.yaml, got %s", mockPublisher.Messages[1].Attributes["path"])
	}

	// Message 3 verification
	if mockPublisher.Messages[2].Attributes["path"] != "3.json" {
		t.Errorf("Expected path 3.json, got %s", mockPublisher.Messages[2].Attributes["path"])
	}

	// Message 4 verification
	if mockPublisher.Messages[3].Attributes["path"] != "4.json" {
		t.Errorf("Expected path 4.json, got %s", mockPublisher.Messages[3].Attributes["path"])
	}

	// Message 5 verification (NUL byte replaced with U+FFFD)
	var decoded5 []byte
	decoded5, err := zstd.DecodeTo(decoded5, mockPublisher.Messages[4].Data)
	if err != nil {
		t.Fatalf("Failed to decode message 5: %v", err)
	}
	var vuln5 osvschema.Vulnerability
	if err := protojson.Unmarshal(decoded5, &vuln5); err != nil {
		t.Fatalf("Failed to unmarshal message 5: %v", err)
	}
	if vuln5.GetSummary() != "nul\uFFFDbyte" {
		t.Errorf("Expected summary %q, got %q", "nul\uFFFDbyte", vuln5.GetSummary())
	}
	if vuln5.GetDetails() != `esc`+"\uFFFD"+`and\u0000` {
		t.Errorf("Expected details %q, got %q", `esc`+"\uFFFD"+`and\u0000`, vuln5.GetDetails())
	}
}

func TestReconcileWarningsAsInfo(t *testing.T) {
	tests := []struct {
		source string
		want   bool
	}{
		{"minimos", true},
		{"git", false},
		{"cve-osv", false},
		{"random", false},
	}

	for _, tt := range tests {
		t.Run(tt.source, func(t *testing.T) {
			if got := reconcileWarningsAsInfo(tt.source); got != tt.want {
				t.Errorf("reconcileWarningsAsInfo(%q) = %v, want %v", tt.source, got, tt.want)
			}
		})
	}
}

func TestIsReconcileOutdated(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		modified time.Time
		dbMod    time.Time
		want     bool
	}{
		{
			name:     "missed update within 6h of dbMod and past leniency window",
			dbMod:    now.Add(-24 * time.Hour),
			modified: now.Add(-22 * time.Hour),
			want:     true,
		},
		{
			name:     "sub-second precision difference only",
			dbMod:    now.Add(-24 * time.Hour),
			modified: now.Add(-24*time.Hour + 861*time.Millisecond),
			want:     false,
		},
		{
			name:     "recent update still within leniency window",
			dbMod:    now.Add(-48 * time.Hour),
			modified: now.Add(-2 * time.Hour),
			want:     false,
		},
		{
			name:     "upstream older or equal to dbMod",
			dbMod:    now.Add(-24 * time.Hour),
			modified: now.Add(-25 * time.Hour),
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isReconcileOutdated(now, tt.modified, tt.dbMod); got != tt.want {
				t.Errorf("isReconcileOutdated() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestArchivedSourcesSkipped(t *testing.T) {
	ctx := t.Context()

	var archivedRESTHits atomic.Int32
	archivedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		archivedRESTHits.Add(1)
		http.Error(w, "archived endpoint should never be called", http.StatusInternalServerError)
	}))
	defer archivedServer.Close()

	activeBucket := testutils.NewMockStorage()
	_ = activeBucket.WriteObject(ctx, "OSV-ACTIVE-1.json", []byte(`{"id":"OSV-ACTIVE-1","modified":"2026-01-01T00:00:00Z"}`), nil)
	archivedBucket := testutils.NewMockStorage()
	_ = archivedBucket.WriteObject(ctx, "GSD-2026-9999.json", []byte(`{"id":"GSD-2026-9999","modified":"2026-01-01T00:00:00Z"}`), nil)

	provider := &mockCloudStorageStorageProvider{
		buckets: map[string]clients.CloudStorage{
			"active-bucket":   activeBucket,
			"archived-bucket": archivedBucket,
		},
	}

	sourceRepoStore := &mockSourceRepositoryStore{
		repos: []*models.SourceRepository{
			{
				Name:       "archived-git",
				Type:       models.SourceRepositoryTypeGit,
				Archived:   true,
				Extension:  ".json",
				IDPrefixes: []string{"GSD-"},
				// Intentionally shares URL with another branch to also verify RunReconcile skips archived repos before branch conflict checks.
				Git: &models.SourceRepoGit{
					URL:    "https://github.com/example/archived.git",
					Branch: "old-branch",
				},
			},
			{
				Name:       "archived-bucket-src",
				Type:       models.SourceRepositoryTypeBucket,
				Archived:   true,
				Extension:  ".json",
				IDPrefixes: []string{"GSD-"},
				Bucket:     &models.SourceRepoBucket{Name: "archived-bucket"},
			},
			{
				Name:       "archived-rest-src",
				Type:       models.SourceRepositoryTypeREST,
				Archived:   true,
				Extension:  ".json",
				IDPrefixes: []string{"GSD-"},
				REST:       &models.SourceRepoREST{URL: archivedServer.URL},
			},
			{
				Name:       "active-bucket-src",
				Type:       models.SourceRepositoryTypeBucket,
				Archived:   false,
				Extension:  ".json",
				IDPrefixes: []string{"OSV-"},
				Bucket:     &models.SourceRepoBucket{Name: "active-bucket"},
			},
		},
		updates: make(map[string]any),
	}

	vulnStore := &mockVulnerabilityStore{
		Entries: map[string][]*models.VulnSourceRef{
			// Archived bucket has an entry missing from archivedBucket (empty check) that would be withdrawn if not skipped.
			"archived-bucket-src": {
				{ID: "GSD-2021-1", Source: "archived-bucket-src", Path: "GSD-2021-1.json"},
			},
		},
	}

	t.Run("Run skips archived sources", func(t *testing.T) {
		pub := &testutils.MockPublisher{}
		cfg := Config{
			NumWorkers:         2,
			SourceRepoStore:    sourceRepoStore,
			VulnerabilityStore: vulnStore,
			Publisher:          pub,
			GCSProvider:        provider,
			HTTPClient:         archivedServer.Client(),
			// GitterClient intentionally nil: handleImportGit would fail if archived-git were not skipped.
		}
		if err := Run(ctx, cfg); err != nil {
			t.Fatalf("Run() unexpected error: %v", err)
		}
		if archivedRESTHits.Load() != 0 {
			t.Errorf("expected 0 hits to archived REST endpoint, got %d", archivedRESTHits.Load())
		}
		if len(pub.Messages) != 1 || pub.Messages[0].Attributes["source"] != "active-bucket-src" {
			t.Fatalf("expected only active-bucket-src message published, got %+v", pub.Messages)
		}
	})

	t.Run("RunDeletions skips archived sources", func(t *testing.T) {
		pub := &testutils.MockPublisher{}
		cfg := Config{
			NumWorkers:         2,
			SourceRepoStore:    sourceRepoStore,
			VulnerabilityStore: vulnStore,
			Publisher:          pub,
			GCSProvider:        provider,
			HTTPClient:         archivedServer.Client(),
			DeleteThreshold:    100.0,
		}
		if err := RunDeletions(ctx, cfg); err != nil {
			t.Fatalf("RunDeletions() unexpected error: %v", err)
		}
		if archivedRESTHits.Load() != 0 {
			t.Errorf("expected 0 hits to archived REST endpoint during deletions, got %d", archivedRESTHits.Load())
		}
		if len(pub.Messages) != 0 {
			t.Fatalf("expected 0 deletion messages for archived sources, got %+v", pub.Messages)
		}
	})

	t.Run("RunReconcile skips archived sources", func(t *testing.T) {
		pub := &testutils.MockPublisher{}
		cfg := Config{
			NumWorkers:         2,
			SourceRepoStore:    sourceRepoStore,
			VulnerabilityStore: vulnStore,
			Publisher:          pub,
			GCSProvider:        provider,
			HTTPClient:         archivedServer.Client(),
		}
		if err := RunReconcile(ctx, cfg); err != nil {
			t.Fatalf("RunReconcile() unexpected error: %v", err)
		}
		if archivedRESTHits.Load() != 0 {
			t.Errorf("expected 0 hits to archived REST endpoint during reconcile, got %d", archivedRESTHits.Load())
		}
		if len(pub.Messages) != 1 || pub.Messages[0].Attributes["source"] != "active-bucket-src" {
			t.Fatalf("expected only active-bucket-src reconciled, got %+v", pub.Messages)
		}
	})
}

func TestProcessUpdate_KnownModifiedCheck(t *testing.T) {
	baseTime := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name          string
		dbMod         time.Time
		knownModified time.Time
		wantOpened    bool
		wantPublished bool
	}{
		{
			name:          "skips Open when KnownModified matches dbMod at whole-second precision",
			dbMod:         baseTime,
			knownModified: baseTime.Add(861 * time.Millisecond),
			wantOpened:    false,
			wantPublished: false,
		},
		{
			name:          "opens and publishes when KnownModified is newer than dbMod",
			dbMod:         baseTime,
			knownModified: baseTime.Add(time.Second),
			wantOpened:    true,
			wantPublished: true,
		},
		{
			name:          "opens and publishes when missing from database",
			knownModified: baseTime,
			wantOpened:    true,
			wantPublished: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rawMods := map[string]time.Time{}
			if !tt.dbMod.IsZero() {
				rawMods["CGA-1234"] = tt.dbMod
			}
			pub := &testutils.MockPublisher{}
			cfg := Config{
				Publisher:          pub,
				VulnerabilityStore: &mockVulnerabilityStore{RawMods: rawMods},
			}

			opened := false
			processUpdate(t.Context(), cfg, WorkItem{
				SourceRecord: mockSourceRecord{
					DataToRead: []byte(`{"id": "CGA-1234", "modified": "2026-01-10T12:00:01Z"}`),
					OnOpen:     func() { opened = true },
				},
				SourceRepository:       "chainguard",
				SourcePath:             "CGA-1234.json",
				KnownID:                "CGA-1234",
				KnownModified:          tt.knownModified,
				Format:                 RecordFormatJSON,
				Action:                 ActionImport,
				CompareAgainstDatabase: true,
			})

			if opened != tt.wantOpened {
				t.Errorf("SourceRecord.Open called = %v, want %v", opened, tt.wantOpened)
			}
			if (len(pub.Messages) == 1) != tt.wantPublished {
				t.Errorf("published %d messages, wantPublished %v", len(pub.Messages), tt.wantPublished)
			}
		})
	}
}
