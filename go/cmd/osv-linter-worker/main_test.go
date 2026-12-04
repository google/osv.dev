package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"cloud.google.com/go/storage"
	"github.com/google/go-cmp/cmp"
	internalmodels "github.com/google/osv.dev/go/internal/models"
	"google.golang.org/api/option"
)

func TestSafeJoin(t *testing.T) {
	base := filepath.Join(t.TempDir(), "dest")

	tests := []struct {
		name    string
		entry   string
		wantErr bool
	}{
		{name: "root file", entry: "GHSA-1234.json"},
		{name: "nested file", entry: "PyPI/sub/PYSEC-1.json"},
		{name: "dir entry", entry: "PyPI/"},
		{name: "dot dir", entry: "./"},
		{name: "empty", entry: "", wantErr: true},
		{name: "parent dir", entry: "..", wantErr: true},
		{name: "traversal", entry: "../escape.json", wantErr: true},
		{name: "nested traversal", entry: "a/../../escape.json", wantErr: true},
		{name: "sibling prefix collision", entry: "../dest2/escape.json", wantErr: true},
		{name: "absolute path", entry: "/etc/passwd", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := safeJoin(base, tc.entry)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("safeJoin(%q, %q) = %q, want error", base, tc.entry, got)
				}

				return
			}
			if err != nil {
				t.Fatalf("safeJoin(%q, %q) unexpected error: %v", base, tc.entry, err)
			}
			if want := filepath.Join(base, tc.entry); got != want {
				t.Errorf("safeJoin(%q, %q) = %q, want %q", base, tc.entry, got, want)
			}
		})
	}
}

func writeTestZip(t *testing.T, zipPath string, entries map[string]string) {
	t.Helper()

	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("os.Create(%q): %v", zipPath, err)
	}
	zw := zip.NewWriter(f)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zw.Create(%q): %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("w.Write(%q): %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zw.Close(): %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("f.Close(): %v", err)
	}
}

func TestUnzip(t *testing.T) {
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "all.zip")
	want := make(map[string]string, 32)
	want["empty-dir/"] = ""
	for i := range 30 {
		name := fmt.Sprintf("eco%d/VULN-%03d.json", i%3, i)
		want[name] = fmt.Sprintf(`{"id":"VULN-%03d"}`, i)
	}
	writeTestZip(t, zipPath, want)

	dest := filepath.Join(tmp, "out")
	if err := unzip(t.Context(), zipPath, dest); err != nil {
		t.Fatalf("unzip() unexpected error: %v", err)
	}

	for name, content := range want {
		p := filepath.Join(dest, name)
		if strings.HasSuffix(name, "/") {
			info, err := os.Stat(p)
			if err != nil || !info.IsDir() {
				t.Errorf("expected directory %q to exist (err=%v)", p, err)
			}

			continue
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("os.ReadFile(%q): %v", p, err)
			continue
		}
		if string(got) != content {
			t.Errorf("file %q content = %q, want %q", name, string(got), content)
		}
	}

	// Verify path traversal entry fails before extracting outside dest.
	badZip := filepath.Join(tmp, "bad.zip")
	writeTestZip(t, badZip, map[string]string{"../escaped.json": "nope"})
	badDest := filepath.Join(tmp, "badout")
	if err := unzip(t.Context(), badZip, badDest); err == nil {
		t.Fatal("unzip() on traversal zip succeeded, want error")
	}
	if _, err := os.Stat(filepath.Join(tmp, "escaped.json")); !os.IsNotExist(err) {
		t.Fatalf("traversal zip created escaped file")
	}
}

func TestPrepareData_ZipCleanup(t *testing.T) {
	tmp := t.TempDir()
	localZip := filepath.Join(tmp, "local.zip")
	writeTestZip(t, localZip, map[string]string{"GHSA-1.json": `{"id":"GHSA-1"}`})

	// Local zip must be preserved.
	localOut := filepath.Join(tmp, "local-out")
	if _, err := prepareData(t.Context(), nil, localOut, localZip); err != nil {
		t.Fatalf("prepareData(local) error: %v", err)
	}
	if _, err := os.Stat(localZip); err != nil {
		t.Fatalf("expected local zip to be preserved, got err: %v", err)
	}

	// GCS-downloaded zip must be removed after unzip.
	zipBytes, err := os.ReadFile(localZip)
	if err != nil {
		t.Fatalf("os.ReadFile: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(zipBytes)
	}))
	t.Cleanup(srv.Close)

	client, err := storage.NewClient(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("storage.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	gcsOut := filepath.Join(tmp, "gcs-out")
	if err := os.MkdirAll(gcsOut, 0750); err != nil {
		t.Fatalf("os.MkdirAll: %v", err)
	}
	if _, err := prepareData(t.Context(), client, gcsOut, ""); err != nil {
		t.Fatalf("prepareData(gcs) error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(gcsOut, zipFilePath)); !os.IsNotExist(err) {
		t.Fatalf("expected downloaded %s to be removed", zipFilePath)
	}
	if _, err := os.Stat(filepath.Join(gcsOut, "GHSA-1.json")); err != nil {
		t.Fatalf("expected extracted file to exist: %v", err)
	}
}

func TestDecodeLinterOutput(t *testing.T) {
	got, err := decodeLinterOutput(strings.NewReader(`{"a.json":[{"Code":"SCH:001","Message":"bad schema"}]}`))
	if err != nil {
		t.Fatalf("decodeLinterOutput() unexpected error: %v", err)
	}
	want := map[string][]linterFinding{
		"a.json": {{Code: "SCH:001", Message: "bad schema"}},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("decodeLinterOutput() mismatch (-want +got):\n%s", diff)
	}

	emptyObj, err := decodeLinterOutput(strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("decodeLinterOutput({}) unexpected error: %v", err)
	}
	if len(emptyObj) != 0 {
		t.Errorf("decodeLinterOutput({}) = %v, want empty map", emptyObj)
	}

	if _, err := decodeLinterOutput(strings.NewReader("")); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("decodeLinterOutput(empty) err = %v, want empty error", err)
	}

	if _, err := decodeLinterOutput(strings.NewReader("{invalid")); err == nil || !strings.Contains(err.Error(), "failed to parse") {
		t.Errorf("decodeLinterOutput(invalid) err = %v, want parse error", err)
	}
}

func TestRunLinter(t *testing.T) {
	tmp := t.TempDir()

	// Exit code 1 with valid JSON stdout is expected when findings exist; also verify --parallel clamping.
	script := filepath.Join(tmp, "fake-linter.sh")
	body := `#!/bin/sh
echo "$*" > "` + filepath.Join(tmp, "args.txt") + `"
printf '{"tmp/GHSA-1.json":[{"Code":"REC:001","Message":"bad"}]}'
exit 1
`
	//nolint:gosec // G306: Test helper script must be executable.
	if err := os.WriteFile(script, []byte(body), 0700); err != nil {
		t.Fatalf("os.WriteFile: %v", err)
	}

	got, err := runLinter(script, tmp, 0)
	if err != nil {
		t.Fatalf("runLinter() unexpected error: %v", err)
	}
	want := map[string][]linterFinding{
		"tmp/GHSA-1.json": {{Code: "REC:001", Message: "bad"}},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("runLinter() mismatch (-want +got):\n%s", diff)
	}

	argsBytes, err := os.ReadFile(filepath.Join(tmp, "args.txt"))
	if err != nil {
		t.Fatalf("os.ReadFile(args.txt): %v", err)
	}
	if !strings.Contains(string(argsBytes), "--parallel 1 ") {
		t.Errorf("expected clamped --parallel 1 in args, got %q", string(argsBytes))
	}

	// Non-zero exit with empty stdout and stderr message must fail.
	failScript := filepath.Join(tmp, "fail-linter.sh")
	//nolint:gosec // G306: Test helper script must be executable.
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\necho 'boom' >&2\nexit 2\n"), 0700); err != nil {
		t.Fatalf("os.WriteFile: %v", err)
	}
	if _, err := runLinter(failScript, tmp, 2); err == nil {
		t.Fatal("runLinter() on empty stdout succeeded, want error")
	}
}

type fakeImportFindingsStore struct {
	internalmodels.UnimplementedImportFindingsStore

	existing map[string]uint32

	mu       sync.Mutex
	uploaded map[string][]byte
	deleted  []string
}

func (f *fakeImportFindingsStore) ListResultSources(_ context.Context) (map[string]uint32, error) {
	return f.existing, nil
}

func (f *fakeImportFindingsStore) UploadResult(_ context.Context, source string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.uploaded == nil {
		f.uploaded = make(map[string][]byte)
	}
	f.uploaded[source] = append([]byte(nil), data...)

	return nil
}

func (f *fakeImportFindingsStore) DeleteResult(_ context.Context, path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, path)

	return nil
}

func TestUploadRecordToStore_SkipUnchangedCRC32C(t *testing.T) {
	unchangedFindings := map[string][]linterFinding{
		"tmp/UNCHANGED-1.json": {{Code: "SCH:001", Message: "same"}},
	}
	unchangedBytes, err := json.MarshalIndent(unchangedFindings, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent: %v", err)
	}
	unchangedCRC := crc32.Checksum(unchangedBytes, castagnoliTable)

	store := &fakeImportFindingsStore{
		existing: map[string]uint32{
			filepath.Join(linterResultDir, "unchanged", "result.json"): unchangedCRC,
			filepath.Join(linterResultDir, "changed", "result.json"):   12345,
			filepath.Join(linterResultDir, "zerocrc", "result.json"):   0,
			filepath.Join(linterResultDir, "stale", "result.json"):     99999,
		},
	}

	results := map[string][]linterFinding{
		"tmp/UNCHANGED-1.json": {{Code: "SCH:001", Message: "same"}},
		"tmp/CHANGED-1.json":   {{Code: "REC:001", Message: "updated"}},
		"tmp/ZEROCRC-1.json":   {{Code: "PKG:001", Message: "zero"}},
		"tmp/NEW-1.json":       {{Code: "RNG:001", Message: "new"}},
	}
	prefixToSource := map[string]string{
		"UNCHANGED-": "unchanged",
		"CHANGED-":   "changed",
		"ZEROCRC-":   "zerocrc",
		"NEW-":       "newsrc",
	}

	if err := uploadRecordToStore(t.Context(), store, results, prefixToSource, false); err != nil {
		t.Fatalf("uploadRecordToStore() unexpected error: %v", err)
	}

	if _, ok := store.uploaded["unchanged"]; ok {
		t.Error("expected unchanged source to be skipped")
	}
	for _, wantSource := range []string{"changed", "zerocrc", "newsrc"} {
		if _, ok := store.uploaded[wantSource]; !ok {
			t.Errorf("expected source %q to be uploaded", wantSource)
		}
	}

	wantDeleted := []string{filepath.Join(linterResultDir, "stale", "result.json")}
	if diff := cmp.Diff(wantDeleted, store.deleted); diff != "" {
		t.Errorf("deleted mismatch (-want +got):\n%s", diff)
	}
}
