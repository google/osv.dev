package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sync"
	"testing"

	internalmodels "github.com/google/osv.dev/go/internal/models"
)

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

	want := make(map[string]string, 16)
	for i := range 16 {
		want[fmt.Sprintf("eco%d/VULN-%02d.json", i%2, i)] = fmt.Sprintf(`{"id":"VULN-%02d"}`, i)
	}
	dest := filepath.Join(tmp, "out")
	if err := unzip(t.Context(), writeZip("all.zip", want), dest); err != nil {
		t.Fatalf("unzip() error: %v", err)
	}
	for name, content := range want {
		if got, err := os.ReadFile(filepath.Join(dest, name)); err != nil || string(got) != content {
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

type fakeFindingsStore struct {
	internalmodels.UnimplementedImportFindingsStore

	existing map[string]uint32
	uploaded sync.Map
	deleted  sync.Map
}

func (f *fakeFindingsStore) ListResultSources(_ context.Context) (map[string]uint32, error) {
	return f.existing, nil
}

func (f *fakeFindingsStore) UploadResult(_ context.Context, source string, _ []byte) error {
	f.uploaded.Store(source, true)
	return nil
}

func (f *fakeFindingsStore) DeleteResult(_ context.Context, path string) error {
	f.deleted.Store(path, true)
	return nil
}

func TestUploadRecordToStore_SkipUnchangedCRC32C(t *testing.T) {
	unchanged := []linterFinding{{Code: "SCH:001", Message: "same"}}
	unchangedBytes, err := json.MarshalIndent(map[string][]linterFinding{"tmp/UNCHANGED-1.json": unchanged}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	stalePath := filepath.Join(linterResultDir, "stale", "result.json")
	store := &fakeFindingsStore{existing: map[string]uint32{
		filepath.Join(linterResultDir, "unchanged", "result.json"): crc32.Checksum(unchangedBytes, castagnoliTable),
		filepath.Join(linterResultDir, "changed", "result.json"):   12345,
		stalePath: 99999,
	}}
	results := map[string][]linterFinding{"tmp/UNCHANGED-1.json": unchanged, "tmp/CHANGED-1.json": {{Code: "REC:001", Message: "updated"}}}
	if err := uploadRecordToStore(t.Context(), store, results, map[string]string{"UNCHANGED-": "unchanged", "CHANGED-": "changed"}, false); err != nil {
		t.Fatalf("uploadRecordToStore() error: %v", err)
	}
	if _, ok := store.uploaded.Load("unchanged"); ok {
		t.Error("expected unchanged source to be skipped")
	}
	if _, ok := store.uploaded.Load("changed"); !ok {
		t.Error("expected changed source to be uploaded")
	}
	if _, ok := store.deleted.Load(stalePath); !ok {
		t.Errorf("expected stale object %q to be deleted", stalePath)
	}
}
