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
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const sampleFilelistYAML = `
0ad:
  0.0.17-1:
  - main/0/0ad/0ad_0.0.17-1_copyright
  - main/0/0ad/0ad_0.0.17-1_changelog
  testing:
  - main/0/0ad/testing_copyright
  - main/0/0ad/testing_changelog
  unstable:
  - main/0/0ad/unstable_changelog
  - main/0/0ad/unstable_copyright
  - main/0/0ad/unstable_NEWS
0ad-data:
  unstable:
  - main/0/0ad-data/unstable_changelog
  - main/0/0ad-data/unstable_copyright
non-free-pkg:
  unstable:
  - non-free/n/non-free-pkg/unstable_changelog
  - non-free/n/non-free-pkg/unstable_copyright
no-unstable-pkg:
  stable:
  - main/n/no-unstable-pkg/stable_copyright
no-copyright-pkg:
  unstable:
  - main/n/no-copyright-pkg/unstable_changelog
'0xffff':
  0.6.1-1:
  - main/0/0xffff/0xffff_0.6.1-1_changelog
  unstable:
  - "main/0/0xffff/unstable_changelog"
  - 'main/0/0xffff/unstable_copyright'
`

func TestExtractUnstableCopyright(t *testing.T) {
	tests := []struct {
		name         string
		yamlContent  string
		prefixFilter string
		expected     []string
	}{
		{
			name:         "Sample filelist with main/ filter",
			yamlContent:  sampleFilelistYAML,
			prefixFilter: "main/",
			expected: []string{
				"main/0/0ad/unstable_copyright",
				"main/0/0ad-data/unstable_copyright",
				"main/0/0xffff/unstable_copyright",
			},
		},
		{
			name:         "Sample filelist without filter",
			yamlContent:  sampleFilelistYAML,
			prefixFilter: "",
			expected: []string{
				"main/0/0ad/unstable_copyright",
				"main/0/0ad-data/unstable_copyright",
				"non-free/n/non-free-pkg/unstable_copyright",
				"main/0/0xffff/unstable_copyright",
			},
		},
		{
			name:         "Empty YAML",
			yamlContent:  "",
			prefixFilter: "main/",
			expected:     nil,
		},
		{
			name: "Rejects traversal and unsafe characters with main/ filter",
			yamlContent: `
traversal:
  unstable:
  - main/../../../../../../etc/cron.d/unstable_copyright
internal-dotdot:
  unstable:
  - main/a/b/../../c/unstable_copyright
dot-segment:
  unstable:
  - main/./a/pkg/unstable_copyright
double-slash:
  unstable:
  - main//a/pkg/unstable_copyright
whitespace:
  unstable:
  - main/a/pkg name/unstable_copyright
embedded-double-quote:
  unstable:
  - main/a/pkg"bar/unstable_copyright
embedded-single-quote:
  unstable:
  - main/a/pkg'bar/unstable_copyright
backslash:
  unstable:
  - main/a\b/unstable_copyright
curl-glob-braces:
  unstable:
  - main/a/{b,c}/unstable_copyright
curl-glob-brackets:
  unstable:
  - main/a/[0-9]/unstable_copyright
mixed-fallback:
  unstable:
  - main/../../etc/unstable_copyright
  - main/m/mixed-fallback/unstable_copyright
g++:
  unstable:
  - main/g/g++/unstable_copyright
python3.13:
  unstable:
  - main/p/python3.13/unstable_copyright
`,
			prefixFilter: "main/",
			expected: []string{
				"main/m/mixed-fallback/unstable_copyright",
				"main/g/g++/unstable_copyright",
				"main/p/python3.13/unstable_copyright",
			},
		},
		{
			name: "Rejects absolute, relative, and leading-dash paths without filter",
			yamlContent: `
abs:
  unstable:
  - /etc/cron.d/unstable_copyright
parent:
  unstable:
  - ../etc/unstable_copyright
dot-prefix:
  unstable:
  - ./main/a/pkg/unstable_copyright
dash-prefix:
  unstable:
  - -evil/unstable_copyright
valid:
  unstable:
  - non-free/v/valid/unstable_copyright
`,
			prefixFilter: "",
			expected: []string{
				"non-free/v/valid/unstable_copyright",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := strings.NewReader(tt.yamlContent)
			got, err := ExtractUnstableCopyright(r, tt.prefixFilter)
			if err != nil {
				t.Fatalf("ExtractUnstableCopyright unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.expected) {
				t.Errorf("ExtractUnstableCopyright() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestGenerateCurlConfiguration(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "curl_config")

	files := []string{
		"main/0/0ad/unstable_copyright",
		"main/0/0xffff/unstable_copyright",
	}
	urlBase := "https://metadata.ftp-master.debian.org/changelogs"

	if err := GenerateCurlConfiguration(files, urlBase, configPath); err != nil {
		t.Fatalf("GenerateCurlConfiguration returned error: %v", err)
	}

	content, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("Failed to read generated config: %v", err)
	}

	expected := "--output main/0/0ad/unstable_copyright\n" +
		"url = https://metadata.ftp-master.debian.org/changelogs/main/0/0ad/unstable_copyright\n" +
		"--output main/0/0xffff/unstable_copyright\n" +
		"url = https://metadata.ftp-master.debian.org/changelogs/main/0/0xffff/unstable_copyright\n"

	if string(content) != expected {
		t.Errorf("GenerateCurlConfiguration() =\n%s\nwant:\n%s", string(content), expected)
	}
}

func TestGenerateCurlConfigurationRejectsUnsafePaths(t *testing.T) {
	urlBase := "https://metadata.ftp-master.debian.org/changelogs"
	unsafePaths := []struct {
		name  string
		files []string
	}{
		{name: "parent traversal with main prefix", files: []string{"main/../../../../../../etc/cron.d/unstable_copyright"}},
		{name: "leading parent traversal", files: []string{"../etc/unstable_copyright"}},
		{name: "absolute path", files: []string{"/etc/unstable_copyright"}},
		{name: "dot segment", files: []string{"main/./a/unstable_copyright"}},
		{name: "double slash", files: []string{"main//a/unstable_copyright"}},
		{name: "trailing slash", files: []string{"main/a/pkg/unstable_copyright/"}},
		{name: "double dot substring", files: []string{"main/a/foo..bar/unstable_copyright"}},
		{name: "whitespace", files: []string{"main/a/pkg with space/unstable_copyright"}},
		{name: "embedded quote", files: []string{`main/a/pkg"quote/unstable_copyright`}},
		{name: "newline injection", files: []string{"main/a/pkg\n--output /etc/passwd"}},
		{name: "backslash", files: []string{`main/a/pkg\b/unstable_copyright`}},
		{name: "curl globbing", files: []string{"main/a/{foo,bar}/unstable_copyright"}},
		{name: "single dash stdout", files: []string{"-"}},
		{name: "leading dash", files: []string{"-flag/unstable_copyright"}},
		{name: "single dot", files: []string{"."}},
		{name: "double dot", files: []string{".."}},
		{name: "empty path", files: []string{""}},
		{name: "mixed valid and unsafe", files: []string{"main/0/0ad/unstable_copyright", "main/../../etc/unstable_copyright"}},
	}

	for _, tt := range unsafePaths {
		t.Run(tt.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "curl_config")
			err := GenerateCurlConfiguration(tt.files, urlBase, configPath)
			if err == nil {
				t.Fatalf("GenerateCurlConfiguration(%v) succeeded, want error", tt.files)
			}
			if _, statErr := os.Stat(configPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("expected config file not to be created on error, stat err = %v", statErr)
			}
		})
	}
}

func TestExecuteCurl(t *testing.T) {
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")
	fileMap := map[string]string{
		"main/a/pkg1/unstable_copyright": "Copyright pkg1\n",
		"main/b/pkg2/unstable_copyright": "Copyright pkg2\n",
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")
		if content, ok := fileMap[path]; ok {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, content)

			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "curl_config")
	workDir := filepath.Join(tempDir, "work")

	filelist := []string{
		"main/a/pkg1/unstable_copyright",
		"main/b/pkg2/unstable_copyright",
	}

	if err := GenerateCurlConfiguration(filelist, ts.URL, configPath); err != nil {
		t.Fatalf("GenerateCurlConfiguration failed: %v", err)
	}

	if err := ExecuteCurl(context.Background(), configPath, workDir); err != nil {
		t.Fatalf("ExecuteCurl failed: %v", err)
	}

	for _, relPath := range filelist {
		data, err := os.ReadFile(filepath.Join(workDir, relPath))
		if err != nil {
			t.Errorf("Failed to read downloaded file %s: %v", relPath, err)
			continue
		}
		if string(data) != fileMap[relPath] {
			t.Errorf("Content mismatch for %s: got %q, want %q", relPath, string(data), fileMap[relPath])
		}
	}
}

func TestCreateTarArchive(t *testing.T) {
	tempDir := t.TempDir()
	workDir := filepath.Join(tempDir, "work")
	subDir := filepath.Join(workDir, "metadata.ftp-master.debian.org", "changelogs", "main", "a", "pkg1")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatalf("Failed to create test directory: %v", err)
	}
	filePath := filepath.Join(subDir, "unstable_copyright")
	if err := os.WriteFile(filePath, []byte("test copyright content"), 0600); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}

	tarPath := filepath.Join(workDir, "test_archive.tar")
	if err := CreateTarArchive(context.Background(), workDir, tarPath); err != nil {
		t.Fatalf("CreateTarArchive failed: %v", err)
	}

	fi, err := os.Stat(tarPath)
	if err != nil {
		t.Fatalf("Expected tar file to exist: %v", err)
	}
	if fi.Size() == 0 {
		t.Errorf("Expected non-empty tar archive")
	}

	f, err := os.Open(tarPath)
	if err != nil {
		t.Fatalf("Failed to open tar archive: %v", err)
	}
	defer f.Close()

	tr := tar.NewReader(f)
	var entries []string
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("Error reading tar archive: %v", err)
		}
		entries = append(entries, hdr.Name)
	}

	wantEntry := "./metadata.ftp-master.debian.org/changelogs/main/a/pkg1/unstable_copyright"
	found := false
	for _, entry := range entries {
		if entry == wantEntry {
			found = true
		}
		if strings.HasSuffix(entry, "test_archive.tar") {
			t.Errorf("Tar archive should not contain itself, found entry: %s", entry)
		}
	}
	if !found {
		t.Errorf("Expected tar entry %q not found in archive; entries = %v", wantEntry, entries)
	}
}
