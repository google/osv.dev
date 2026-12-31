package main

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	pb "github.com/google/osv.dev/go/internal/gitter/pb/repository"
	"github.com/google/osv.dev/go/internal/metrics"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestGetRepoDirName(t *testing.T) {
	tests := []struct {
		url          string
		expectedBase string
	}{
		{"https://github.com/google/osv.dev.git", "osv.dev"},
		{"https://github.com/google/osv.dev", "osv.dev"},
		{"https://gitlab.com/gitlab-org/gitlab.git", "gitlab"},
		{"http://some-domain.com/special_char-!@#$%^&*().,><;:?.git", "special_char-%21%40%23%24%25%5E%26%2A%28%29.%2C%3E%3C%3B%3A%3F"},
		{"http://some-domain.com/repo with spaces.git", "repo+with+spaces"},
	}

	for _, tt := range tests {
		result := getRepoDirName(tt.url)
		// We can't predict the hash easily in a hardcoded string without re-implementing logic,
		// but we can check the prefix.
		if len(result) <= len(tt.expectedBase) {
			t.Errorf("expected result to be longer than base name, got %s", result)
		}
		if result[:len(tt.expectedBase)] != tt.expectedBase {
			t.Errorf("expected result to start with %s, got %s", tt.expectedBase, result)
		}
	}
}

func TestPrepareURL(t *testing.T) {
	tests := []struct {
		name      string
		url       string
		expected  string
		expectErr bool
	}{
		{
			name:      "Normal https protocol",
			url:       "https://github.com/google/osv.dev.git",
			expected:  "https://github.com/google/osv.dev.git",
			expectErr: false,
		},
		{
			name:      "GitHub http protocol",
			url:       "http://github.com/google/osv.dev",
			expected:  "http://github.com/google/osv.dev",
			expectErr: false,
		},
		{
			name:      "GitHub git protocol, change to https",
			url:       "git://github.com/google/osv.dev.git",
			expected:  "https://github.com/google/osv.dev.git",
			expectErr: false,
		},
		{
			name:      "GitHub mixed case host and path",
			url:       "https://GitHub.com/Google/OSV.dev.git",
			expected:  "https://github.com/google/osv.dev.git",
			expectErr: false,
		},
		{
			name:      "GitLab mixed case host and path",
			url:       "https://GitLab.com/GitLab-Org/GitLab.git",
			expected:  "https://gitlab.com/gitlab-org/gitlab.git",
			expectErr: false,
		},
		{
			name:      "Other host mixed case lowercases host only",
			url:       "https://Example.com/Some/CaseSensitiveRepo.git",
			expected:  "https://example.com/Some/CaseSensitiveRepo.git",
			expectErr: false,
		},
		{
			name:      "Non-github git protocol, no change",
			url:       "git://code.qt.io/qt/qt5.git",
			expected:  "git://code.qt.io/qt/qt5.git",
			expectErr: false,
		},
		{
			name:      "Non github url",
			url:       "https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux.git",
			expected:  "https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux.git",
			expectErr: false,
		},
		{
			name:      "URL with query parameters",
			url:       "https://github.com/google/osv.dev.git?q=value",
			expected:  "https://github.com/google/osv.dev.git",
			expectErr: false,
		},
		{
			name:      "URL with fragment",
			url:       "https://github.com/lxml/lxml#diff-59130575b4fb2932c957db2922977d7d89afb0b2085357db1a14615a2fcad776",
			expected:  "https://github.com/lxml/lxml",
			expectErr: false,
		},
		{
			name:      "Linux kernel URL, reroute to mirror",
			url:       "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
			expected:  "https://kernel.googlesource.com/pub/scm/linux/kernel/git/stable/linux.git",
			expectErr: false,
		},
		{
			name:      "Linux kernel URL with http, reroute to mirror",
			url:       "http://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
			expected:  "https://kernel.googlesource.com/pub/scm/linux/kernel/git/stable/linux.git",
			expectErr: false,
		},
		{
			name:      "Linux kernel URL with git protocol and no .git, reroute to mirror",
			url:       "git://git.kernel.org/pub/scm/linux/kernel/git/stable/linux",
			expected:  "https://kernel.googlesource.com/pub/scm/linux/kernel/git/stable/linux.git",
			expectErr: false,
		},
		{
			name:      "Linux kernel URL with trailing slash, reroute to mirror",
			url:       "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/",
			expected:  "https://kernel.googlesource.com/pub/scm/linux/kernel/git/stable/linux.git",
			expectErr: false,
		},
		{
			name:      "Chromium URL without .git and mixed case, reroute to mirror",
			url:       "https://GitHub.com/Chromium/chromium",
			expected:  "https://chromium.googlesource.com/chromium/src.git",
			expectErr: false,
		},
		{
			name:      "Barebox URL with .git, reroute to mirror",
			url:       "https://git.pengutronix.de/cgit/barebox.git",
			expected:  "https://github.com/barebox/barebox.git",
			expectErr: false,
		},
		{
			name:      "Empty URL",
			url:       "",
			expected:  "",
			expectErr: true,
		},
		{
			name:      "Unsupported protocol file://",
			url:       "file://this-is-invalid",
			expected:  "",
			expectErr: true,
		},
		{
			name:      "URL with newline control character",
			url:       "https://github.com/google/osv.dev\n.git",
			expected:  "",
			expectErr: true,
		},
		{
			name:      "URL with null byte control character",
			url:       "https://github.com/google/osv.dev\x00.git",
			expected:  "",
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := prepareURL(tt.url)
			if tt.expectErr {
				if err == nil {
					t.Errorf("prepareURL() expected error, got nil")
				}
			} else {
				if err != nil {
					t.Errorf("prepareURL() unexpected error: %v", err)
				}
				if result != tt.expected {
					t.Errorf("prepareURL() = %s, expected %s", result, tt.expected)
				}
			}
		})
	}
}

func TestGitHandler_InvalidURL(t *testing.T) {
	tests := []struct {
		url          string
		expectedCode int
	}{
		{"", http.StatusBadRequest},
		{"ftp://example.com/repo.git", http.StatusBadRequest}, // ftp is not allowed (it hangs for some reason)
		{"file:///etc/passwd", http.StatusBadRequest},         // file protocol not allowed
	}

	for _, tt := range tests {
		req, err := http.NewRequest(http.MethodGet, "/git?url="+tt.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		rr := httptest.NewRecorder()
		gitHandler(rr, req)

		if status := rr.Code; status != tt.expectedCode && tt.expectedCode != http.StatusOK {
			// Note: OK might become InternalServerError if fetch fails, but checking for BadRequest specifically.
			t.Errorf("handler returned wrong status code for url %s: got %v want %v",
				tt.url, status, tt.expectedCode)
		}
	}
}

func resetSaveTimer() {
	lastFetchMu.Lock()
	defer lastFetchMu.Unlock()
	if saveTimer != nil {
		saveTimer.Stop()
		saveTimer = nil
	}
}

// Override global variables for test
// Note: In a real app we might want to dependency inject these,
// but for this simple script we modify package globals.
func setupTest(t *testing.T) {
	t.Helper()

	resetSaveTimer()

	tmpDir := t.TempDir()
	gitStorePath = tmpDir
	persistencePath = tmpDir + "/last-fetch.json" // Use simple path join for test
	fetchTimeout = time.Minute

	// Reset lastFetch map
	lastFetchMu.Lock()
	lastFetch = make(map[string]time.Time)
	lastFetchMu.Unlock()

	// Initialize semaphore for tests
	reqConcurrencySemaphore = make(chan struct{}, 100)

	// Initialize caches for tests
	repoCacheMaxCostBytes = 1024 * 1024 // 1MB for test
	invalidRepoCacheMaxEntries = 100
	InitRepoCache()
	InitInvalidRepoCache()

	t.Cleanup(func() {
		resetSaveTimer()
		CloseRepoCache()
		CloseInvalidRepoCache()
	})
}

func TestGitHandler_Integration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	setupTest(t)

	tests := []struct {
		name         string
		url          string
		expectedCode int
	}{
		{
			name:         "Valid public repo",
			url:          "https://github.com/google/oss-fuzz-vulns.git", // Small repo
			expectedCode: http.StatusOK,
		},
		{
			name:         "Non-existent repo",
			url:          "https://github.com/google/this-repo-does-not-exist-12345.git",
			expectedCode: http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, "/git?url="+tt.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			rr := httptest.NewRecorder()
			gitHandler(rr, req)

			if status := rr.Code; status != tt.expectedCode {
				t.Errorf("handler returned wrong status code: got %v want %v",
					status, tt.expectedCode)
			}
		})
	}
}

func TestCacheHandler(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	setupTest(t)

	tests := []struct {
		name         string
		url          string
		expectedCode int
	}{
		{
			name:         "Valid public repo",
			url:          "https://github.com/google/oss-fuzz-vulns.git", // Small repo
			expectedCode: http.StatusOK,
		},
		{
			name:         "Non-existent repo",
			url:          "https://github.com/google/this-repo-does-not-exist-12345.git",
			expectedCode: http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reqProto := &pb.CacheRequest{Url: tt.url}
			body, _ := proto.Marshal(reqProto)
			req, err := http.NewRequest(http.MethodPost, "/cache", bytes.NewBuffer(body))
			if err != nil {
				t.Fatal(err)
			}
			rr := httptest.NewRecorder()
			cacheHandler(rr, req)

			if status := rr.Code; status != tt.expectedCode {
				t.Errorf("handler returned wrong status code: got %v want %v",
					status, tt.expectedCode)
			}
		})
	}
}

func TestAffectedCommitsHandler(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	setupTest(t)

	tests := []struct {
		name         string
		url          string
		introduced   []string
		fixed        []string
		lastAffected []string
		limit        []string
		invalidType  []string
		expectedCode int
		expectedBody []string
	}{
		{
			name:         "Valid range in public repo",
			url:          "https://github.com/google/oss-fuzz-vulns.git",
			introduced:   []string{"3350c55f9525cb83fc3e0b61bde076433c2da8dc"},
			fixed:        []string{"8920ed8e47c660a0c20c28cb1004a600780c5b59"},
			expectedCode: http.StatusOK,
			expectedBody: []string{"3350c55f9525cb83fc3e0b61bde076433c2da8dc"},
		},
		{
			name:         "Invalid mixed limit and fixed",
			url:          "https://github.com/google/oss-fuzz-vulns.git",
			introduced:   []string{"3350c55f9525cb83fc3e0b61bde076433c2da8dc"},
			fixed:        []string{"8920ed8e47c660a0c20c28cb1004a600780c5b59"},
			limit:        []string{"996962b987c856bf751948e55b9366751e806c64"},
			expectedCode: http.StatusBadRequest,
		},
		{
			name:         "Non-existent repo",
			url:          "https://github.com/google/this-repo-does-not-exist-12345.git",
			introduced:   []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			expectedCode: http.StatusForbidden,
		},
		{
			name:         "Invalid event type",
			url:          "https://github.com/google/oss-fuzz-vulns.git",
			invalidType:  []string{"3350c55f9525cb83fc3e0b61bde076433c2da8dc"},
			expectedCode: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var events []*pb.Event
			for _, h := range tt.introduced {
				events = append(events, &pb.Event{EventType: pb.EventType_INTRODUCED, Hash: h})
			}
			for _, h := range tt.fixed {
				events = append(events, &pb.Event{EventType: pb.EventType_FIXED, Hash: h})
			}
			for _, h := range tt.lastAffected {
				events = append(events, &pb.Event{EventType: pb.EventType_LAST_AFFECTED, Hash: h})
			}
			for _, h := range tt.limit {
				events = append(events, &pb.Event{EventType: pb.EventType_LIMIT, Hash: h})
			}
			for _, h := range tt.invalidType {
				events = append(events, &pb.Event{EventType: 999, Hash: h})
			}

			reqProto := &pb.AffectedCommitsRequest{
				Url:    tt.url,
				Events: events,
			}

			body, _ := proto.Marshal(reqProto)
			req, err := http.NewRequest(http.MethodPost, "/affected-commits", bytes.NewBuffer(body))
			if err != nil {
				t.Fatal(err)
			}
			rr := httptest.NewRecorder()
			affectedCommitsHandler(rr, req)

			if status := rr.Code; status != tt.expectedCode {
				t.Errorf("handler returned wrong status code: got %v want %v",
					status, tt.expectedCode)
			}

			if tt.expectedBody == nil {
				return
			}

			respBody := &pb.AffectedCommitsResponse{}
			if err := proto.Unmarshal(rr.Body.Bytes(), respBody); err != nil {
				t.Fatalf("Failed to unmarshal proto response: %v", err)
			}

			var gotHashes []string
			for _, c := range respBody.GetCommits() {
				gotHashes = append(gotHashes, hex.EncodeToString(c.GetHash()))
			}
			if gotHashes == nil {
				gotHashes = []string{}
			}

			if diff := cmp.Diff(tt.expectedBody, gotHashes); diff != "" {
				t.Errorf("handler returned wrong body (-want +got):\n%s", diff)
			}
		})
	}
}

func TestTagsHandler(t *testing.T) {
	setupTest(t)

	tests := []struct {
		name         string
		url          string
		expectedCode int
		expectedTags map[string]string
	}{
		{
			name:         "Valid repo with tags",
			url:          "https://github.com/oliverchang/osv-test.git",
			expectedCode: http.StatusOK,
			expectedTags: map[string]string{
				"v0.2":                        "8d8242f545e9cec3e6d0d2e3f5bde8be1c659735",
				"branch-v0.1.1":               "4c155795426727ea05575bd5904321def23c03f4",
				"branch-v0.1.1-with-fix":      "b9b3fd4732695b83c3068b7b6a14bb372ec31f98",
				"branch_1_cherrypick_regress": "febfac1940086bc1f6d3dc33fda0a1d1ba336209",
				"v0.1":                        "a2ba949290915d445d34d0e8e9de2e7ce38198fc",
				"v0.1.1":                      "b1c95a196f22d06fcf80df8c6691cd113d8fefff",
			},
		},
		{
			name: "Repo exist but no tags",
			// This repo hasn't gotten a commit in 8 years so should be fairly stable for our testing.
			url:          "https://github.com/torvalds/test-tlb.git",
			expectedCode: http.StatusNoContent,
			expectedTags: nil,
		},
		{
			name:         "Repo asks for username therefore forbidden",
			url:          "https://github.com/google/this-repo-does-not-exist-12345.git",
			expectedCode: http.StatusForbidden,
			expectedTags: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, "/tags?url="+tt.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			rr := httptest.NewRecorder()
			tagsHandler(rr, req)

			if status := rr.Code; status != tt.expectedCode {
				t.Errorf("handler returned wrong status code: got %v want %v",
					status, tt.expectedCode)
			}

			if tt.expectedTags != nil {
				respBody := &pb.TagsResponse{}
				if err := proto.Unmarshal(rr.Body.Bytes(), respBody); err != nil {
					t.Fatalf("Failed to unmarshal proto response: %v", err)
				}

				gotTags := make(map[string]string)
				for _, ref := range respBody.GetTags() {
					gotTags[ref.GetLabel()] = hex.EncodeToString(ref.GetHash())
				}

				if diff := cmp.Diff(tt.expectedTags, gotTags); diff != "" {
					t.Errorf("handler returned wrong tags (-want +got):\n%s", diff)
				}
			}
		})
	}
}

func TestFileDiffsHandler(t *testing.T) {
	setupTest(t)

	tests := []struct {
		name             string
		reqBody          *pb.FileDiffsRequest
		rawBody          []byte
		contentType      string
		expectedCode     int
		expectedResponse *pb.FileDiffsResponse
	}{
		{
			name: "Missing repo URL",
			reqBody: &pb.FileDiffsRequest{
				LastSyncedCommit: "1234567890123456789012345678901234567890",
			},
			contentType:  "application/json",
			expectedCode: http.StatusBadRequest,
		},
		{
			name: "Forbidden or non-existent repo",
			reqBody: &pb.FileDiffsRequest{
				Url:              "https://github.com/google/this-repo-does-not-exist-12345.git",
				LastSyncedCommit: "ff8cc32ba60ad9cbb3b23f0a82aad96ebe9ff76b",
			},
			contentType:  "application/json",
			expectedCode: http.StatusForbidden,
		},
		{
			name: "Empty last sync for full tree diff",
			reqBody: &pb.FileDiffsRequest{
				Url:              "https://github.com/oliverchang/osv-test.git",
				LastSyncedCommit: "",
				Branch:           "branch_1",
			},
			contentType:  "application/json",
			expectedCode: http.StatusOK,
			expectedResponse: &pb.FileDiffsResponse{
				LatestCommit: "ff8cc32ba60ad9cbb3b23f0a82aad96ebe9ff76b",
				Changes: []*pb.FileChange{
					{ToPath: "abc"},
					{ToPath: "branch"},
					{ToPath: "def"},
					{ToPath: "regress"},
				},
			},
		},
		{
			name: "Empty branch name for remote origin HEAD branch",
			reqBody: &pb.FileDiffsRequest{
				Url:              "https://github.com/oliverchang/osv-test.git",
				LastSyncedCommit: "b1c95a196f22d06fcf80df8c6691cd113d8fefff",
				Branch:           "",
			},
			contentType:  "application/json",
			expectedCode: http.StatusOK,
			expectedResponse: &pb.FileDiffsResponse{
				LatestCommit: "b9b3fd4732695b83c3068b7b6a14bb372ec31f98",
				Changes: []*pb.FileChange{
					{
						ToPath: "branch",
					},
					{
						FromPath: "regress",
					},
				},
			},
		},
		{
			name: "Specifying non-default branch and last synced commit",
			reqBody: &pb.FileDiffsRequest{
				Url:              "https://github.com/oliverchang/osv-test.git",
				LastSyncedCommit: "57e58a5d7c2bb3ce0f04f17ec0648b92ee82531f",
				Branch:           "oss-fuzz",
			},
			contentType:  "application/json",
			expectedCode: http.StatusOK,
			expectedResponse: &pb.FileDiffsResponse{
				LatestCommit: "25147a74d8aeb27b43665530ee121a2a1b19dc58",
				Changes: []*pb.FileChange{
					{
						ToPath: "oss-fuzz-6",
					},
					{
						ToPath: "oss-fuzz-7",
					},
				},
			},
		},
		{
			name: "Non-existent branch name",
			reqBody: &pb.FileDiffsRequest{
				Url:              "https://github.com/oliverchang/osv-test.git",
				LastSyncedCommit: "b1c95a196f22d06fcf80df8c6691cd113d8fefff",
				Branch:           "nonexistent-branch-12345",
			},
			contentType:  "application/json",
			expectedCode: http.StatusBadRequest,
		},
		{
			name: "Invalid last synced commit",
			reqBody: &pb.FileDiffsRequest{
				Url:              "https://github.com/oliverchang/osv-test.git",
				LastSyncedCommit: "invalidhash123456",
				Branch:           "branch_1",
			},
			contentType:  "application/json",
			expectedCode: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var bodyBytes []byte
			if tt.rawBody != nil {
				bodyBytes = tt.rawBody
			} else if tt.reqBody != nil {
				var err error
				if tt.contentType == "application/json" {
					bodyBytes, err = protojson.Marshal(tt.reqBody)
				} else {
					bodyBytes, err = proto.Marshal(tt.reqBody)
				}
				if err != nil {
					t.Fatalf("failed to marshal request: %v", err)
				}
			}

			req, err := http.NewRequest(http.MethodPost, "/file-diffs", bytes.NewReader(bodyBytes))
			if err != nil {
				t.Fatal(err)
			}
			if tt.contentType != "" {
				req.Header.Set("Content-Type", tt.contentType)
			}

			rr := httptest.NewRecorder()
			fileDiffsHandler(rr, req)

			if status := rr.Code; status != tt.expectedCode {
				t.Errorf("fileDiffsHandler returned wrong status code: got %v want %v", status, tt.expectedCode)
			}

			if tt.expectedResponse != nil {
				resp := &pb.FileDiffsResponse{}
				var err error
				if tt.contentType == "application/json" {
					err = protojson.Unmarshal(rr.Body.Bytes(), resp)
				} else {
					err = proto.Unmarshal(rr.Body.Bytes(), resp)
				}
				if err != nil {
					t.Fatalf("failed to unmarshal response: %v", err)
				}
				if diff := cmp.Diff(tt.expectedResponse, resp, protocmp.Transform()); diff != "" {
					t.Errorf("fileDiffsHandler returned wrong response: -want +got:\n%s", diff)
				}
			}
		})
	}
}

func TestFileContentHandler(t *testing.T) {
	setupTest(t)

	tests := []struct {
		name             string
		reqBody          *pb.FileContentRequest
		rawBody          []byte
		contentType      string
		expectedCode     int
		expectedResponse *pb.FileContentResponse
	}{
		{
			name: "Missing repo URL",
			reqBody: &pb.FileContentRequest{
				Commit: "1234567890123456789012345678901234567890",
				Path:   "foo.txt",
			},
			contentType:  "application/json",
			expectedCode: http.StatusBadRequest,
		},
		{
			name: "Missing commit or path",
			reqBody: &pb.FileContentRequest{
				Url: "https://github.com/google/osv.dev.git",
			},
			contentType:  "application/json",
			expectedCode: http.StatusBadRequest,
		},
		{
			name: "Forbidden or non-existent repo",
			reqBody: &pb.FileContentRequest{
				Url:    "https://github.com/google/this-repo-does-not-exist-12345.git",
				Commit: "1234567890123456789012345678901234567890",
				Path:   "foo.txt",
			},
			contentType:  "application/json",
			expectedCode: http.StatusForbidden,
		},
		{
			name: "Commit does not exist in repo",
			reqBody: &pb.FileContentRequest{
				Url:    "https://github.com/oliverchang/osv-test.git",
				Commit: "183107f016fc32d8dee4f1a6b2c98b8d7073aab1",
				Path:   "foo.txt",
			},
			contentType:  "application/json",
			expectedCode: http.StatusNotFound,
		},
		{
			name: "File does not exist at commit",
			reqBody: &pb.FileContentRequest{
				Url:    "https://github.com/oliverchang/osv-test.git",
				Commit: "949f182716f037e25394bbb98d39b3295d230a29",
				Path:   "oss-fuzz-7",
			},
			contentType:  "application/json",
			expectedCode: http.StatusNotFound,
		},
		{
			name: "Normal request",
			reqBody: &pb.FileContentRequest{
				Url:    "https://github.com/oliverchang/osv-test.git",
				Commit: "b9b3fd4732695b83c3068b7b6a14bb372ec31f98",
				Path:   "abc",
			},
			contentType:  "application/json",
			expectedCode: http.StatusOK,
			expectedResponse: &pb.FileContentResponse{
				Content: []byte("abcd\n"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var bodyBytes []byte
			if tt.rawBody != nil {
				bodyBytes = tt.rawBody
			} else if tt.reqBody != nil {
				var err error
				if tt.contentType == "application/json" {
					bodyBytes, err = protojson.Marshal(tt.reqBody)
				} else {
					bodyBytes, err = proto.Marshal(tt.reqBody)
				}
				if err != nil {
					t.Fatalf("failed to marshal request: %v", err)
				}
			}

			req, err := http.NewRequest(http.MethodPost, "/file-content", bytes.NewReader(bodyBytes))
			if err != nil {
				t.Fatal(err)
			}
			if tt.contentType != "" {
				req.Header.Set("Content-Type", tt.contentType)
			}

			rr := httptest.NewRecorder()
			fileContentHandler(rr, req)

			if status := rr.Code; status != tt.expectedCode {
				t.Errorf("fileContentHandler returned wrong status code: got %v want %v", status, tt.expectedCode)
			}

			if tt.expectedResponse != nil {
				resp := &pb.FileContentResponse{}
				var err error
				if tt.contentType == "application/json" {
					err = protojson.Unmarshal(rr.Body.Bytes(), resp)
				} else {
					err = proto.Unmarshal(rr.Body.Bytes(), resp)
				}
				if err != nil {
					t.Fatalf("failed to unmarshal response: %v", err)
				}
				if diff := cmp.Diff(tt.expectedResponse, resp, protocmp.Transform()); diff != "" {
					t.Errorf("fileContentHandler returned wrong response: -want +got:\n%s", diff)
				}
			}
		})
	}
}

func TestCommitDiffsHandler(t *testing.T) {
	setupTest(t)

	tests := []struct {
		name         string
		reqBody      *pb.CommitDiffsRequest
		rawBody      []byte
		contentType  string
		expectedCode int
		verifyResp   func(t *testing.T, resp *pb.CommitDiffsResponse)
	}{
		{
			name: "Missing repo URL",
			reqBody: &pb.CommitDiffsRequest{
				LastSyncedCommit: "1234567890123456789012345678901234567890",
			},
			contentType:  "application/json",
			expectedCode: http.StatusBadRequest,
		},
		{
			name: "Missing both last_synced_commit and last_synced_time",
			reqBody: &pb.CommitDiffsRequest{
				Url: "https://github.com/oliverchang/osv-test.git",
			},
			contentType:  "application/json",
			expectedCode: http.StatusBadRequest,
		},
		{
			name: "Forbidden or non-existent repo",
			reqBody: &pb.CommitDiffsRequest{
				Url:              "https://github.com/google/this-repo-does-not-exist-12345.git",
				LastSyncedCommit: "ff8cc32ba60ad9cbb3b23f0a82aad96ebe9ff76b",
			},
			contentType:  "application/json",
			expectedCode: http.StatusForbidden,
		},
		{
			name: "Query commits with JSON",
			reqBody: &pb.CommitDiffsRequest{
				Url:              "https://github.com/oliverchang/osv-test.git",
				LastSyncedCommit: "b1c95a196f22d06fcf80df8c6691cd113d8fefff",
			},
			contentType:  "application/json",
			expectedCode: http.StatusOK,
			verifyResp: func(t *testing.T, resp *pb.CommitDiffsResponse) {
				t.Helper()
				if resp.GetLatestCommit() != "b9b3fd4732695b83c3068b7b6a14bb372ec31f98" {
					t.Errorf("unexpected latest commit: %s", resp.GetLatestCommit())
				}
				if resp.GetNumCommits() != 2 || len(resp.GetCommits()) != 2 {
					t.Fatalf("expected 2 commits, got %d", resp.GetNumCommits())
				}
				// Default order is oldest first, so the latest commit (HEAD) is the second commit
				c := resp.GetCommits()[1]
				if c.GetCommit() != "b9b3fd4732695b83c3068b7b6a14bb372ec31f98" {
					t.Errorf("unexpected commit sha: %s", c.GetCommit())
				}
				if c.GetPatch() == "" {
					t.Errorf("expected non-empty patch")
				}
				if len(c.GetFilesChanged()) == 0 {
					t.Errorf("expected non-empty files changed")
				}
			},
		},
		{
			name: "Query commits with Protobuf wire format",
			reqBody: &pb.CommitDiffsRequest{
				Url:              "https://github.com/oliverchang/osv-test.git",
				LastSyncedCommit: "b1c95a196f22d06fcf80df8c6691cd113d8fefff",
				NewestFirst:      true,
			},
			contentType:  "application/x-protobuf",
			expectedCode: http.StatusOK,
			verifyResp: func(t *testing.T, resp *pb.CommitDiffsResponse) {
				t.Helper()
				if resp.GetLatestCommit() != "b9b3fd4732695b83c3068b7b6a14bb372ec31f98" {
					t.Errorf("unexpected latest commit: %s", resp.GetLatestCommit())
				}
				if resp.GetNumCommits() != 2 || len(resp.GetCommits()) != 2 {
					t.Fatalf("expected 2 commits, got %d", resp.GetNumCommits())
				}
				// Newest first, so first commit is HEAD
				c := resp.GetCommits()[0]
				if c.GetCommit() != "b9b3fd4732695b83c3068b7b6a14bb372ec31f98" {
					t.Errorf("unexpected commit sha: %s", c.GetCommit())
				}
			},
		},
		{
			name: "Query commits using last_synced_time only",
			reqBody: &pb.CommitDiffsRequest{
				Url:            "https://github.com/oliverchang/osv-test.git",
				LastSyncedTime: timestamppb.New(time.Unix(1, 0)),
			},
			contentType:  "application/json",
			expectedCode: http.StatusOK,
			verifyResp: func(t *testing.T, resp *pb.CommitDiffsResponse) {
				t.Helper()
				if resp.GetNumCommits() == 0 {
					t.Errorf("expected non-empty commits")
				}
			},
		},
		{
			name: "Non-existent branch name",
			reqBody: &pb.CommitDiffsRequest{
				Url:              "https://github.com/oliverchang/osv-test.git",
				Branch:           "non-existent-branch-12345",
				LastSyncedCommit: "b1c95a196f22d06fcf80df8c6691cd113d8fefff",
			},
			contentType:  "application/json",
			expectedCode: http.StatusNotFound,
		},
		{
			name: "Invalid last_synced_commit without last_synced_time",
			reqBody: &pb.CommitDiffsRequest{
				Url:              "https://github.com/oliverchang/osv-test.git",
				LastSyncedCommit: "invalidhash123456",
			},
			contentType:  "application/json",
			expectedCode: http.StatusNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var bodyBytes []byte
			if tt.rawBody != nil {
				bodyBytes = tt.rawBody
			} else if tt.reqBody != nil {
				var err error
				if tt.contentType == "application/json" {
					bodyBytes, err = protojson.Marshal(tt.reqBody)
				} else {
					bodyBytes, err = proto.Marshal(tt.reqBody)
				}
				if err != nil {
					t.Fatalf("failed to marshal request: %v", err)
				}
			}

			req, err := http.NewRequest(http.MethodPost, "/commit-diffs", bytes.NewReader(bodyBytes))
			if err != nil {
				t.Fatal(err)
			}
			if tt.contentType != "" {
				req.Header.Set("Content-Type", tt.contentType)
			}

			rr := httptest.NewRecorder()
			commitDiffsHandler(rr, req)

			// Non-existent repos on github may return 403 or 502 depending on network latency/timeouts
			if tt.name == "Forbidden or non-existent repo" {
				if rr.Code != http.StatusForbidden && rr.Code != http.StatusBadGateway {
					t.Errorf("commitDiffsHandler returned wrong status code: got %v want 403 or 502", rr.Code)
				}
			} else if status := rr.Code; status != tt.expectedCode {
				t.Errorf("commitDiffsHandler returned wrong status code: got %v want %v", status, tt.expectedCode)
			}

			if tt.verifyResp != nil && rr.Code == http.StatusOK {
				resp := &pb.CommitDiffsResponse{}
				var err error
				if tt.contentType == "application/json" {
					err = protojson.Unmarshal(rr.Body.Bytes(), resp)
				} else {
					err = proto.Unmarshal(rr.Body.Bytes(), resp)
				}
				if err != nil {
					t.Fatalf("failed to unmarshal response: %v", err)
				}
				tt.verifyResp(t, resp)
			}
		})
	}
}

func scrapeGitterMetrics(t *testing.T) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /metrics, got %d", rec.Code)
	}

	return rec.Body.String()
}

func metricSampleValue(t *testing.T, body, metricPrefix string) float64 {
	t.Helper()
	for line := range strings.SplitSeq(body, "\n") {
		if valStr, ok := strings.CutPrefix(line, metricPrefix+" "); ok {
			val, err := strconv.ParseFloat(strings.TrimSpace(valStr), 64)
			if err != nil {
				t.Fatalf("failed to parse value for %q from line %q: %v", metricPrefix, line, err)
			}

			return val
		}
	}

	return 0
}

func TestUpdateDiskMetrics(t *testing.T) {
	tmpDir := t.TempDir()
	storeDir := filepath.Join(tmpDir, gitStoreFileName)
	for _, repo := range []string{"repo-a", "repo-b"} {
		if err := os.MkdirAll(filepath.Join(storeDir, repo), 0o755); err != nil {
			t.Fatalf("failed to create repo dir: %v", err)
		}
	}
	// Regular files in the git-store directory should not be counted as cached repos.
	if err := os.WriteFile(filepath.Join(storeDir, "not-a-repo.tmp"), []byte("x"), 0o600); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}

	beforeBody := scrapeGitterMetrics(t)
	beforeBucket := metricSampleValue(t, beforeBody, `osv_gitter_commit_range_size_commits_bucket{operation="/commit-diffs",le="10"}`)

	updateDiskMetrics(tmpDir)
	metrics.RecordGitterCommitRangeSize("/commit-diffs", 7)

	afterBody := scrapeGitterMetrics(t)
	if !strings.Contains(afterBody, "osv_gitter_repos_cached 2") {
		t.Errorf("expected metrics output to contain %q, got:\n%s", "osv_gitter_repos_cached 2", afterBody)
	}
	afterBucket := metricSampleValue(t, afterBody, `osv_gitter_commit_range_size_commits_bucket{operation="/commit-diffs",le="10"}`)
	if afterBucket != beforeBucket+1 {
		t.Errorf("expected /commit-diffs le=10 bucket to increment from %v to %v, got %v", beforeBucket, beforeBucket+1, afterBucket)
	}
}

func TestAffectedCommitsHandler_ResolveTagSpur(t *testing.T) {
	setupTest(t)

	const repoURL = "https://example.com/example/spur-repo.git"
	repo := NewRepository(repoURL)
	// Main branch: main0 -> main1 -> main2 -> main3 -> main4 (HEAD)
	//                |        |        |        |
	// Tag spurs:   tag0     tag1     tag2     spur3
	//                                           |
	//                                         tag3
	main0, main1, main2, main3, main4 := decodeSHA1("b0"), decodeSHA1("b1"), decodeSHA1("b2"), decodeSHA1("b3"), decodeSHA1("b4")
	tag0, tag1, tag2, spur3, tag3 := decodeSHA1("10"), decodeSHA1("11"), decodeSHA1("12"), decodeSHA1("a3"), decodeSHA1("13")

	repo.addEdgeForTest(main0, main1)
	repo.addEdgeForTest(main1, main2)
	repo.addEdgeForTest(main2, main3)
	repo.addEdgeForTest(main3, main4)
	repo.addEdgeForTest(main0, tag0)
	repo.addEdgeForTest(main1, tag1)
	repo.addEdgeForTest(main2, tag2)
	repo.addEdgeForTest(main3, spur3)
	repo.addEdgeForTest(spur3, tag3)
	repo.addTagForTest(tag0, "v1.0.0")
	repo.addTagForTest(tag1, "v1.0.1")
	repo.addTagForTest(tag2, "v1.0.2")
	repo.addTagForTest(tag3, "v1.0.3")
	repo.markBranchHeadForTest(main4, "origin/main")

	repoCache.SetWithTTL(repoURL, repo, 0, time.Hour)
	repoCache.Wait()

	tests := []struct {
		name        string
		req         *pb.AffectedCommitsRequest
		wantCode    int
		wantCommits []SHA1
		wantTags    []string
	}{
		{
			name: "Enabled with default maxLength=1",
			req: &pb.AffectedCommitsRequest{
				Url: repoURL,
				Events: []*pb.Event{
					{EventType: pb.EventType_INTRODUCED, Hash: encodeSHA1(tag0)},
					{EventType: pb.EventType_FIXED, Hash: encodeSHA1(tag2)},
				},
				ConsiderAllBranches:      true,
				ResolveTagSpurIntroduced: true,
				ResolveTagSpurFixed:      true,
			},
			wantCode:    http.StatusOK,
			wantCommits: []SHA1{main0, tag0, main1, tag1, main2},
			wantTags:    []string{"v1.0.0", "v1.0.1"},
		},
		{
			name: "Forces consider_all_branches when unset",
			req: &pb.AffectedCommitsRequest{
				Url: repoURL,
				Events: []*pb.Event{
					{EventType: pb.EventType_INTRODUCED, Hash: encodeSHA1(tag0)},
					{EventType: pb.EventType_FIXED, Hash: encodeSHA1(tag2)},
				},
				ConsiderAllBranches:      false,
				ResolveTagSpurIntroduced: true,
				ResolveTagSpurFixed:      true,
			},
			wantCode:    http.StatusOK,
			wantCommits: []SHA1{main0, tag0, main1, tag1, main2},
			wantTags:    []string{"v1.0.0", "v1.0.1"},
		},
		{
			name: "LastAffected spur keeps tag and stops before next release",
			req: &pb.AffectedCommitsRequest{
				Url: repoURL,
				Events: []*pb.Event{
					{EventType: pb.EventType_INTRODUCED, Hash: encodeSHA1(main0)},
					{EventType: pb.EventType_LAST_AFFECTED, Hash: encodeSHA1(tag2)},
				},
				ConsiderAllBranches:        false,
				ResolveTagSpurLastAffected: true,
			},
			wantCode:    http.StatusOK,
			wantCommits: []SHA1{main0, tag0, main1, tag1, main2, tag2},
			wantTags:    []string{"v1.0.0", "v1.0.1", "v1.0.2"},
		},
		{
			name: "Custom maxLength=2 resolves 2-commit spur",
			req: &pb.AffectedCommitsRequest{
				Url: repoURL,
				Events: []*pb.Event{
					{EventType: pb.EventType_INTRODUCED, Hash: encodeSHA1(tag0)},
					{EventType: pb.EventType_FIXED, Hash: encodeSHA1(tag3)},
				},
				ResolveTagSpurIntroduced: true,
				ResolveTagSpurFixed:      true,
				ResolveTagSpurMaxLength:  2,
			},
			wantCode:    http.StatusOK,
			wantCommits: []SHA1{main0, tag0, main1, tag1, main2, tag2, main3, spur3},
			wantTags:    []string{"v1.0.0", "v1.0.1", "v1.0.2"},
		},
		{
			name: "LIMIT ignores resolve_tag_spur flags",
			req: &pb.AffectedCommitsRequest{
				Url: repoURL,
				Events: []*pb.Event{
					{EventType: pb.EventType_INTRODUCED, Hash: encodeSHA1(main0)},
					{EventType: pb.EventType_LIMIT, Hash: encodeSHA1(main2)},
				},
				ResolveTagSpurIntroduced:   true,
				ResolveTagSpurFixed:        true,
				ResolveTagSpurLastAffected: true,
				ResolveTagSpurMaxLength:    2,
			},
			wantCode:    http.StatusOK,
			wantCommits: []SHA1{main0, main1},
			wantTags:    []string{},
		},
		{
			name: "Disabled uses single-branch mode", // Current default walking method
			req: &pb.AffectedCommitsRequest{
				Url: repoURL,
				Events: []*pb.Event{
					{EventType: pb.EventType_INTRODUCED, Hash: encodeSHA1(tag0)},
					{EventType: pb.EventType_FIXED, Hash: encodeSHA1(tag2)},
				},
				ConsiderAllBranches: false,
			},
			wantCode:    http.StatusOK,
			wantCommits: []SHA1{},
			wantTags:    []string{},
		},
		{
			name: "Negative max length returns 400",
			req: &pb.AffectedCommitsRequest{
				Url: repoURL,
				Events: []*pb.Event{
					{EventType: pb.EventType_INTRODUCED, Hash: encodeSHA1(tag0)},
				},
				ResolveTagSpurIntroduced: true,
				ResolveTagSpurMaxLength:  -1,
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name: "Max length above limit returns 400",
			req: &pb.AffectedCommitsRequest{
				Url: repoURL,
				Events: []*pb.Event{
					{EventType: pb.EventType_INTRODUCED, Hash: encodeSHA1(tag0)},
				},
				ResolveTagSpurIntroduced: true,
				ResolveTagSpurMaxLength:  maxResolveTagSpurLength + 1,
			},
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, err := proto.Marshal(tt.req)
			if err != nil {
				t.Fatalf("failed to marshal request: %v", err)
			}
			req, err := http.NewRequest(http.MethodPost, "/affected-commits", bytes.NewBuffer(body))
			if err != nil {
				t.Fatal(err)
			}
			rr := httptest.NewRecorder()
			affectedCommitsHandler(rr, req)

			if rr.Code != tt.wantCode {
				t.Fatalf("status code = %d, want %d; body = %s", rr.Code, tt.wantCode, rr.Body.String())
			}
			if tt.wantCode != http.StatusOK {
				return
			}

			resp := &pb.AffectedCommitsResponse{}
			if err := proto.Unmarshal(rr.Body.Bytes(), resp); err != nil {
				t.Fatalf("failed to unmarshal response: %v", err)
			}

			gotCommits := make([]SHA1, 0, len(resp.GetCommits()))
			for _, c := range resp.GetCommits() {
				gotCommits = append(gotCommits, SHA1(c.GetHash()))
			}
			if diff := cmp.Diff(tt.wantCommits, gotCommits, cmpSHA1Opts...); diff != "" {
				t.Errorf("commits mismatch (-want +got):\n%s", diff)
			}

			gotTags := make([]string, 0, len(resp.GetTags()))
			for _, tag := range resp.GetTags() {
				gotTags = append(gotTags, tag.GetLabel())
			}
			slices.Sort(gotTags)
			wantTags := slices.Clone(tt.wantTags)
			slices.Sort(wantTags)
			if diff := cmp.Diff(wantTags, gotTags); diff != "" {
				t.Errorf("tags mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
