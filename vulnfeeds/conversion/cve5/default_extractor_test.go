package cve5

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/osv.dev/vulnfeeds/git"
	"github.com/google/osv.dev/vulnfeeds/models"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestCVEToOSV_RateLimitOnTagRefPreservesError(t *testing.T) {
	gitterServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tags" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer gitterServer.Close()
	t.Setenv("GITTER_HOST", gitterServer.URL)

	mockClient := &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host == "github.com" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       http.NoBody,
					Request:    req,
				}, nil
			}

			return http.DefaultTransport.RoundTrip(req)
		}),
	}

	const mainRepo = "https://github.com/example/consult-llm"
	const tagRepoRef = "https://github.com/example/consult-llm-mcp/releases/tag/v2.5.4"

	cache := &git.InMemoryRepoTagsCache{}
	cache.SetCanonicalLink(mainRepo, mainRepo)
	cache.Set(mainRepo, git.RepoTagsMap{
		NormalizedTag: map[string]git.NormalizedTag{
			"2-5-0": {
				OriginalTag:        "v2.5.0",
				Commit:             "1111111111111111111111111111111111111111",
				MatchesVersionText: true,
			},
			"2-5-3": {
				OriginalTag:        "v2.5.3",
				Commit:             "2222222222222222222222222222222222222222",
				MatchesVersionText: true,
			},
		},
	})

	cve := models.CVE5{
		Metadata: models.CVE5Metadata{
			CVEID:             "CVE-2026-5125",
			State:             "PUBLISHED",
			AssignerShortName: "example",
			DatePublished:     "2026-01-01T00:00:00Z",
			DateUpdated:       "2026-01-02T00:00:00Z",
		},
		Containers: struct {
			CNA models.CNA   `json:"cna"`
			ADP []models.CNA `json:"adp,omitempty"`
		}{
			CNA: models.CNA{
				Affected: []models.Affected{
					{
						Vendor:  "example",
						Product: "consult-llm",
						Versions: []models.Versions{
							{
								Version:         "2.5.0",
								LessThanOrEqual: "2.5.3",
								Status:          "affected",
								VersionType:     "semver",
							},
						},
					},
				},
				References: []models.Reference{
					{URL: mainRepo},
					{URL: mainRepo + "/commit/3333333333333333333333333333333333333333"},
					{URL: tagRepoRef},
				},
			},
		},
	}

	_, metrics := CVEToOSV(cve, "", cache, mockClient)

	if metrics.ResolvedRangesCount == 0 {
		t.Fatalf("expected AFFECTED_FIELD ranges to resolve from cache, got ResolvedRangesCount=0")
	}
	if metrics.Outcome != models.Error {
		t.Fatalf("CVEToOSV() Outcome = %v, want Error (even when ResolvedRangesCount=%d)", metrics.Outcome, metrics.ResolvedRangesCount)
	}
	if metrics.Outcome.ShouldEmit(false) {
		t.Errorf("Outcome.ShouldEmit(false) = true for Error outcome, want false")
	}
}
