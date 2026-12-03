package website_test

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/osv.dev/go/internal/models"
	"github.com/google/osv.dev/go/internal/website"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

type richLinterStore struct {
	models.UnimplementedLinterStore

	mu             sync.Mutex
	infos          []models.LinterSourceInfo
	payloads       map[string]string
	fetchCounts    map[string]int
	listInfosCount int
	listErr        error
	fetchErrs      map[string]error
}

func (s *richLinterStore) ListSourceInfos(_ context.Context) ([]models.LinterSourceInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listInfosCount++
	if s.listErr != nil {
		return nil, s.listErr
	}

	return slices.Clone(s.infos), nil
}

func (s *richLinterStore) GetFindings(_ context.Context, source string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fetchCounts != nil {
		s.fetchCounts[source]++
	}
	if s.fetchErrs != nil && s.fetchErrs[source] != nil {
		return nil, s.fetchErrs[source]
	}
	raw, ok := s.payloads[source]
	if !ok {
		return nil, models.ErrNotFound
	}

	return []byte(raw), nil
}

type richSourceRepoStore struct {
	models.UnimplementedSourceRepositoryStore

	names   []string
	iterErr error
}

func (s *richSourceRepoStore) All(_ context.Context) iter.Seq2[*models.SourceRepository, error] {
	return func(yield func(*models.SourceRepository, error) bool) {
		if s.iterErr != nil {
			yield(nil, s.iterErr)
			return
		}
		for _, n := range s.names {
			if !yield(&models.SourceRepository{Name: n}, nil) {
				return
			}
		}
	}
}

type richImportFindingsStore struct {
	models.UnimplementedImportFindingsStore

	findings  map[string]int64
	firstSeen map[string]int64
	err       error
	gate      <-chan struct{}
}

func (s richImportFindingsStore) ListTimestamps(ctx context.Context) (map[string]int64, map[string]int64, error) {
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	if s.err != nil {
		return nil, nil, s.err
	}

	return s.findings, s.firstSeen, nil
}

type linterVulnStore struct {
	models.UnimplementedVulnerabilityStore
}

func (linterVulnStore) GetFull(_ context.Context, id string) (*osvschema.Vulnerability, error) {
	switch id {
	case "DOES-NOT-EXIST":
		return nil, models.ErrNotFound
	case "BACKEND-FAILURE":
		return nil, errors.New("datastore unavailable")
	default:
		return &osvschema.Vulnerability{Id: id, SchemaVersion: "1.6.0", Summary: "Test summary"}, nil
	}
}

func setupLinterTestServer(t *testing.T, ttl time.Duration) (*website.Server, *richLinterStore, *richSourceRepoStore) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)

	linterStore := &richLinterStore{
		infos: []models.LinterSourceInfo{
			{Source: "chainguard", Updated: now.Add(-1 * time.Hour), Generation: 100},
			{Source: "cve-osv", Updated: now.Add(-2 * time.Hour), Generation: 200},
			{Source: "ghsa", Updated: now.Add(-3 * time.Hour), Generation: 300},
		},
		payloads: map[string]string{
			"chainguard": `{
				"tmp/tmp/CGA-1111.json": [{"Code": "RNG:002", "Message": "Overlapping version event"}],
				"tmp/tmp/CGA-2222.json": [
					{"Code": "RNG:001", "Message": "Invalid range"},
					{"Code": "RNG:002", "Message": "Overlapping version event"},
					{"Code": "SCH:001", "Message": "Record does not conform to schema"}
				]
			}`,
			"cve-osv": `{"tmp/tmp/CVE-2026-0001.json": [
				{"Code": "REC:001", "Message": "Invalid Affected"},
				{"Code": "PKG:003", "Message": "Invalid PURL"}
			]}`,
			"ghsa": `{"tmp/tmp/GHSA-aaaa-bbbb-cccc.json": [{"Code": "SCH:001", "Message": "Invalid URL (naïve encoding)"}]}`,
		},
		fetchCounts: make(map[string]int),
		fetchErrs:   make(map[string]error),
	}
	sourceRepos := &richSourceRepoStore{names: []string{"alpine", "chainguard", "cve-osv", "ghsa"}}
	importFindings := richImportFindingsStore{
		findings: map[string]int64{
			"GHSA-aaaa-bbbb-cccc": now.Add(-10 * time.Minute).Unix(),
			"CVE-2026-0001":       now.Add(-30 * time.Minute).Unix(),
			"CGA-2222":            now.Add(-45 * time.Minute).Unix(), // Ties with CGA-1111 to exercise BugID tie-breaking.
			"CGA-1111":            now.Add(-45 * time.Minute).Unix(),
		},
		firstSeen: map[string]int64{
			"GHSA-aaaa-bbbb-cccc": now.Add(-1 * time.Hour).Unix(),
			"CVE-2026-0001":       now.Add(-72 * time.Hour).Unix(),
			"CGA-2222":            now.Add(-96 * time.Hour).Unix(),
			"CGA-1111":            now.Add(-120 * time.Hour).Unix(),
		},
	}

	srv := newTestServer(t, website.Config{
		LinterCacheTTL: ttl,
		Stores: website.Stores{
			Vuln:           linterVulnStore{},
			Linter:         linterStore,
			SourceRepo:     sourceRepos,
			ImportFindings: importFindings,
		},
	})

	return srv, linterStore, sourceRepos
}

func queryLinter(t *testing.T, srv *website.Server, rawQuery string) website.LinterQueryResponse {
	t.Helper()
	target := "/linter-findings/query"
	if rawQuery != "" {
		target += "?" + rawQuery
	}
	req := httptest.NewRequest(http.MethodGet, target, nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s returned status %d: %s", target, rec.Code, rec.Body.String())
	}

	var resp website.LinterQueryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed decoding LinterQueryResponse: %v", err)
	}

	return resp
}

func TestLinterQuery_PaginatedIndexAndEndpoints(t *testing.T) {
	t.Parallel()
	srv, _, _ := setupLinterTestServer(t, 0)

	resp := queryLinter(t, srv, "")
	wantOrder := []string{"GHSA-aaaa-bbbb-cccc", "CVE-2026-0001", "CGA-1111", "CGA-2222"}
	gotOrder := []string{resp.Issues[0].BugID, resp.Issues[1].BugID, resp.Issues[2].BugID, resp.Issues[3].BugID}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("got order %v, want %v", gotOrder, wantOrder)
	}
	if !slices.ContainsFunc(resp.Facets.Sources, func(s website.LinterSourceFacet) bool { return s.Name == "alpine" && s.Count == 0 }) {
		t.Errorf("expected 0-count alpine in facets, got %+v", resp.Facets.Sources)
	}
	if _, err := time.Parse(time.RFC3339, resp.Issues[0].FirstSeen); err != nil {
		t.Errorf("expected RFC3339 FirstSeen on %s, got %q (%v)", resp.Issues[0].BugID, resp.Issues[0].FirstSeen, err)
	}
	if !slices.ContainsFunc(resp.Facets.Rules, func(r website.LinterRuleFacet) bool {
		return r.Code == "RNG:001" && r.Category == "RNG" && r.Count == 1
	}) {
		t.Errorf("expected RNG:001 with category RNG and count 1 in rules facet, got %+v", resp.Facets.Rules)
	}
	// CGA-2222 has both RNG:001 and RNG:002, so RNG category count must be deduplicated per issue (2, not 3).
	if !slices.ContainsFunc(resp.Facets.Categories, func(c website.LinterCategoryFacet) bool { return c.Code == "RNG" && c.Count == 2 }) {
		t.Errorf("expected deduplicated RNG category count=2, got %+v", resp.Facets.Categories)
	}

	sinceDate := time.Now().UTC().Add(-24 * time.Hour).Format("2006-01-02")
	for _, tc := range []struct {
		query     string
		wantTotal int
		wantPage  int
		wantFirst string
	}{
		{"source=chainguard", 2, 1, "CGA-1111"},
		{"source=chainguard&order=asc", 2, 1, "CGA-1111"},
		{"source=ghsa,cve-osv&source_mode=include", 2, 1, "GHSA-aaaa-bbbb-cccc"},
		{"source=chainguard&source_mode=exclude", 2, 1, "GHSA-aaaa-bbbb-cccc"},
		{"source=unknown", 0, 1, ""},
		{"source=unknown&source_mode=exclude", 4, 1, "GHSA-aaaa-bbbb-cccc"},
		{"code=SCH:001", 2, 1, "GHSA-aaaa-bbbb-cccc"},
		{"code=NOPE:999", 0, 1, ""},
		{"code=NOPE:999&rule_mode=exclude", 4, 1, "GHSA-aaaa-bbbb-cccc"},
		{"cat=PKG", 1, 1, "CVE-2026-0001"},
		// Excluding RNG:002 hides CGA-1111 (RNG:002-only) while keeping CGA-2222 (also has RNG:001 and SCH:001).
		{"code=RNG:002&rule_mode=exclude", 3, 1, "GHSA-aaaa-bbbb-cccc"},
		{"cat=RNG&rule_mode=exclude", 3, 1, "GHSA-aaaa-bbbb-cccc"},
		{"code=REC:001", 1, 1, "CVE-2026-0001"},
		{"q=ghsa-aaaa", 1, 1, "GHSA-aaaa-bbbb-cccc"},
		{"q=NAÏVE", 1, 1, "GHSA-aaaa-bbbb-cccc"},
		{"since=24h", 1, 1, "GHSA-aaaa-bbbb-cccc"},
		{"since=" + sinceDate, 1, 1, "GHSA-aaaa-bbbb-cccc"},
		{"since=not-a-date", 4, 1, "GHSA-aaaa-bbbb-cccc"},
		{"sort=bug_id&order=asc", 4, 1, "CGA-1111"},
		{"sort=bug_id&order=desc", 4, 1, "GHSA-aaaa-bbbb-cccc"},
		{"sort=unknown_col", 4, 1, "GHSA-aaaa-bbbb-cccc"},
		{"sort=finding_count&order=desc", 4, 1, "CGA-2222"},
		{"sort=finding_count&page=2&page_size=2", 4, 2, "CGA-1111"},
		{"sort=finding_count&page=99&page_size=2", 4, 2, "CGA-1111"},
		{"sort=first_seen&order=asc", 4, 1, "CGA-1111"},
		{"q=nomatch", 0, 1, ""},
		{"order=asc", 4, 1, "CGA-1111"},
		{"page=2&page_size=2", 4, 2, "CGA-1111"},
		{"page=99&page_size=2", 4, 2, "CGA-1111"},
		{"code=SCH:001&page=99&page_size=1", 2, 2, "CGA-2222"},
		{"source=chainguard&page=737869762948382065&page_size=25", 2, 1, "CGA-1111"},
		{"page=-1&page_size=500", 4, 1, "GHSA-aaaa-bbbb-cccc"},
	} {
		got := queryLinter(t, srv, tc.query)
		if got.Total != tc.wantTotal || got.Page != tc.wantPage {
			t.Errorf("query(%q): got (total=%d, page=%d), want (%d, %d)", tc.query, got.Total, got.Page, tc.wantTotal, tc.wantPage)
		}
		if len(got.Issues) > got.Total {
			t.Errorf("query(%q): got %d issues exceeding total %d", tc.query, len(got.Issues), got.Total)
		}
		if tc.wantFirst != "" && (len(got.Issues) == 0 || got.Issues[0].BugID != tc.wantFirst) {
			t.Errorf("query(%q): got first=%v, want %s", tc.query, got.Issues, tc.wantFirst)
		}
	}

	cross := queryLinter(t, srv, "source=chainguard&code=SCH:001")
	if cross.Total != 1 || cross.Facets.TotalForSources != 2 || cross.Facets.TotalForRules != 2 {
		t.Errorf("unexpected cross-facet totals: %+v", cross)
	}
	if !slices.ContainsFunc(cross.Facets.Categories, func(c website.LinterCategoryFacet) bool { return c.Code == "RNG" && c.Count == 2 }) {
		t.Errorf("expected deduplicated cross-facet RNG category count=2, got %+v", cross.Facets.Categories)
	}

	for _, tc := range []struct {
		path       string
		host       string
		wantStatus int
		wantID     string
	}{
		{"/linter-findings/vuln/CVE-2026-0001", "test.osv.dev", http.StatusOK, "CVE-2026-0001"},
		{"/linter-findings/vuln/SUSE-SU-2023%3A3313-1", "test.osv.dev", http.StatusOK, "SUSE-SU-2023:3313-1"},
		{"/linter-findings/vuln/DOES-NOT-EXIST", "test.osv.dev", http.StatusNotFound, ""},
		{"/linter-findings/vuln/BACKEND-FAILURE", "test.osv.dev", http.StatusInternalServerError, ""},
		{"/linter-findings/vuln/bad$id!", "test.osv.dev", http.StatusNotFound, ""},
		{"/linter-findings/vuln/", "test.osv.dev", http.StatusNotFound, ""},
		{"/linter-findings/query/", "test.osv.dev", http.StatusNotFound, ""},
		{"/linter-findings/query?source=ghsa", "osv.dev", http.StatusFound, ""},
		{"/linter-findings/query?source=ghsa", "api.osv.dev", http.StatusFound, ""},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != tc.wantStatus {
			t.Errorf("GET %s (host %s) = %d, want %d", tc.path, tc.host, rec.Code, tc.wantStatus)
		}
		if tc.wantID != "" && !strings.Contains(rec.Body.String(), `"id":"`+tc.wantID+`"`) {
			t.Errorf("GET %s body missing id %q: %s", tc.path, tc.wantID, rec.Body.String())
		}
	}
}

func TestLinterPageAndRedirectConfig(t *testing.T) {
	t.Parallel()

	tmplBytes, err := os.ReadFile(filepath.Join("..", "..", "..", "website", "frontend3", "src", "templates", "linter", "index.html"))
	if err != nil {
		t.Fatalf("failed reading real linter template: %v", err)
	}
	srv := newTestServer(t, website.Config{
		APIURL: "api.test.osv.dev",
		StaticFS: fstest.MapFS{
			"base.html":   &fstest.MapFile{Data: []byte(`<html>{{ block "content" . }}{{ end }}</html>`)},
			"404.html":    &fstest.MapFile{Data: []byte(`{{ define "content" }}404{{ end }}`)},
			"linter.html": &fstest.MapFile{Data: tmplBytes},
		},
	})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/linter", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `data-api-url="api.test.osv.dev"`) {
		t.Errorf("GET /linter = %d, body missing data-api-url:\n%s", rec.Code, rec.Body.String())
	}

	// RedirectLinterToTest redirects non-osv.dev hosts without initializing or querying LinterStore.
	prodStore := &richLinterStore{fetchCounts: make(map[string]int)}
	prodSrv := newTestServer(t, website.Config{RedirectLinterToTest: true, Stores: website.Stores{Linter: prodStore}})
	prodReq := httptest.NewRequest(http.MethodGet, "/linter-findings/query?source=ghsa", nil)
	prodReq.Host = "osv-website-xyz.a.run.app"
	prodRec := httptest.NewRecorder()
	prodSrv.ServeHTTP(prodRec, prodReq)
	if prodRec.Code != http.StatusFound || prodStore.listInfosCount != 0 {
		t.Errorf("prod redirect = %d (listInfosCount=%d), want 302 and 0 store calls", prodRec.Code, prodStore.listInfosCount)
	}
}

func TestLinterIndex_CachingAndFallbacks(t *testing.T) {
	t.Parallel()
	srv, store, repoStore := setupLinterTestServer(t, 10*time.Millisecond)

	if got := queryLinter(t, srv, ""); got.Total != 4 {
		t.Fatalf("expected 4 initial issues, got %d", got.Total)
	}

	// Unchanged generations after TTL expiry re-check ListSourceInfos without re-fetching payloads.
	time.Sleep(15 * time.Millisecond)
	_ = queryLinter(t, srv, "")
	store.mu.Lock()
	if store.listInfosCount != 2 || store.fetchCounts["cve-osv"] != 1 {
		t.Fatalf("expected listInfosCount=2 and fetchCounts[cve-osv]=1, got %d and %v", store.listInfosCount, store.fetchCounts)
	}
	store.infos[1].Generation = 201
	store.payloads["cve-osv"] = `{
		"tmp/tmp/CVE-2026-0001.json": [{"Code": "REC:001", "Message": "Invalid Affected"}],
		"tmp/tmp/CVE-2026-0002.json": [{"Code": "SCH:001", "Message": "New schema error"}]
	}`
	store.mu.Unlock()

	time.Sleep(15 * time.Millisecond)
	if updated := queryLinter(t, srv, ""); updated.Total != 5 || store.fetchCounts["chainguard"] != 1 || store.fetchCounts["cve-osv"] != 2 {
		t.Fatalf("expected 5 issues and selective fetch after bump, got total=%d counts=%v", updated.Total, store.fetchCounts)
	}

	// Degraded fallbacks: ListSourceInfos outage, GetFindings error, corrupt JSON, and SourceRepository error.
	store.mu.Lock()
	store.listErr = errors.New("GCS list outage")
	store.mu.Unlock()
	time.Sleep(15 * time.Millisecond)
	if stale := queryLinter(t, srv, ""); stale.Total != 5 {
		t.Fatalf("expected stale 5 issues on ListSourceInfos error, got %d", stale.Total)
	}

	store.mu.Lock()
	store.listErr = nil
	store.infos[0].Generation = 101
	store.fetchErrs["chainguard"] = errors.New("GCS 503")
	store.infos[2].Generation = 301
	store.payloads["ghsa"] = `{corrupt-json`
	store.mu.Unlock()
	repoStore.iterErr = errors.New("datastore iterator timeout")

	time.Sleep(15 * time.Millisecond)
	degraded := queryLinter(t, srv, "")
	if degraded.Total != 5 || !slices.ContainsFunc(degraded.Facets.Sources, func(s website.LinterSourceFacet) bool { return s.Name == "alpine" }) {
		t.Fatalf("expected cached findings and sources preserved on partial errors, got total=%d facets=%+v", degraded.Total, degraded.Facets.Sources)
	}

	// Cold-start failure with no prior snapshot returns 500.
	coldFailSrv := newTestServer(t, website.Config{Stores: website.Stores{Linter: &richLinterStore{listErr: errors.New("down")}}})
	coldRec := httptest.NewRecorder()
	coldFailSrv.ServeHTTP(coldRec, httptest.NewRequest(http.MethodGet, "/linter-findings/query", nil))
	if coldRec.Code != http.StatusInternalServerError {
		t.Errorf("cold-start failure status = %d, want 500", coldRec.Code)
	}
}

func TestLinterIndex_AsyncTimestampEnrichment(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	gcsUpdated := now.Add(-6 * time.Hour)
	enrichedTime := now.Add(-5 * time.Minute)
	recentFS := now.Add(-1 * time.Hour)
	oldFS := now.Add(-72 * time.Hour)
	gate := make(chan struct{})

	srv := newTestServer(t, website.Config{
		Stores: website.Stores{
			Linter: &richLinterStore{
				infos: []models.LinterSourceInfo{{Source: "ghsa", Updated: gcsUpdated, Generation: 10}},
				payloads: map[string]string{"ghsa": `{
					"tmp/GHSA-recent.json": [{"Code": "SCH:001", "Message": "bad json"}],
					"tmp/GHSA-older.json":  [{"Code": "SCH:001", "Message": "bad json"}]
				}`},
			},
			ImportFindings: richImportFindingsStore{
				gate: gate,
				findings: map[string]int64{
					"GHSA-recent": enrichedTime.Unix(),
					"GHSA-older":  enrichedTime.Add(-1 * time.Minute).Unix(),
				},
				firstSeen: map[string]int64{
					"GHSA-recent": recentFS.Unix(),
					"GHSA-older":  oldFS.Unix(),
				},
			},
		},
	})

	// While enrichment is warming (!timestampsReady), since=24h must not filter out unenriched issues.
	cold := queryLinter(t, srv, "since=24h")
	if cold.TimestampsReady || cold.Total != 2 || cold.Issues[0].LastAttempt != gcsUpdated.Format(time.RFC3339) {
		t.Fatalf("unexpected cold-start response: ready=%v total=%d lastAttempt=%q", cold.TimestampsReady, cold.Total, cold.Issues[0].LastAttempt)
	}

	close(gate)
	enriched := false
	for range 100 {
		res := queryLinter(t, srv, "since=24h")
		if res.TimestampsReady {
			if res.Total != 1 || res.Issues[0].BugID != "GHSA-recent" ||
				res.Issues[0].LastAttempt != enrichedTime.Format(time.RFC3339) ||
				res.Issues[0].FirstSeen != recentFS.Format(time.RFC3339) {
				t.Fatalf("unexpected enriched since=24h response: %+v", res)
			}
			enriched = true

			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !enriched {
		t.Fatal("timed out waiting for background ImportFindings timestamp enrichment")
	}

	// Degraded fallback when ImportFindingsStore.ListTimestamps fails.
	errSrv := newTestServer(t, website.Config{
		Stores: website.Stores{
			Linter: &richLinterStore{
				infos:    []models.LinterSourceInfo{{Source: "ghsa", Updated: gcsUpdated, Generation: 10}},
				payloads: map[string]string{"ghsa": `{"tmp/GHSA-err.json": [{"Code": "SCH:001", "Message": "bad json"}]}`},
			},
			ImportFindings: richImportFindingsStore{err: errors.New("datastore timeout")},
		},
	})
	if fallback := queryLinter(t, errSrv, "since=24h"); fallback.TimestampsReady || fallback.Total != 1 || fallback.Issues[0].LastAttempt != gcsUpdated.Format(time.RFC3339) {
		t.Fatalf("expected unenriched GCS fallback on ListTimestamps error, got %+v", fallback)
	}
}

func TestLinterQuery_MissingFirstSeenSortsLast(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	newFS := now.Add(-1 * time.Hour)
	oldFS := now.Add(-48 * time.Hour)
	linterStore := &richLinterStore{
		infos: []models.LinterSourceInfo{{Source: "ghsa", Generation: 1}},
		payloads: map[string]string{
			"ghsa": `{
				"tmp/tmp/GHSA-new.json": [{"Code": "SCH:001", "Message": "a"}],
				"tmp/tmp/GHSA-old.json": [{"Code": "SCH:001", "Message": "b"}],
				"tmp/tmp/GHSA-zero.json": [{"Code": "LEGACY_RULE", "Message": "c"}]
			}`,
		},
	}
	srv := newTestServer(t, website.Config{
		Stores: website.Stores{
			Linter: linterStore,
			ImportFindings: richImportFindingsStore{
				findings: map[string]int64{
					"GHSA-new":  now.Unix(),
					"GHSA-old":  now.Unix(),
					"GHSA-zero": now.Unix(),
				},
				firstSeen: map[string]int64{
					"GHSA-new": newFS.Unix(),
					"GHSA-old": oldFS.Unix(),
					// GHSA-zero intentionally has zero FirstSeen
				},
			},
		},
	})

	desc := queryLinter(t, srv, "sort=first_seen&order=desc")
	if got := []string{desc.Issues[0].BugID, desc.Issues[1].BugID, desc.Issues[2].BugID}; !slices.Equal(got, []string{"GHSA-new", "GHSA-old", "GHSA-zero"}) {
		t.Errorf("sort=first_seen desc = %v, want [GHSA-new GHSA-old GHSA-zero]", got)
	}
	if desc.Issues[0].FirstSeen != newFS.Format(time.RFC3339) || desc.Issues[1].FirstSeen != oldFS.Format(time.RFC3339) || desc.Issues[2].FirstSeen != "" {
		t.Errorf("unexpected FirstSeen serialization: %+v", desc.Issues)
	}
	if !slices.ContainsFunc(desc.Facets.Categories, func(c website.LinterCategoryFacet) bool { return c.Code == "OTHER" && c.Count == 1 }) {
		t.Errorf("expected OTHER category fallback for unprefixed rule code, got %+v", desc.Facets.Categories)
	}

	asc := queryLinter(t, srv, "sort=first_seen&order=asc")
	if got := []string{asc.Issues[0].BugID, asc.Issues[1].BugID, asc.Issues[2].BugID}; !slices.Equal(got, []string{"GHSA-old", "GHSA-new", "GHSA-zero"}) {
		t.Errorf("sort=first_seen asc = %v, want [GHSA-old GHSA-new GHSA-zero]", got)
	}
}

func TestLinterQuery_RuleLabels(t *testing.T) {
	t.Parallel()

	srv := newTestServer(t, website.Config{
		Stores: website.Stores{
			Linter: &richLinterStore{
				infos: []models.LinterSourceInfo{{Source: "ghsa", Generation: 1}},
				payloads: map[string]string{
					"ghsa": `{
						"tmp/tmp/GHSA-all.json": [
							{"Code": "SCH:001", "Message": "schema"},
							{"Code": "REC:001", "Message": "affected"},
							{"Code": "REC:002", "Message": "aliases"},
							{"Code": "REC:003", "Message": "upstream"},
							{"Code": "REC:004", "Message": "related"},
							{"Code": "REC:005", "Message": "id"},
							{"Code": "REC:006", "Message": "ref ids"},
							{"Code": "REC:007", "Message": "timestamps"},
							{"Code": "REC:008", "Message": "versions"},
							{"Code": "RNG:001", "Message": "introduced"},
							{"Code": "RNG:002", "Message": "distinct"},
							{"Code": "RNG:004", "Message": "ordered"},
							{"Code": "PKG:001", "Message": "pkg"},
							{"Code": "PKG:002", "Message": "ver"},
							{"Code": "PKG:003", "Message": "purl"},
							{"Code": "COMMIT:001", "Message": "commit"},
							{"Code": "CVE:001", "Message": "cve"},
							{"Code": "DEL:001", "Message": "del"},
							{"Code": "CUSTOM:999", "Message": "unknown"}
						]
					}`,
				},
			},
		},
	})

	resp := queryLinter(t, srv, "")
	gotLabels := make(map[string]string, len(resp.Facets.Rules))
	for _, r := range resp.Facets.Rules {
		gotLabels[r.Code] = r.Label
	}

	wantLabels := map[string]string{
		"SCH:001":    "Invalid JSON / Schema",
		"REC:001":    "Missing Affected Data",
		"REC:002":    "Duplicate / Self-Referencing Aliases",
		"REC:003":    "Duplicate / Conflicting Upstream",
		"REC:004":    "Duplicate / Self-Referencing Related",
		"REC:005":    "Invalid Record ID Characters",
		"REC:006":    "Invalid Alias / Upstream / Related IDs",
		"REC:007":    "Published / Withdrawn After Modified",
		"REC:008":    "Missing Package Ranges / Versions",
		"RNG:001":    "Missing Introduced Event",
		"RNG:002":    "Overlapping / Invalid Range Events",
		"RNG:004":    "Range End Before Introduced",
		"PKG:001":    "Package Not Found in Registry",
		"PKG:002":    "Package Versions Not Found",
		"PKG:003":    "Invalid Package PURL",
		"COMMIT:001": "Invalid Commit",
		"CVE:001":    "Bad Aliased CVE",
		"DEL:001":    "Deleted Record",
		"CUSTOM:999": "CUSTOM:999",
	}

	for code, want := range wantLabels {
		if got := gotLabels[code]; got != want {
			t.Errorf("ruleLabel(%q) = %q, want %q", code, got, want)
		}
	}
}

func TestLinterQuery_ProviderSuppressions(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)

	linterStore := &richLinterStore{
		infos: []models.LinterSourceInfo{
			{Source: "chainguard", Updated: now.Add(-1 * time.Hour), Generation: 1},
			{Source: "ghsa", Updated: now.Add(-2 * time.Hour), Generation: 1},
			{Source: "suse", Updated: now.Add(-3 * time.Hour), Generation: 1},
		},
		payloads: map[string]string{
			"chainguard": `{
				"tmp/CGA-ZERO-ONLY.json": [
					{"Code": "RNG:002", "Message": "overlapping event: \"0\""},
					{"Code": "RNG:002", "Message": "overlapping event: \"0\""}
				],
				"tmp/CGA-MIXED.json": [
					{"Code": "RNG:002", "Message": "overlapping event: \"0\""},
					{"Code": "SCH:001", "Message": "Record does not conform to schema"}
				],
				"tmp/CGA-REAL-OVERLAP.json": [
					{"Code": "RNG:002", "Message": "overlapping event: \"1.2.3\""}
				]
			}`,
			"ghsa": `{
				"tmp/GHSA-ZERO.json": [
					{"Code": "RNG:002", "Message": "overlapping event: \"0\""}
				],
				"tmp/GHSA-PRETAGGED.json": [
					{"Code": "PKG:001", "Message": "package not found", "Suppressed": true, "SuppressedReason": "Custom worker tag"}
				]
			}`,
			"suse": `{
				"tmp/SUSE-SU-2024:0100-1.json": [
					{"Code": "REC:003", "Message": "Invalid Upstream: upstream should not contain related IDs"}
				],
				"tmp/openSUSE-SU-2024:0200-1.json": [
					{"Code": "REC:003", "Message": "Invalid Upstream: upstream should not contain related IDs"}
				]
			}`,
		},
	}

	srv := newTestServer(t, website.Config{
		Stores: website.Stores{
			Linter:     linterStore,
			SourceRepo: &richSourceRepoStore{names: []string{"chainguard", "ghsa", "suse"}},
		},
	})

	// 1. Default query excludes suppressed findings and fully-suppressed issues.
	def := queryLinter(t, srv, "sort=bug_id&order=asc")
	if def.SuppressedFindings != 6 || def.SuppressedIssues != 5 {
		t.Fatalf("got suppressed=(findings=%d, issues=%d), want (6, 5)", def.SuppressedFindings, def.SuppressedIssues)
	}
	wantDefaultIDs := []string{"CGA-MIXED", "CGA-REAL-OVERLAP", "GHSA-ZERO"}
	gotDefaultIDs := make([]string, 0, len(def.Issues))
	for _, iss := range def.Issues {
		gotDefaultIDs = append(gotDefaultIDs, iss.BugID)
	}
	if !slices.Equal(gotDefaultIDs, wantDefaultIDs) {
		t.Fatalf("default issues = %v, want %v", gotDefaultIDs, wantDefaultIDs)
	}
	// CGA-MIXED should only expose SCH:001 when suppressed findings are hidden.
	if !slices.Equal(def.Issues[0].Codes, []string{"SCH:001"}) || len(def.Issues[0].Details) != 1 {
		t.Errorf("expected CGA-MIXED to only expose SCH:001 by default, got %+v", def.Issues[0])
	}
	// RNG:002 count in default facets should be 2 (CGA-REAL-OVERLAP + GHSA-ZERO), excluding CGA-ZERO-ONLY and CGA-MIXED.
	if !slices.ContainsFunc(def.Facets.Rules, func(r website.LinterRuleFacet) bool {
		return r.Code == "RNG:002" && r.Count == 2
	}) {
		t.Errorf("expected default RNG:002 facet count=2, got %+v", def.Facets.Rules)
	}
	// SUSE should have 0 active issues by default.
	if !slices.ContainsFunc(def.Facets.Sources, func(s website.LinterSourceFacet) bool {
		return s.Name == "suse" && s.Count == 0
	}) {
		t.Errorf("expected default suse facet count=0, got %+v", def.Facets.Sources)
	}

	// 2. include_suppressed=true includes all 7 issues and surfaces Suppressed + SuppressedReason metadata.
	all := queryLinter(t, srv, "include_suppressed=true&sort=bug_id&order=asc")
	if all.Total != 7 {
		t.Fatalf("include_suppressed=true total = %d, want 7", all.Total)
	}
	var cgaMixed, ghsaPretagged *website.LinterIssueSummary
	for i := range all.Issues {
		switch all.Issues[i].BugID {
		case "CGA-MIXED":
			cgaMixed = &all.Issues[i]
		case "GHSA-PRETAGGED":
			ghsaPretagged = &all.Issues[i]
		}
	}
	if cgaMixed == nil || !slices.Equal(cgaMixed.Codes, []string{"RNG:002", "SCH:001"}) || len(cgaMixed.Details) != 2 {
		t.Fatalf("expected CGA-MIXED with both RNG:002 and SCH:001 when include_suppressed=true, got %+v", cgaMixed)
	}
	if !cgaMixed.Details[0].Suppressed || cgaMixed.Details[0].SuppressedReason == "" || cgaMixed.Details[1].Suppressed {
		t.Errorf("unexpected CGA-MIXED detail suppression metadata: %+v", cgaMixed.Details)
	}
	if ghsaPretagged == nil || len(ghsaPretagged.Details) != 1 || !ghsaPretagged.Details[0].Suppressed || ghsaPretagged.Details[0].SuppressedReason != "Custom worker tag" {
		t.Errorf("expected pre-tagged GCS suppression preserved on GHSA-PRETAGGED, got %+v", ghsaPretagged)
	}
}
