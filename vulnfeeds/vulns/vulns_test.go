package vulns

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"
	"github.com/google/osv.dev/vulnfeeds/models"
	"github.com/google/osv.dev/vulnfeeds/utility"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/testing/protocmp"
)

func TestClassifyReferenceLink(t *testing.T) {
	tables := []struct {
		refLink string
		refTag  string
		refType osvschema.Reference_Type
	}{
		{"https://example.com", "", osvschema.Reference_WEB},
		{"https://github.com/google/osv.dev/commit/cd4e934d0527e5010e373e7fed54ef5daefba2f5", "", osvschema.Reference_FIX},
		{"https://github.com/advisories/GHSA-fr26-qjc8-mvjx", "", osvschema.Reference_ADVISORY},
		{"https://github.com/dpgaspar/Flask-AppBuilder/security/advisories/GHSA-624f-cqvr-3qw4", "", osvschema.Reference_ADVISORY},
		{"https://github.com/Netflix/lemur/issues/117", "", osvschema.Reference_REPORT},
		{"https://snyk.io/vuln/SNYK-PYTHON-TRYTOND-1730329", "", osvschema.Reference_ADVISORY},
		{"https://nvd.nist.gov/vuln/detail/CVE-2021-23336", "", osvschema.Reference_ADVISORY},
		{"https://github.com/CVEProject/cvelistV5/blob/545d1041e7c903230240d4c5f86550d266784f99/cves/2025/10xxx/CVE-2025-10316.json", "", osvschema.Reference_ADVISORY},
		{"https://www.debian.org/security/2021/dsa-4878", "", osvschema.Reference_ADVISORY},
		{"https://usn.ubuntu.com/usn/usn-4661-1", "", osvschema.Reference_ADVISORY},
		{"http://www.ubuntu.com/usn/USN-2915-2", "", osvschema.Reference_ADVISORY},
		{"https://ubuntu.com/security/notices/USN-5124-1", "", osvschema.Reference_ADVISORY},
		{"http://rhn.redhat.com/errata/RHSA-2016-0504.html", "", osvschema.Reference_ADVISORY},
		{"https://access.redhat.com/errata/RHSA-2017:1499", "", osvschema.Reference_ADVISORY},
		{"https://security.gentoo.org/glsa/202003-45", "", osvschema.Reference_ADVISORY},
		{"https://pypi.org/project/flask", "", osvschema.Reference_PACKAGE},
		{"https://bugzilla.redhat.com/show_bug.cgi?id=684877", "", osvschema.Reference_REPORT},
		{"https://github.com/log4js-node/log4js-node/pull/1141/commits/8042252861a1b65adb66931fdf702ead34fa9b76", "Patch", osvschema.Reference_FIX},

		// Test CVEList V5 tags
		{"https://example.com", "vendor-advisory", osvschema.Reference_ADVISORY},
		{"https://example.com", "mailing-list", osvschema.Reference_ARTICLE},
		{"https://example.com", "issue-tracking", osvschema.Reference_REPORT},
		{"https://example.com", "technical-description", osvschema.Reference_ARTICLE},
		{"https://example.com", "exploit", osvschema.Reference_EVIDENCE},
		{"https://example.com", "permissions-required", osvschema.Reference_REPORT},
		{"https://example.com", "release-notes", osvschema.Reference_ADVISORY},

		// Test case insensitive matching
		{"https://example.com", "PATCH", osvschema.Reference_FIX},
		{"https://example.com", "Vendor-Advisory", osvschema.Reference_ADVISORY},

		// Test Git repository links
		{"https://github.com/user/repo", "", osvschema.Reference_PACKAGE},
		{"https://github.com/user/repo/pull/123", "", osvschema.Reference_FIX},
		{"https://github.com/user/repo/releases", "", osvschema.Reference_PACKAGE},
		{"https://gitlab.com/user/repo", "", osvschema.Reference_PACKAGE},
		{"https://gitlab.com/user/repo/commit/abc123", "", osvschema.Reference_FIX},
		{"https://gitlab.com/user/repo/issues/45", "", osvschema.Reference_REPORT},
		{"https://gitlab.com/user/repo/merge_requests/67", "", osvschema.Reference_FIX},
		{"https://bitbucket.org/user/repo", "", osvschema.Reference_PACKAGE},
		{"https://bitbucket.org/user/repo/commits/abc123", "", osvschema.Reference_FIX},
		{"https://bitbucket.org/user/repo/issues/89", "", osvschema.Reference_REPORT},
	}

	for _, table := range tables {
		refType := ClassifyReferenceLink(table.refLink, table.refTag)
		if refType != table.refType {
			t.Errorf("ClassifyReferenceLink for %s was incorrect, got: %s, expected: %s.", table.refLink, refType, table.refType)
		}
	}
}

func TestClassifyReferences(t *testing.T) {
	testcases := []struct {
		refData    []models.Reference
		references []*osvschema.Reference
	}{
		{
			refData: []models.Reference{
				{
					Source: "https://example.com", Tags: []string{"MISC"}, URL: "https://example.com",
				},
			},
			references: []*osvschema.Reference{{Url: "https://example.com", Type: osvschema.Reference_WEB}},
		},
		{
			refData: []models.Reference{
				{
					Source: "https://github.com/Netflix/lemur/issues/117", URL: "https://github.com/Netflix/lemur/issues/117", Tags: []string{"MISC", "Issue Tracking"},
				},
			},
			references: []*osvschema.Reference{{Url: "https://github.com/Netflix/lemur/issues/117", Type: osvschema.Reference_REPORT}},
		},
		{
			refData: []models.Reference{
				{
					Source: "https://github.com/curl/curl/issues/9271", URL: "https://github.com/curl/curl/issues/9271", Tags: []string{"MISC", "Exploit", "Issue Tracking", "Third Party Advisory"},
				},
			},
			references: []*osvschema.Reference{
				{Url: "https://github.com/curl/curl/issues/9271", Type: osvschema.Reference_REPORT},
			},
		},
		{
			refData: []models.Reference{
				{
					Source: "https://gitlab.com/gitlab-org/gitlab/-/issues/517693", URL: "https://gitlab.com/gitlab-org/gitlab/-/issues/517693", Tags: []string{"issue-tracking", "permissions-required"},
				},
			},
			references: []*osvschema.Reference{
				{Url: "https://gitlab.com/gitlab-org/gitlab/-/issues/517693", Type: osvschema.Reference_REPORT},
			},
		},
		{
			refData: []models.Reference{
				{
					Source: "https://security.gentoo.org/glsa/202307-01", URL: "https://security.gentoo.org/glsa/202307-01", Tags: []string{"vendor-advisory"},
				},
			},
			references: []*osvschema.Reference{
				{Url: "https://security.gentoo.org/glsa/202307-01", Type: osvschema.Reference_ADVISORY},
			},
		},
		{
			refData: []models.Reference{
				{
					Source: "http://www.openwall.com/lists/oss-security/2023/07/20/1", URL: "http://www.openwall.com/lists/oss-security/2023/07/20/1", Tags: []string{"mailing-list"},
				},
			},
			references: []*osvschema.Reference{
				{Url: "http://www.openwall.com/lists/oss-security/2023/07/20/1", Type: osvschema.Reference_ARTICLE},
			},
		},
		{
			refData: []models.Reference{
				{
					Source: "https://example.com/some/valid/link", URL: "https://example.com/some/valid/link", Tags: []string{"mailing-list"},
				},
				{
					Source: "https://example.com/some/invalid/link", URL: "", Tags: []string{"mailing-list"},
				},
			},
			references: []*osvschema.Reference{
				{Url: "https://example.com/some/valid/link", Type: osvschema.Reference_ARTICLE},
			},
		},
		{
			refData: []models.Reference{
				{
					URL: "git://git@gitlab.com:gitlab-org/gitlab.git",
				},
				{
					URL: "git@github.com:org/repo.git",
				},
				{
					URL: "not-a-valid-uri",
				},
				{
					URL: "https://example.com/foo\\bar",
				},
			},
			references: []*osvschema.Reference{
				{Url: "https://github.com/org/repo.git", Type: osvschema.Reference_PACKAGE},
				{Url: "https://gitlab.com/gitlab-org/gitlab.git", Type: osvschema.Reference_PACKAGE},
			},
		},
		{
			refData: []models.Reference{
				{
					URL: "git://git@gitlab.com:gitlab-org/gitlab.git",
				},
				{
					URL:  "https://gitlab.com/gitlab-org/gitlab.git",
					Tags: []string{"patch"},
				},
			},
			references: []*osvschema.Reference{
				{Url: "https://gitlab.com/gitlab-org/gitlab.git", Type: osvschema.Reference_FIX},
			},
		},
	}
	for _, tc := range testcases {
		references := ClassifyReferences(tc.refData)
		sort.SliceStable(tc.references, func(i, j int) bool {
			return tc.references[i].GetType() < tc.references[j].GetType()
		})
		if !reflect.DeepEqual(references, tc.references) {
			t.Errorf("ClassifyReferences for %+v was incorrect, got: %+v, expected: %+v", tc.refData, references, tc.references)
		}
	}
}

func TestNormalizeReferenceURL(t *testing.T) {
	tests := []struct {
		name   string
		rawURL string
		want   string
		wantOK bool
	}{
		{
			name:   "valid https url",
			rawURL: "https://gitlab.com/gitlab-org/gitlab/-/issues/517693",
			want:   "https://gitlab.com/gitlab-org/gitlab/-/issues/517693",
			wantOK: true,
		},
		{
			name:   "valid git scheme url",
			rawURL: "git://git.gnupg.org/libksba.git",
			want:   "git://git.gnupg.org/libksba.git",
			wantOK: true,
		},
		{
			name:   "valid ssh url with numeric port",
			rawURL: "ssh://git@github.com:22/org/repo.git",
			want:   "ssh://git@github.com:22/org/repo.git",
			wantOK: true,
		},
		{
			name:   "malformed git scheme with scp syntax",
			rawURL: "git://git@gitlab.com:gitlab-org/gitlab.git",
			want:   "https://gitlab.com/gitlab-org/gitlab.git",
			wantOK: true,
		},
		{
			name:   "malformed ssh scheme with scp syntax",
			rawURL: "ssh://git@github.com:org/repo.git",
			want:   "https://github.com/org/repo.git",
			wantOK: true,
		},
		{
			name:   "malformed git+ssh scheme with scp syntax",
			rawURL: "git+ssh://git@gitlab.com:gitlab-org/gitlab.git",
			want:   "https://gitlab.com/gitlab-org/gitlab.git",
			wantOK: true,
		},
		{
			name:   "malformed git scheme with digit-prefixed org",
			rawURL: "git://git@github.com:1password/repo.git",
			want:   "https://github.com/1password/repo.git",
			wantOK: true,
		},
		{
			name:   "bare scp git url",
			rawURL: "git@github.com:org/repo.git",
			want:   "https://github.com/org/repo.git",
			wantOK: true,
		},
		{
			name:   "bare scp git url with numeric org",
			rawURL: "git@github.com:123/repo.git",
			want:   "https://github.com/123/repo.git",
			wantOK: true,
		},
		{
			name:   "trims surrounding whitespace",
			rawURL: "  https://example.com/advisory  ",
			want:   "https://example.com/advisory",
			wantOK: true,
		},
		{
			name:   "empty string",
			rawURL: "",
			want:   "",
			wantOK: false,
		},
		{
			name:   "whitespace only",
			rawURL: "   ",
			want:   "",
			wantOK: false,
		},
		{
			name:   "missing scheme",
			rawURL: "example.com/advisory",
			want:   "",
			wantOK: false,
		},
		{
			name:   "invalid port",
			rawURL: "https://example.com:notaport/advisory",
			want:   "",
			wantOK: false,
		},
		{
			name:   "contains backslash",
			rawURL: `https://example.com/foo\bar`,
			want:   "",
			wantOK: false,
		},
		{
			name:   "bare scp git url with leading slash",
			rawURL: "git@github.com:/org/repo.git",
			want:   "https://github.com/org/repo.git",
			wantOK: true,
		},
		{
			name:   "scp git url with invalid backslash after rewrite",
			rawURL: `git@github.com:org/foo\bar`,
			want:   "",
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := NormalizeReferenceURL(tc.rawURL)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("NormalizeReferenceURL(%q) = (%q, %v), want (%q, %v)", tc.rawURL, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func loadTestData2(cveName string) models.Vulnerability {
	fileName := fmt.Sprintf("../test_data/nvdcve-2.0/%s.json", cveName)
	file, err := os.Open(fileName)
	if err != nil {
		log.Fatalf("Failed to load test data from %q", fileName)
	}
	var nvdCves models.CVEAPIJSON20Schema
	err = json.NewDecoder(file).Decode(&nvdCves)
	if err != nil {
		log.Fatalf("Failed to decode %q: %+v", fileName, err)
	}
	for _, vulnerability := range nvdCves.Vulnerabilities {
		if string(vulnerability.CVE.ID) == cveName {
			return vulnerability
		}
	}
	log.Fatalf("test data doesn't contain %q", cveName)

	return models.Vulnerability{}
}

func TestExtractAliases(t *testing.T) {
	cve202236037 := loadTestData2("CVE-2022-36037")
	cve202236749 := loadTestData2("CVE-2022-36749")
	cve202447177 := loadTestData2("CVE-2024-47177")

	tests := []struct {
		name            string
		id              models.CVEID
		cveID           models.CVEID
		refs            []models.Reference
		expectedAliases []string
		expectedRelated []string
	}{
		{
			name:            "CVE-2022-36037 single GHSA alias",
			id:              cve202236037.CVE.ID,
			cveID:           cve202236037.CVE.ID,
			refs:            cve202236037.CVE.References,
			expectedAliases: []string{"GHSA-3f89-869f-5w76"},
			expectedRelated: []string{},
		},
		{
			name:            "CVE-2022-36749 no aliases",
			id:              cve202236749.CVE.ID,
			cveID:           cve202236749.CVE.ID,
			refs:            cve202236749.CVE.References,
			expectedAliases: []string{},
			expectedRelated: []string{},
		},
		{
			name:            "CVE-2024-47177 multiple GHSAs go to related",
			id:              cve202447177.CVE.ID,
			cveID:           cve202447177.CVE.ID,
			refs:            cve202447177.CVE.References,
			expectedAliases: []string{},
			expectedRelated: []string{"GHSA-7xfx-47qg-grp6", "GHSA-p9rh-jxmq-gq47", "GHSA-rj88-6mr5-rcw8", "GHSA-w63j-6g73-wmg5"},
		},
		{
			name:  "CVE-2020-7647 percent-encoded trailing commas rejected",
			id:    "CVE-2020-7647",
			cveID: "CVE-2020-7647",
			refs: []models.Reference{
				{URL: "https://snyk.io/vuln/SNYK-JAVA-IOJOOBY-568806%2C"},
				{URL: "https://snyk.io/vuln/SNYK-JAVA-ORGJOOBY-568807%2C"},
				{URL: "https://github.com/jooby-project/jooby/commit/34f526028e6cd0652125baa33936ffb6a8a4a009"},
			},
			expectedAliases: []string{},
			expectedRelated: []string{},
		},
		{
			name:  "Single Snyk URL with literal trailing comma rejected",
			id:    "CVE-2020-7647",
			cveID: "CVE-2020-7647",
			refs: []models.Reference{
				{URL: "https://snyk.io/vuln/SNYK-JAVA-IOJOOBY-568806,"},
			},
			expectedAliases: []string{},
			expectedRelated: []string{},
		},
		{
			name:  "Valid Snyk URL extracted as alias",
			id:    "CVE-2020-7647",
			cveID: "CVE-2020-7647",
			refs: []models.Reference{
				{URL: "https://snyk.io/vuln/SNYK-JAVA-IOJOOBY-568806"},
			},
			expectedAliases: []string{"SNYK-JAVA-IOJOOBY-568806"},
			expectedRelated: []string{},
		},
		{
			name:  "Mix of valid and malformed Snyk URLs keeps only valid ID",
			id:    "CVE-2020-7647",
			cveID: "CVE-2020-7647",
			refs: []models.Reference{
				{URL: "https://snyk.io/vuln/SNYK-JAVA-IOJOOBY-568806"},
				{URL: "https://snyk.io/vuln/SNYK-JAVA-ORGJOOBY-568807%2C"},
			},
			expectedAliases: []string{"SNYK-JAVA-IOJOOBY-568806"},
			expectedRelated: []string{},
		},
		{
			name:  "Invalid characters in GHSA and Snyk URLs rejected",
			id:    "CVE-2025-0001",
			cveID: "CVE-2025-0001",
			refs: []models.Reference{
				{URL: "https://github.com/advisories/GHSA-fr26-qjc8-mvjx,"},
				{URL: "https://github.com/advisories/GHSA-fr26-qjc8-mvjx%2C"},
				{URL: "https://github.com/org/repo/security/advisories/GHSA-624f-cqvr-3qw4%20"},
				{URL: "https://github.com/advisories/GHSA-fr26-qjc8-mvjx)"},
				{URL: "https://snyk.io/vuln/SNYK-JAVA-IOJOOBY-568806;"},
				{URL: "https://snyk.io/vuln/SNYK-JAVA-IOJOOBY-568806%0A"},
				{URL: "https://snyk.io/vuln/SNYK-JAVA-IOJOOBY-568806%252C"},
				{URL: "https://snyk.io/vuln/SNYK-JAVA-IOJOOBY-568806é"},
			},
			expectedAliases: []string{},
			expectedRelated: []string{},
		},
		{
			name:  "All permitted OSV ID characters accepted",
			id:    "CVE-2025-0002",
			cveID: "CVE-2025-0002",
			refs: []models.Reference{
				{URL: "https://snyk.io/vuln/SNYK-JAVA-io.jooby_1:2-568806"},
			},
			expectedAliases: []string{"SNYK-JAVA-io.jooby_1:2-568806"},
			expectedRelated: []string{},
		},
		{
			name:            "Distinct valid cveID added to aliases",
			id:              "PYSEC-2025-1",
			cveID:           "CVE-2025-0003",
			refs:            nil,
			expectedAliases: []string{"CVE-2025-0003"},
			expectedRelated: []string{},
		},
		{
			name:            "Distinct invalid cveID rejected from aliases",
			id:              "PYSEC-2025-1",
			cveID:           "CVE-2025-0003,",
			refs:            nil,
			expectedAliases: []string{},
			expectedRelated: []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			aliases, related := ExtractReferencedVulns(tc.id, tc.cveID, tc.refs)
			if !utility.SliceEqualUnordered(aliases, tc.expectedAliases) {
				t.Errorf("Aliases mismatch, got %v, want %v", aliases, tc.expectedAliases)
			}
			if !utility.SliceEqualUnordered(related, tc.expectedRelated) {
				t.Errorf("Related mismatch, got %v, want %v", related, tc.expectedRelated)
			}
		})
	}
}

func TestIsValidID(t *testing.T) {
	tests := []struct {
		id   string
		want bool
	}{
		{"CVE-2020-7647", true},
		{"GHSA-fr26-qjc8-mvjx", true},
		{"SNYK-JAVA-io.jooby_1:2-568806", true},
		{"azAZ09:_.-", true},
		{"", false},
		{".", false},
		{"..", false},
		{"SNYK-JAVA-IOJOOBY-568806,", false},
		{"id/slash", false},
		{"id;semi", false},
		{"id@at", false},
		{"id[bracket", false},
		{"id`backtick", false},
		{"id{brace", false},
		{"id space", false},
		{"id\nnewline", false},
		{"idé", false},
	}

	for _, tc := range tests {
		if got := isValidID(tc.id); got != tc.want {
			t.Errorf("isValidID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestEnglishDescription(t *testing.T) {
	cveItem := loadTestData2("CVE-2022-36037")
	description := models.EnglishDescription(cveItem.CVE.Descriptions)
	expectedDescription := "kirby is a content management system (CMS) that adapts to many different projects and helps you build your own ideal interface. Cross-site scripting (XSS) is a type of vulnerability that allows execution of any kind of JavaScript code inside the Panel session of the same or other users. In the Panel, a harmful script can for example trigger requests to Kirby's API with the permissions of the victim. If bad actors gain access to your group of authenticated Panel users they can escalate their privileges via the Panel session of an admin user. Depending on your site, other JavaScript-powered attacks are possible. The multiselect field allows selection of tags from an autocompleted list. Unfortunately, the Panel in Kirby 3.5 used HTML rendering for the raw option value. This allowed **attackers with influence on the options source** to store HTML code. The browser of the victim who visited a page with manipulated multiselect options in the Panel will then have rendered this malicious HTML code when the victim opened the autocomplete dropdown. Users are *not* affected by this vulnerability if you don't use the multiselect field or don't use it with options that can be manipulated by attackers. The problem has been patched in Kirby 3.5.8.1."
	if description != expectedDescription {
		t.Errorf("Description not extracted, got %v, but expected %v", description, expectedDescription)
	}
}

func TestAddPkgInfo(t *testing.T) {
	cveItem := loadTestData2("CVE-2022-36037")
	vuln := &Vulnerability{
		Vulnerability: &osvschema.Vulnerability{
			Id: string(cveItem.CVE.ID),
		},
	}

	testPkgInfoNameEco := PackageInfo{
		PkgName:   "TestName",
		Ecosystem: "TestEco",
		VersionInfo: models.VersionInfo{
			AffectedVersions: []models.AffectedVersion{
				{
					Fixed: "1.2.3-4",
				},
			},
		},
	}
	testPkgInfoPURL := PackageInfo{
		PkgName:   "nginx",
		Ecosystem: "Debian",
		PURL:      "pkg:deb/debian/nginx@1.1.2-1",
		VersionInfo: models.VersionInfo{
			AffectedVersions: []models.AffectedVersion{
				{
					Fixed: "1.2.3-4",
				},
			},
		},
	}
	testPkgInfoHybrid := PackageInfo{
		PkgName:   "apackage",
		Ecosystem: "Debian",
		PURL:      "pkg:deb/debian/apackage@1.2.3-4",
		VersionInfo: models.VersionInfo{
			AffectedVersions: []models.AffectedVersion{
				{
					Fixed: "1.2.3-4",
				},
			},
		},
	}
	testPkgInfoEcoMultiple := PackageInfo{
		PkgName:   "TestNameWithIntroduced",
		Ecosystem: "TestEco",
		VersionInfo: models.VersionInfo{
			AffectedVersions: []models.AffectedVersion{
				{
					Introduced: "1.0.0-1",
					Fixed:      "1.2.3-4",
				},
			},
		},
	}
	vuln.AddPkgInfo(testPkgInfoNameEco)     // This will end up in vuln.Affected[0]
	vuln.AddPkgInfo(testPkgInfoPURL)        // This will end up in vuln.Affected[1]
	vuln.AddPkgInfo(testPkgInfoHybrid)      // This will end up in vuln.Affected[2]
	vuln.AddPkgInfo(testPkgInfoEcoMultiple) // This will end up in vuln.Affected[3]

	t.Logf("Resulting vuln: %+v", &vuln)

	// testPkgInfoNameEco vvvvvvvvvvvvvvv
	if vuln.Affected[0].GetPackage().GetName() != testPkgInfoNameEco.PkgName {
		t.Errorf("AddPkgInfo has not correctly added package name.")
	}

	if vuln.Affected[0].GetPackage().GetEcosystem() != testPkgInfoNameEco.Ecosystem {
		t.Errorf("AddPkgInfo has not correctly added package ecosystem.")
	}

	if vuln.Affected[0].GetRanges()[0].GetType() != osvschema.Range_ECOSYSTEM {
		t.Errorf("AddPkgInfo has not correctly added ranges type.")
	}

	if vuln.Affected[0].GetRanges()[0].GetEvents()[1].GetFixed() != testPkgInfoNameEco.VersionInfo.AffectedVersions[0].Fixed {
		t.Errorf("AddPkgInfo has not correctly added ranges fixed.")
	}

	if vuln.Affected[0].GetRanges()[0].GetEvents()[0].GetIntroduced() != "0" {
		t.Errorf("AddPkgInfo has not correctly added zero introduced commit.")
	}
	// testPkgInfoNameEco ^^^^^^^^^^^^^^^

	// testPkgInfoPURL vvvvvvvvvvvvvvv
	if vuln.Affected[1].GetPackage().GetPurl() != testPkgInfoPURL.PURL {
		t.Errorf("AddPkgInfo has not correctly added package PURL.")
	}
	if vuln.Affected[1].GetRanges()[0].GetType() != osvschema.Range_ECOSYSTEM {
		t.Errorf("AddPkgInfo has not correctly added ranges type.")
	}
	if vuln.Affected[1].GetRanges()[0].GetEvents()[1].GetFixed() != testPkgInfoPURL.VersionInfo.AffectedVersions[0].Fixed {
		t.Errorf("AddPkgInfo has not correctly added ranges fixed.")
	}
	// testPkgInfoPURL ^^^^^^^^^^^^^^^

	// testPkgInfoEcoMultiple vvvvvvvvvvvvv
	if len(vuln.Affected[2].GetRanges()[0].GetEvents()) != 2 {
		t.Errorf("AddPkgInfo has not correctly added distinct range events from versions: %+v", vuln.Affected[3].GetRanges())
	}
	// testPkgInfoEcoMultiple ^^^^^^^^^^^^

	for _, a := range vuln.Affected {
		perRepoZeroIntroducedCommitHashCount := make(map[string]int)
		for _, r := range a.GetRanges() {
			for _, e := range r.GetEvents() {
				if r.GetType() == osvschema.Range_GIT && e.GetIntroduced() == "0" {
					// zeroIntroducedCommitHashCount++
					if _, ok := perRepoZeroIntroducedCommitHashCount[r.GetRepo()]; !ok {
						perRepoZeroIntroducedCommitHashCount[r.GetRepo()] = 1
					} else {
						perRepoZeroIntroducedCommitHashCount[r.GetRepo()]++
					}
				}
				if e.GetIntroduced() == "" && e.GetFixed() == "" && e.GetLastAffected() == "" && e.GetLimit() == "" {
					t.Errorf("Empty event detected for the repo %s", r.GetRepo())
				}
			}
		}
		for repo, zeroIntroducedCommitHashCount := range perRepoZeroIntroducedCommitHashCount {
			if zeroIntroducedCommitHashCount > 1 {
				t.Errorf("AddPkgInfo has synthesized more than one zero-valued introduced field for the repo %s.", repo)
			}
		}
	}
}

func TestAddSeverity(t *testing.T) {
	tests := []struct {
		description    string
		inputCVE       models.Vulnerability
		expectedResult []*osvschema.Severity
	}{
		{
			description: "Successful CVE severity extraction and attachment",
			inputCVE:    loadTestData2("CVE-2022-34668"),
			expectedResult: []*osvschema.Severity{
				{
					Type:  osvschema.Severity_CVSS_V3,
					Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				},
			},
		},
		{
			description: "CVE with only Secondary CVSS information",
			inputCVE:    loadTestData2("CVE-2023-5341"),
			expectedResult: []*osvschema.Severity{
				{
					Type:  osvschema.Severity_CVSS_V3,
					Score: "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
				},
			},
		},
	}

	for _, tc := range tests {
		id := tc.inputCVE.CVE.ID
		vuln := FromNVDCVE(id, tc.inputCVE.CVE)

		got := vuln.Severity
		if diff := gocmp.Diff(tc.expectedResult, got, protocmp.Transform()); diff != "" {
			t.Errorf("test %q: Incorrect result: %s", tc.description, diff)
		}
	}
}

func TestNVD2(t *testing.T) {
	cve := loadTestData2("CVE-2023-4863")
	t.Logf("Loaded: %#v", cve)
}

func TestAttachExtractedVersionInfo_Determinism(t *testing.T) {
	// Create a VersionInfo with multiple repositories to trigger map iteration randomness
	versionInfo := models.VersionInfo{
		AffectedCommits: []models.AffectedCommit{
			{Repo: "https://github.com/repo/A", Fixed: "fixA"},
			{Repo: "https://github.com/repo/B", Fixed: "fixB"},
			{Repo: "https://github.com/repo/C", Fixed: "fixC"},
			{Repo: "https://github.com/repo/D", Fixed: "fixD"},
			{Repo: "https://github.com/repo/E", Fixed: "fixE"},
		},
	}

	// Run multiple times and compare with the first result
	var firstResult *Vulnerability

	for i := range 100 {
		v := &Vulnerability{
			Vulnerability: &osvschema.Vulnerability{},
		}
		AttachExtractedVersionInfo(v, versionInfo)

		if i == 0 {
			firstResult = v
			continue
		}

		if diff := gocmp.Diff(firstResult, v, protocmp.Transform()); diff != "" {
			t.Fatalf("Iteration %d produced different result:\n%s", i, diff)
		}
	}
}

func TestClassifyReferences_Determinism(t *testing.T) {
	refData := []models.Reference{
		{URL: "https://example.com/D"},
		{URL: "https://example.com/A"},
		{URL: "https://example.com/C", Tags: []string{"patch"}},
		{URL: "https://example.com/C"},
		{URL: "https://example.com/B", Tags: []string{"issue-tracking"}},
		{URL: "https://example.com/E"},
	}

	var firstResult []*osvschema.Reference
	for i := range 30 {
		got := ClassifyReferences(refData)
		if i == 0 {
			firstResult = got
			continue
		}

		if diff := gocmp.Diff(firstResult, got, protocmp.Transform()); diff != "" {
			t.Fatalf("Iteration %d produced different references result:\n%s", i, diff)
		}
	}
}

func TestUnmarshalVulnerability(t *testing.T) {
	tests := []struct {
		name     string
		data     string
		isYAML   bool
		wantID   string
		wantType osvschema.Range_Type
		wantTime string // UTC RFC3339 representation
		verify   func(t *testing.T, v *Vulnerability)
	}{
		{
			name: "Flat JSON Standard",
			data: `{
				"id": "CVE-2026-1234",
				"published": "2026-01-02T00:00:00Z",
				"affected": [{
					"package": {"name": "foo", "ecosystem": "PyPI"},
					"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]
				}]
			}`,
			isYAML:   false,
			wantID:   "CVE-2026-1234",
			wantType: osvschema.Range_ECOSYSTEM,
			wantTime: "2026-01-02T00:00:00Z",
		},
		{
			name: "Wrapped JSON Standard",
			data: `{
				"vulnerability": {
					"id": "CVE-2026-5678",
					"published": "2026-05-19T01:46:00Z",
					"affected": [{
						"package": {"name": "bar", "ecosystem": "PyPI"},
						"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]
					}]
				}
			}`,
			isYAML:   false,
			wantID:   "CVE-2026-5678",
			wantType: osvschema.Range_GIT,
			wantTime: "2026-05-19T01:46:00Z",
		},
		{
			name: "Wrapped YAML with Structpb and Timestamppb Go Internal Format",
			data: `
vulnerability:
  id: PYSEC-2022-36124
  published:
    seconds: 1660029307
    nanos: 443000000
  affected:
  - package:
      name: avro
      ecosystem: PyPI
    ranges:
    - type: 1
      events:
      - introduced: "0"
`,
			isYAML:   true,
			wantID:   "PYSEC-2022-36124",
			wantType: osvschema.Range_GIT,
			wantTime: "2022-08-09T07:15:07.443Z",
		},
		{
			name: "Flat YAML with String Enums and Timestamps",
			data: `
id: PYSEC-2022-43066
published: "2022-06-20T00:00:00Z"
affected:
  - package:
      name: aamiles
      ecosystem: PyPI
    ranges:
      - type: ECOSYSTEM
        events:
          - introduced: "0"
`,
			isYAML:   true,
			wantID:   "PYSEC-2022-43066",
			wantType: osvschema.Range_ECOSYSTEM,
			wantTime: "2022-06-20T00:00:00Z",
		},
		{
			name: "YAML with Comments (Notes) and Database Specifics",
			data: `
id: PYSEC-2022-9999
published: "2022-06-20T00:00:00Z"
affected:
  - package:
      name: custom-package
      ecosystem: PyPI
    ranges:
      - type: ECOSYSTEM
        events:
          - introduced: "0"
database_specific:
  custom_field: custom_value
  another_field: 42

# <Vulnfeeds Notes>
# This is a note comment at the end of the YAML file
# that standard parsers must skip without failure.
`,
			isYAML:   true,
			wantID:   "PYSEC-2022-9999",
			wantType: osvschema.Range_ECOSYSTEM,
			wantTime: "2022-06-20T00:00:00Z",
			verify: func(t *testing.T, vuln *Vulnerability) {
				t.Helper()
				if vuln.GetDatabaseSpecific() == nil {
					t.Errorf("expected database_specific to be unmarshaled")
					return
				}
				fields := vuln.GetDatabaseSpecific().GetFields()
				if val, ok := fields["custom_field"]; !ok || val.GetStringValue() != "custom_value" {
					t.Errorf("expected custom_field in database_specific to be 'custom_value'")
				}
				if val, ok := fields["another_field"]; !ok || val.GetNumberValue() != 42 {
					t.Errorf("expected another_field in database_specific to be 42")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var vuln *Vulnerability
			var err error
			if tt.isYAML {
				vuln, err = FromYAML(strings.NewReader(tt.data))
			} else {
				vuln, err = FromJSON(strings.NewReader(tt.data))
			}

			if err != nil {
				t.Fatalf("unmarshal failed: %v", err)
			}

			if vuln.GetId() != tt.wantID {
				t.Errorf("expected ID %q, got %q", tt.wantID, vuln.GetId())
			}

			if len(vuln.GetAffected()) == 0 || len(vuln.GetAffected()[0].GetRanges()) == 0 {
				t.Fatalf("no affected ranges unmarshaled")
			}

			gotType := vuln.GetAffected()[0].GetRanges()[0].GetType()
			if gotType != tt.wantType {
				t.Errorf("expected range type %v, got %v", tt.wantType, gotType)
			}

			if vuln.GetPublished() != nil {
				gotTime := vuln.GetPublished().AsTime().Format(time.RFC3339Nano)
				wantTime := tt.wantTime
				// Compare parsed times
				parsedGot, err1 := time.Parse(time.RFC3339Nano, gotTime)
				parsedWant, err2 := time.Parse(time.RFC3339Nano, wantTime)
				if err1 == nil && err2 == nil {
					if !parsedGot.Equal(parsedWant) {
						t.Errorf("expected published time %v, got %v", parsedWant, parsedGot)
					}
				} else {
					if gotTime != wantTime {
						t.Errorf("expected published time %q, got %q", wantTime, gotTime)
					}
				}
			}

			if tt.verify != nil {
				tt.verify(t, vuln)
			}
		})
	}
}

// TestToYAMLFromYAMLRoundTripLastAffected is a regression test for empty `{}`
// events being emitted for advisories whose only upper bound is a last_affected
// version (e.g. a vulnerability with no released fix).
//
// ToYAML must emit the OSV schema's snake_case `last_affected` key. Encoding the
// protobuf-backed struct with a generic YAML encoder instead emits the
// lowercased Go field name `lastaffected`, which FromYAML (decoding via
// protojson with DiscardUnknown) silently drops, leaving an all-empty event
// that serializes to `{}` and violates the OSV schema.
// See https://github.com/pypa/advisory-database/issues/284.
func TestToYAMLFromYAMLRoundTripLastAffected(t *testing.T) {
	vuln := &Vulnerability{
		Vulnerability: &osvschema.Vulnerability{Id: "PYSEC-0000-TEST"},
	}
	vuln.AddPkgInfo(PackageInfo{
		PkgName:   "pyjwt",
		Ecosystem: "PyPI",
		PURL:      "pkg:pypi/pyjwt",
		VersionInfo: models.VersionInfo{
			AffectedVersions: []models.AffectedVersion{
				{LastAffected: "2.12.1"},
			},
		},
	})

	var buf strings.Builder
	if err := vuln.ToYAML(&buf); err != nil {
		t.Fatalf("ToYAML failed: %v", err)
	}
	yamlOut := buf.String()

	// ToYAML must emit the OSV schema key, not the lowercased Go field name.
	if strings.Contains(yamlOut, "lastaffected") {
		t.Errorf("ToYAML emitted non-schema key 'lastaffected':\n%s", yamlOut)
	}
	if !strings.Contains(yamlOut, "last_affected") {
		t.Errorf("ToYAML did not emit 'last_affected' key:\n%s", yamlOut)
	}

	roundTripped, err := FromYAML(strings.NewReader(yamlOut))
	if err != nil {
		t.Fatalf("FromYAML failed: %v", err)
	}

	if len(roundTripped.GetAffected()) == 0 || len(roundTripped.GetAffected()[0].GetRanges()) == 0 {
		t.Fatalf("no affected ranges survived the round-trip")
	}

	events := roundTripped.GetAffected()[0].GetRanges()[0].GetEvents()
	lastAffectedSeen := false
	for i, ev := range events {
		// Every OSV event must carry exactly one of introduced/fixed/
		// last_affected/limit; an all-empty event serializes to `{}`.
		if ev.GetIntroduced() == "" && ev.GetFixed() == "" &&
			ev.GetLastAffected() == "" && ev.GetLimit() == "" {
			t.Errorf("event[%d] is empty after round-trip; would serialize to '{}'", i)
		}
		if ev.GetLastAffected() == "2.12.1" {
			lastAffectedSeen = true
		}
	}
	if !lastAffectedSeen {
		t.Errorf("last_affected '2.12.1' did not survive the YAML round-trip; events=%v", events)
	}
}

func TestAddPkgInfo_MergeAffected(t *testing.T) {
	vuln := &Vulnerability{
		Vulnerability: &osvschema.Vulnerability{
			Id: "TEST-VULN",
		},
	}

	// 1. Add PackageA in EcosystemA
	vuln.AddPkgInfo(PackageInfo{
		PkgName:   "PackageA",
		Ecosystem: "EcosystemA",
		VersionInfo: models.VersionInfo{
			AffectedVersions: []models.AffectedVersion{
				{Introduced: "1.0.0", Fixed: "1.1.0"},
			},
		},
	})

	// 2. Add PackageA in EcosystemA again with different version
	vuln.AddPkgInfo(PackageInfo{
		PkgName:   "PackageA",
		Ecosystem: "EcosystemA",
		VersionInfo: models.VersionInfo{
			AffectedVersions: []models.AffectedVersion{
				{Introduced: "1.0.0", Fixed: "2.1.0"},
			},
		},
	})

	// 3. Add PackageB in EcosystemA
	vuln.AddPkgInfo(PackageInfo{
		PkgName:   "PackageB",
		Ecosystem: "EcosystemA",
		VersionInfo: models.VersionInfo{
			AffectedVersions: []models.AffectedVersion{
				{Introduced: "1.0.0", Fixed: "1.1.0"},
			},
		},
	})

	// 4. Add PackageB in EcosystemA again with no introduced
	vuln.AddPkgInfo(PackageInfo{
		PkgName:   "PackageB",
		Ecosystem: "EcosystemA",
		VersionInfo: models.VersionInfo{
			AffectedVersions: []models.AffectedVersion{
				{Fixed: "2.1.0"},
			},
		},
	})

	if len(vuln.Affected) != 2 {
		t.Fatalf("Expected 2 affected entries, got %d", len(vuln.Affected))
	}

	expectedEvents := []struct {
		Introduced string
		Fixed      string
	}{
		{Introduced: "1.0.0"},
		{Fixed: "1.1.0"},
		{Fixed: "2.1.0"},
	}

	// Find and verify PackageA
	var pkgA *osvschema.Affected
	for _, a := range vuln.Affected {
		if a.GetPackage().GetName() == "PackageA" && a.GetPackage().GetEcosystem() == "EcosystemA" {
			pkgA = a
			break
		}
	}

	if pkgA == nil {
		t.Fatalf("Could not find PackageA in EcosystemA")
	}

	// Check ranges for PackageA
	if len(pkgA.GetRanges()) != 1 {
		t.Fatalf("Expected 1 range for PackageA, got %d", len(pkgA.GetRanges()))
	}

	rA := pkgA.GetRanges()[0]
	if rA.GetType() != osvschema.Range_ECOSYSTEM {
		t.Errorf("Expected range type ECOSYSTEM for PackageA, got %v", rA.GetType())
	}

	if len(rA.GetEvents()) != 3 {
		t.Errorf("Expected 3 events for PackageA, got %d", len(rA.GetEvents()))
	}

	for i, e := range rA.GetEvents() {
		if i >= len(expectedEvents) {
			t.Errorf("Unexpected event at index %d for PackageA: %+v", i, e)
			continue
		}
		if expectedEvents[i].Introduced != e.GetIntroduced() || expectedEvents[i].Fixed != e.GetFixed() {
			t.Errorf("Event at index %d mismatch for PackageA: got %+v, want %+v", i, e, expectedEvents[i])
		}
	}

	// Find and verify PackageB
	var pkgB *osvschema.Affected
	for _, a := range vuln.Affected {
		if a.GetPackage().GetName() == "PackageB" && a.GetPackage().GetEcosystem() == "EcosystemA" {
			pkgB = a
			break
		}
	}

	if pkgB == nil {
		t.Fatalf("Could not find PackageB in EcosystemA")
	}

	// Check ranges for PackageB
	if len(pkgB.GetRanges()) != 1 {
		t.Fatalf("Expected 1 range for PackageB, got %d", len(pkgB.GetRanges()))
	}

	rB := pkgB.GetRanges()[0]
	if rB.GetType() != osvschema.Range_ECOSYSTEM {
		t.Errorf("Expected range type ECOSYSTEM for PackageB, got %v", rB.GetType())
	}

	if len(rB.GetEvents()) != 3 {
		t.Errorf("Expected 3 events for PackageB, got %d", len(rB.GetEvents()))
	}

	for i, e := range rB.GetEvents() {
		if i >= len(expectedEvents) {
			t.Errorf("Unexpected event at index %d for PackageB: %+v", i, e)
			continue
		}
		if expectedEvents[i].Introduced != e.GetIntroduced() || expectedEvents[i].Fixed != e.GetFixed() {
			t.Errorf("Event at index %d mismatch for PackageB: got %+v, want %+v", i, e, expectedEvents[i])
		}
	}
}
