package cve5

import (
	"errors"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv.dev/vulnfeeds/conversion"
	"github.com/google/osv.dev/vulnfeeds/conversion/cve5/strategies"
	"github.com/google/osv.dev/vulnfeeds/git"
	"github.com/google/osv.dev/vulnfeeds/internal/testutils"
	"github.com/google/osv.dev/vulnfeeds/models"
	"github.com/google/osv.dev/vulnfeeds/vulns"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestToVersionRangeType(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  strategies.VersionRangeType
	}{
		{"git", "git", strategies.VersionRangeTypeGit},
		{"semver", "semver", strategies.VersionRangeTypeSemver},
		{"ecosystem", "ecosystem", strategies.VersionRangeTypeEcosystem},
		{"other", "custom", strategies.VersionRangeTypeEcosystem},
		{"empty", "", strategies.VersionRangeTypeEcosystem},
		{"case insensitive", "GiT", strategies.VersionRangeTypeGit},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := strategies.ToVersionRangeType(tt.input); got != tt.want {
				t.Errorf("ToVersionRangeType() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFindNormalAffectedRanges(t *testing.T) {
	tests := []struct {
		name        string
		affected    models.Affected
		cnaAssigner string
		wantRanges  []*osvschema.Range
	}{
		{
			name: "simple range",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:      "affected",
						Version:     "1.0",
						LessThan:    "1.5",
						VersionType: "semver",
					},
				},
			},
			wantRanges: []*osvschema.Range{
				conversion.BuildVersionRange("1.0", "", "1.5"),
			},
		},
		{
			name: "single version fallback",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:      "affected",
						Version:     "2.0",
						VersionType: "semver",
					},
				},
			},
			wantRanges: []*osvschema.Range{
				conversion.BuildVersionRange("2.0", "2.0", ""),
			},
		},
		{
			name: "mitre single version fallback",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:      "affected",
						Version:     "3.0",
						VersionType: "semver",
					},
				},
			},
			cnaAssigner: "mitre",
			wantRanges: []*osvschema.Range{
				conversion.BuildVersionRange("", "3.0", ""),
			},
		},
		{
			name: "mitre multiple versions fallback",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:      "affected",
						Version:     "3.0",
						VersionType: "semver",
					},
					{
						Status:      "affected",
						Version:     "3.1",
						VersionType: "semver",
					},
				},
			},
			cnaAssigner: "mitre",
			wantRanges: []*osvschema.Range{
				conversion.BuildVersionRange("3.0", "3.0", ""),
				conversion.BuildVersionRange("3.1", "3.1", ""),
			},
		},
		{
			name: "github range",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:  "affected",
						Version: ">= 2.0, < 2.5",
					},
				},
			},
			wantRanges: []*osvschema.Range{
				conversion.BuildVersionRange("2.0", "", "2.5"),
			},
		},
		{
			name: "git commit",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:      "affected",
						Version:     "deadbeef",
						VersionType: "git",
					},
				},
			},
			wantRanges: []*osvschema.Range{
				conversion.BuildGitVersionRange("deadbeef", "deadbeef", "", ""),
			},
		},
		{
			name: "changes preferred over lessThanOrEqual with filler version",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:          "affected",
						Version:         "n/a",
						LessThanOrEqual: "1.0.32",
						Changes: []models.Change{
							{At: "1.0.33", Status: "unaffected"},
						},
						VersionType: "custom",
					},
				},
			},
			wantRanges: []*osvschema.Range{
				conversion.BuildVersionRange("0", "", "1.0.33"),
			},
		},
		{
			name: "split range pair (CVE-2022-25929)",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:      "affected",
						Version:     "1.31.0",
						LessThan:    "unspecified",
						VersionType: "custom",
					},
					{
						Status:      "affected",
						Version:     "unspecified",
						LessThan:    "1.36.1",
						VersionType: "custom",
					},
				},
			},
			wantRanges: []*osvschema.Range{
				conversion.BuildVersionRange("1.31.0", "", "1.36.1"),
			},
		},
		{
			name: "multi split range (CVE-2022-25761)",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:      "affected",
						Version:     "unspecified",
						LessThan:    "1.2.5",
						VersionType: "custom",
					},
					{
						Status:      "affected",
						Version:     "1.3-rc1",
						LessThan:    "unspecified",
						VersionType: "custom",
					},
					{
						Status:      "affected",
						Version:     "unspecified",
						LessThan:    "1.3.1",
						VersionType: "custom",
					},
				},
			},
			wantRanges: []*osvschema.Range{
				conversion.BuildVersionRange("0", "", "1.2.5"),
				conversion.BuildVersionRange("1.3-rc1", "", "1.3.1"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var strategyList []strategies.VersionStrategy
			switch strings.ToLower(tt.cnaAssigner) {
			case "linux":
				strategyList = strategies.Linux()
			case "github_m", "github":
				strategyList = strategies.GitHub()
			case "mitre":
				strategyList = strategies.MITRE()
			default:
				strategyList = strategies.Default()
			}
			gotRangesWithMeta := ExtractAffectedRanges(tt.affected, strategyList, &models.ConversionMetrics{CNA: tt.cnaAssigner})
			var gotRanges []*osvschema.Range
			for _, r := range gotRangesWithMeta {
				gotRanges = append(gotRanges, r.Range)
			}
			if diff := cmp.Diff(tt.wantRanges, gotRanges, protocmp.Transform()); diff != "" {
				t.Errorf("ExtractAffectedRanges() ranges mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCompareSemverLike(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want int
	}{
		{"a < b", "1.2.3", "1.2.4", -1},
		{"a > b", "1.3.0", "1.2.4", 1},
		{"a == b", "2.0.0", "2.0.0", 0},
		{"major diff", "3.0.0", "2.0.0", 1},
		{"minor diff", "2.1.0", "2.2.0", -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := strategies.CompareSemverLike(tt.a, tt.b); got != tt.want {
				t.Errorf("CompareSemverLike() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFindInverseAffectedRanges(t *testing.T) {
	tests := []struct {
		name        string
		affected    models.Affected
		versionType strategies.VersionRangeType
		cnaAssigner string
		want        []*osvschema.Range
	}{
		{
			name: "linux with wildcard",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:      "affected",
						Version:     "5.0",
						VersionType: "semver",
					},
					{
						Status:          "unaffected",
						Version:         "5.10.1",
						VersionType:     "semver",
						LessThanOrEqual: "5.10.*", // Wildcard, should infer next introduced
					},
				},
			},
			versionType: strategies.VersionRangeTypeSemver,
			cnaAssigner: "Linux",
			want: []*osvschema.Range{
				conversion.BuildVersionRange("5.0.0", "", "5.10.1"),
			},
		},
		{
			name: "not linux",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:          "unaffected",
						Version:         "1.0",
						VersionType:     "unknown",
						LessThanOrEqual: "1.0.*",
					},
				},
			},
			versionType: strategies.VersionRangeTypeUnknown,
			cnaAssigner: "NotLinux",
			want:        nil,
		},
		{
			name: "linux no wildcard",
			affected: models.Affected{
				Versions: []models.Versions{
					{
						Status:      "affected",
						Version:     "4.0",
						VersionType: "semver",
					},
					{
						Status:          "unaffected",
						Version:         "4.5.2",
						VersionType:     "semver",
						LessThanOrEqual: "4.5.2", // No wildcard
					},
				},
			},
			versionType: strategies.VersionRangeTypeSemver,
			cnaAssigner: "Linux",
			want: []*osvschema.Range{
				conversion.BuildVersionRange("4.0.0", "", "4.5.2"),
			},
		},
		{
			name: "linux mainline affected with earlier backport fixes does not shift branches",
			affected: models.Affected{
				DefaultStatus: "affected",
				Versions: []models.Versions{
					{Status: "affected", Version: "6.1", VersionType: "semver"},
					{Status: "unaffected", Version: "0", LessThan: "6.1", VersionType: "semver"},
					{Status: "unaffected", Version: "5.15.148", LessThanOrEqual: "5.15.*", VersionType: "semver"},
					{Status: "unaffected", Version: "6.1.75", LessThanOrEqual: "6.1.*", VersionType: "semver"},
					{Status: "unaffected", Version: "6.6.14", LessThanOrEqual: "6.6.*", VersionType: "semver"},
					{Status: "unaffected", Version: "6.7.2", LessThanOrEqual: "6.7.*", VersionType: "semver"},
					{Status: "unaffected", Version: "6.8", LessThanOrEqual: "*", VersionType: "semver"},
				},
			},
			versionType: strategies.VersionRangeTypeSemver,
			cnaAssigner: "Linux",
			want: []*osvschema.Range{
				conversion.BuildVersionRange("0", "", "5.15.148"),
				conversion.BuildVersionRange("5.16.0", "", "6.1.75"),
				conversion.BuildVersionRange("6.2.0", "", "6.6.14"),
				conversion.BuildVersionRange("6.7.0", "", "6.7.2"),
			},
		},
		{
			name: "linux duplicate unaffected entries on same wildcard branch keeps latest fix",
			affected: models.Affected{
				DefaultStatus: "affected",
				Versions: []models.Versions{
					{Status: "unaffected", Version: "5.4.229", LessThanOrEqual: "5.4.*", VersionType: "semver"},
					{Status: "unaffected", Version: "5.4.235", LessThanOrEqual: "5.4.*", VersionType: "semver"},
					{Status: "unaffected", Version: "5.10.163", LessThanOrEqual: "5.10.*", VersionType: "semver"},
				},
			},
			versionType: strategies.VersionRangeTypeSemver,
			cnaAssigner: "Linux",
			want: []*osvschema.Range{
				conversion.BuildVersionRange("0", "", "5.4.235"),
				conversion.BuildVersionRange("5.5.0", "", "5.10.163"),
			},
		},
		{
			name: "linux bounded unaffected gap between affected ranges",
			affected: models.Affected{
				DefaultStatus: "affected",
				Versions: []models.Versions{
					{Status: "affected", Version: "6.6", VersionType: "semver"},
					{Status: "affected", Version: "6.9", VersionType: "semver"},
					{Status: "unaffected", Version: "0", LessThan: "6.6", VersionType: "semver"},
					{Status: "unaffected", Version: "6.6.4", LessThanOrEqual: "6.6.*", VersionType: "semver"},
					{Status: "unaffected", Version: "6.7", LessThan: "6.9", VersionType: "semver"},
					{Status: "unaffected", Version: "6.11.11", LessThanOrEqual: "6.11.*", VersionType: "semver"},
					{Status: "unaffected", Version: "6.12", LessThanOrEqual: "*", VersionType: "semver"},
				},
			},
			versionType: strategies.VersionRangeTypeSemver,
			cnaAssigner: "Linux",
			want: []*osvschema.Range{
				conversion.BuildVersionRange("6.6.0", "", "6.6.4"),
				conversion.BuildVersionRange("6.9.0", "", "6.11.11"),
			},
		},
		{
			name: "linux 3-part wildcard prefix for 2.6.x branch",
			affected: models.Affected{
				DefaultStatus: "affected",
				Versions: []models.Versions{
					{Status: "unaffected", Version: "2.6.39.4", LessThanOrEqual: "2.6.39.*", VersionType: "semver"},
					{Status: "unaffected", Version: "3.0.10", LessThanOrEqual: "3.0.*", VersionType: "semver"},
				},
			},
			versionType: strategies.VersionRangeTypeSemver,
			cnaAssigner: "Linux",
			want: []*osvschema.Range{
				conversion.BuildVersionRange("0", "", "2.6.39.4"),
				conversion.BuildVersionRange("2.6.40.0", "", "3.0.10"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			metrics := &models.ConversionMetrics{}
			gotRanges, gotVersionType := findInverseAffectedRanges(tt.affected, metrics)
			if diff := cmp.Diff(tt.want, gotRanges, protocmp.Transform()); diff != "" {
				t.Errorf("findInverseAffectedRanges() ranges mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.versionType, gotVersionType); diff != "" {
				t.Errorf("findInverseAffectedRanges() version type mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRealWorldFindInverseAffectedRanges(t *testing.T) {
	testCases := []struct {
		name           string
		cve            models.CVE5
		expectedRanges []*osvschema.Range
	}{
		{
			name: "CVE-2025-21772",
			cve:  loadTestData(t, "CVE-2025-21772"),
			expectedRanges: []*osvschema.Range{
				{Events: []*osvschema.Event{{Introduced: "0"}, {Fixed: "5.4.291"}}},
				{Events: []*osvschema.Event{{Introduced: "5.5.0"}, {Fixed: "5.10.235"}}},
				{Events: []*osvschema.Event{{Introduced: "5.11.0"}, {Fixed: "5.15.179"}}},
				{Events: []*osvschema.Event{{Introduced: "5.16.0"}, {Fixed: "6.1.129"}}},
				{Events: []*osvschema.Event{{Introduced: "6.2.0"}, {Fixed: "6.6.79"}}},
				{Events: []*osvschema.Event{{Introduced: "6.7.0"}, {Fixed: "6.12.16"}}},
				{Events: []*osvschema.Event{{Introduced: "6.13.0"}, {Fixed: "6.13.4"}}},
			},
		},
		{
			name: "CVE-2025-21631",
			cve:  loadTestData(t, "CVE-2025-21631"),
			expectedRanges: []*osvschema.Range{
				{Events: []*osvschema.Event{{Introduced: "0"}, {Fixed: "5.15.177"}}},
				{Events: []*osvschema.Event{{Introduced: "5.16.0"}, {Fixed: "6.1.125"}}},
				{Events: []*osvschema.Event{{Introduced: "6.2.0"}, {Fixed: "6.6.72"}}},
				{Events: []*osvschema.Event{{Introduced: "6.7.0"}, {Fixed: "6.12.10"}}},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var affectedBlock models.Affected
			// Find the specific affected block with defaultStatus: "affected".
			for _, affected := range tc.cve.Containers.CNA.Affected {
				if affected.DefaultStatus == "affected" {
					affectedBlock = affected
					break
				}
			}

			if affectedBlock.Product == "" {
				t.Fatalf("Could not find the 'affected' block with defaultStatus 'affected' in the test file")
			}

			// Run the function under test.
			gotRanges, _ := findInverseAffectedRanges(affectedBlock, &models.ConversionMetrics{})

			// Sort slices for deterministic comparison.
			sort.Slice(gotRanges, func(i, j int) bool {
				if len(gotRanges[i].GetEvents()) == 0 || len(gotRanges[j].GetEvents()) == 0 {
					return false
				}
				eventI := gotRanges[i].GetEvents()[0]
				eventJ := gotRanges[j].GetEvents()[0]
				if eventI.GetIntroduced() != "" && eventJ.GetIntroduced() != "" {
					return eventI.GetIntroduced() < eventJ.GetIntroduced()
				}
				if eventI.GetFixed() != "" && eventJ.GetFixed() != "" {
					return eventI.GetFixed() < eventJ.GetFixed()
				}

				return eventI.GetIntroduced() != ""
			})

			sort.Slice(tc.expectedRanges, func(i, j int) bool {
				if len(tc.expectedRanges[i].GetEvents()) == 0 || len(tc.expectedRanges[j].GetEvents()) == 0 {
					return false
				}
				eventI := tc.expectedRanges[i].GetEvents()[0]
				eventJ := tc.expectedRanges[j].GetEvents()[0]
				if eventI.GetIntroduced() != "" && eventJ.GetIntroduced() != "" {
					return eventI.GetIntroduced() < eventJ.GetIntroduced()
				}
				if eventI.GetFixed() != "" && eventJ.GetFixed() != "" {
					return eventI.GetFixed() < eventJ.GetFixed()
				}

				return eventI.GetIntroduced() != ""
			})

			if diff := cmp.Diff(tc.expectedRanges, gotRanges, protocmp.Transform()); diff != "" {
				t.Errorf("findInverseAffectedRanges() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestGetVersionExtractor(t *testing.T) {
	testCases := []struct {
		name         string
		cve          models.CVE5
		expectedType reflect.Type
	}{
		{
			name: "Linux CVE",
			cve: models.CVE5{
				Metadata: models.CVE5Metadata{
					AssignerShortName: "Linux",
				},
			},
			expectedType: reflect.TypeFor[*LinuxVersionExtractor](),
		},
		{
			name: "Wordfence CVE",
			cve: models.CVE5{
				Metadata: models.CVE5Metadata{
					AssignerShortName: "Wordfence",
				},
			},
			expectedType: reflect.TypeFor[*WordPressExtractor](),
		},
		{
			name: "Default CVE",
			cve: models.CVE5{
				Metadata: models.CVE5Metadata{
					AssignerShortName: "Anything",
				},
			},
			expectedType: reflect.TypeFor[*DefaultVersionExtractor](),
		},
		{
			name:         "Empty provider",
			cve:          models.CVE5{},
			expectedType: reflect.TypeFor[*DefaultVersionExtractor](),
		},
		{
			name: "Curl CVE",
			cve: models.CVE5{
				Metadata: models.CVE5Metadata{
					AssignerShortName: "curl",
				},
			},
			expectedType: reflect.TypeFor[*CurlVersionExtractor](),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			extractor := GetVersionExtractor(tc.cve.Metadata.AssignerShortName)
			if reflect.TypeOf(extractor) != tc.expectedType {
				t.Errorf("GetVersionExtractor() returned type %v, want %v", reflect.TypeOf(extractor), tc.expectedType)
			}
		})
	}
}

func TestDefaultVersionExtractor_SliceOrderPrecedence(t *testing.T) {
	t.Parallel()
	affected := models.Affected{
		Versions: []models.Versions{
			{
				Status:      "affected",
				Version:     "1.0.0",
				LessThan:    "1.5.0",
				VersionType: "semver",
			},
		},
	}

	// When StandardRangeStrategy is first in slice order:
	pipeline1 := []strategies.VersionStrategy{
		&strategies.StandardRangeStrategy{},
		&strategies.StandaloneSingleVersionStrategy{},
	}
	ranges1 := ExtractAffectedRanges(affected, pipeline1, &models.ConversionMetrics{})
	if len(ranges1) != 1 || ranges1[0].Range.GetEvents()[1].GetFixed() != "1.5.0" {
		t.Fatalf("expected StandardRangeStrategy to match first, got: %+v", ranges1)
	}

	// When StandaloneSingleVersionStrategy is first in slice order:
	pipeline2 := []strategies.VersionStrategy{
		&strategies.StandaloneSingleVersionStrategy{},
		&strategies.StandardRangeStrategy{},
	}
	ranges2 := ExtractAffectedRanges(affected, pipeline2, &models.ConversionMetrics{})
	if len(ranges2) != 1 || ranges2[0].Range.GetEvents()[1].GetLastAffected() != "1.0.0" {
		t.Fatalf("expected StandaloneSingleVersionStrategy to match first when placed earlier, got: %+v", ranges2)
	}
}

func mustParseDBSpecific(t *testing.T, jsonStr string) *structpb.Struct {
	t.Helper()
	var s structpb.Struct
	if err := protojson.Unmarshal([]byte(jsonStr), &s); err != nil {
		t.Fatalf("failed to unmarshal database_specific JSON: %v", err)
	}

	return &s
}

func TestExtractVersions(t *testing.T) {
	testCases := []struct {
		name               string
		cve                models.CVE5
		cnaAssigner        string
		repos              []string
		expectedAffected   []*osvschema.Affected
		expectNoUnresolved bool
	}{
		{
			name:  "CVE-2023-45803",
			cve:   loadTestData(t, "CVE-2023-45803"),
			repos: []string{"https://github.com/urllib3/urllib3"},
			expectedAffected: []*osvschema.Affected{{
				Ranges: []*osvschema.Range{{
					Type: osvschema.Range_GIT,
					Repo: "https://github.com/urllib3/urllib3",
					Events: []*osvschema.Event{
						{Introduced: "6446fef0cf432ca035169602a1447a0d8ef53e80"},
						{Fixed: "56f01e088dc006c03d4ee6ea9da4ab810f1ed700"},
						{Introduced: "0"},
						{Fixed: "9c2c2307dd1d6af504e09aac0326d86ee3597a0b"},
					},
					DatabaseSpecific: mustParseDBSpecific(t, `{
						"extracted_events": [
							{
								"source": "AFFECTED_FIELD",
								"strategy": "StringRangeExpression",
								"range": [
									{"introduced": "2.0.0"},
									{"fixed": "2.0.7"}
								]
							},
							{
								"source": "AFFECTED_FIELD",
								"strategy": "StringRangeExpression",
								"range": [
									{"introduced": "0"},
									{"fixed": "1.26.18"}
								]
							}
						]
					}`),
				}},
			}},
		},
		{
			name:  "CVE-2024-21634",
			cve:   loadTestData(t, "CVE-2024-21634"),
			repos: []string{"https://github.com/amazon-ion/ion-java"},
			expectedAffected: []*osvschema.Affected{{
				Ranges: []*osvschema.Range{{
					Type: osvschema.Range_GIT,
					Repo: "https://github.com/amazon-ion/ion-java",
					Events: []*osvschema.Event{
						{Introduced: "0"},
						{Fixed: "019a6117fb99131f74f92ecf462169613234abbf"},
					},
					DatabaseSpecific: mustParseDBSpecific(t, `{
						"extracted_events": [
							{
								"source": "AFFECTED_FIELD",
								"strategy": "StringRangeExpression",
								"range": [
									{"introduced": "0"},
									{"fixed": "1.10.5"}
								]
							}
						]
					}`),
				}},
			}},
		},
		{
			name:        "CVE-2025-21772",
			cve:         loadTestData(t, "CVE-2025-21772"),
			cnaAssigner: "Linux",
			repos: []string{
				"https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
			},
			expectedAffected: []*osvschema.Affected{{
				Ranges: []*osvschema.Range{{
					Type: osvschema.Range_GIT,
					Events: []*osvschema.Event{
						{Introduced: "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2"},
						{Fixed: "a3e77da9f843e4ab93917d30c314f0283e28c124"},
					},
					Repo: "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
				},
					{
						Type: osvschema.Range_GIT,
						Events: []*osvschema.Event{
							{Introduced: "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2"},
							{Fixed: "213ba5bd81b7e97ac6e6190b8f3bc6ba76123625"},
						},
						Repo: "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
					},
					{
						Type: osvschema.Range_GIT,
						Events: []*osvschema.Event{
							{Introduced: "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2"},
							{Fixed: "40a35d14f3c0dc72b689061ec72fc9b193f37d1f"},
						},
						Repo: "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
					},
					{
						Type: osvschema.Range_GIT,
						Events: []*osvschema.Event{
							{Introduced: "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2"},
							{Fixed: "27a39d006f85e869be68c1d5d2ce05e5d6445bf5"},
						},
						Repo: "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
					},
					{
						Type: osvschema.Range_GIT,
						Events: []*osvschema.Event{
							{Introduced: "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2"},
							{Fixed: "92527100be38ede924768f4277450dfe8a40e16b"},
						},
						Repo: "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
					},
					{
						Type: osvschema.Range_GIT,
						Events: []*osvschema.Event{
							{Introduced: "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2"},
							{Fixed: "6578717ebca91678131d2b1f4ba4258e60536e9f"},
						},
						Repo: "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
					},
					{
						Type: osvschema.Range_GIT,
						Events: []*osvschema.Event{
							{Introduced: "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2"},
							{Fixed: "7fa9706722882f634090bfc9af642bf9ed719e27"},
						},
						Repo: "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
					},
					{
						Type: osvschema.Range_GIT,
						Events: []*osvschema.Event{
							{Introduced: "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2"},
							{Fixed: "80e648042e512d5a767da251d44132553fe04ae0"},
						},
						Repo: "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
					}},
			},
				{
					Package: &osvschema.Package{Ecosystem: "Linux", Name: "Kernel"},
					Ranges: []*osvschema.Range{
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "0"}, {Fixed: "5.4.291"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "5.5.0"}, {Fixed: "5.10.235"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "5.11.0"}, {Fixed: "5.15.179"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "5.16.0"}, {Fixed: "6.1.129"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "6.2.0"}, {Fixed: "6.6.79"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "6.7.0"}, {Fixed: "6.12.16"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "6.13.0"}, {Fixed: "6.13.4"}}},
					},
				}},
		},
		{
			name:        "CVE-2026-67185",
			cve:         loadTestData(t, "CVE-2026-67185"),
			cnaAssigner: "VulnCheck",
			repos:       []string{"https://github.com/GeneralSandman/TinyWeb"},
			expectedAffected: []*osvschema.Affected{{
				Ranges: []*osvschema.Range{{
					Repo: "https://github.com/GeneralSandman/TinyWeb",
					Type: osvschema.Range_GIT,
					Events: []*osvschema.Event{
						{Introduced: "0b3b5fdb5a058f50248cd8547824936b8dd10351"},
						{LastAffected: "a381da252fe8e873c8aff22703040426cc9b2ae0"},
					},
					DatabaseSpecific: mustParseDBSpecific(t, `{
						"extracted_events": [
							{
								"source": "AFFECTED_FIELD",
								"strategy": "StandardRange",
								"range": [
									{"introduced": "0b3b5fdb5a058f50248cd8547824936b8dd10351"},
									{"last_affected": "a381da252fe8e873c8aff22703040426cc9b2ae0"}
								]
							}
						]
					}`),
				}},
			}},
		},
		{
			name:               "CVE-2026-1293",
			cve:                loadTestData(t, "CVE-2026-1293"),
			cnaAssigner:        "Wordfence",
			repos:              []string{},
			expectNoUnresolved: true,
			expectedAffected: []*osvschema.Affected{{
				Package: &osvschema.Package{
					Ecosystem: "WordPress:Plugin",
					Name:      "wordpress-seo",
				},
				Ranges: []*osvschema.Range{{
					Type: osvschema.Range_ECOSYSTEM,
					Events: []*osvschema.Event{
						{Introduced: "0"},
						{LastAffected: "26.8"},
					},
				}},
			}},
		},
		{
			name:               "CVE-2021-23209",
			cve:                loadTestData(t, "CVE-2021-23209"),
			cnaAssigner:        "Patchstack",
			repos:              []string{},
			expectNoUnresolved: true,
			expectedAffected: []*osvschema.Affected{{
				Package: &osvschema.Package{
					Ecosystem: "WordPress:Plugin",
					Name:      "accelerated-mobile-pages",
				},
				Ranges: []*osvschema.Range{{
					Type: osvschema.Range_ECOSYSTEM,
					Events: []*osvschema.Event{
						{Introduced: "0"},
						{Fixed: "1.0.77.33"},
					},
				}},
			}},
		},
		{
			name:             "CVE-2015-10001",
			cve:              loadTestData(t, "CVE-2015-10001"),
			cnaAssigner:      "WPScan",
			repos:            []string{},
			expectedAffected: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := testutils.SetupGitVCR(t)
			metrics := &models.ConversionMetrics{}
			v := vulns.Vulnerability{
				Vulnerability: &osvschema.Vulnerability{
					References: vulns.ClassifyReferences(identifyPossibleURLs(tc.cve)),
				},
			}
			extractor := GetVersionExtractor(tc.cnaAssigner)
			cache := &git.InMemoryRepoTagsCache{}
			extractor.ExtractVersions(tc.cve, &v, metrics, tc.repos, cache, r.GetDefaultClient())

			if diff := cmp.Diff(tc.expectedAffected, v.Affected, protocmp.Transform()); diff != "" {
				t.Errorf("ExtractVersions() mismatch (-want +got):\n%s", diff)
			}
			if tc.expectNoUnresolved && v.DatabaseSpecific != nil {
				if _, ok := v.DatabaseSpecific.GetFields()["unresolved_ranges"]; ok {
					t.Errorf("unexpected unresolved_ranges in DatabaseSpecific when ranges resolved: %v", v.DatabaseSpecific)
				}
			}
		})
	}
}

func TestExtractVersions_NoReposEarlyExit(t *testing.T) {
	cve := models.CVE5{
		Metadata: models.CVE5Metadata{
			CVEID:             "CVE-2026-0001",
			AssignerShortName: "mitre",
		},
		Containers: struct {
			CNA models.CNA   `json:"cna"`
			ADP []models.CNA `json:"adp,omitempty"`
		}{
			CNA: models.CNA{
				Affected: []models.Affected{
					{
						Vendor:  "Vendor",
						Product: "Product",
						Versions: []models.Versions{
							{
								Status:   "affected",
								Version:  "1.0.0",
								LessThan: "1.2.0",
							},
						},
					},
				},
				Descriptions: []models.LangString{
					{
						Lang:  "en",
						Value: "Vulnerability in Product before 1.2.0 allows attackers to execute code.",
					},
				},
			},
		},
	}

	metrics := &models.ConversionMetrics{CVEID: "CVE-2026-0001", CNA: "mitre"}
	v := vulns.Vulnerability{
		Vulnerability: &osvschema.Vulnerability{
			Id: "CVE-2026-0001",
		},
	}

	extractor := GetVersionExtractor("mitre")
	r := testutils.SetupGitVCR(t)
	cache := &git.InMemoryRepoTagsCache{}
	extractor.ExtractVersions(cve, &v, metrics, []string{}, cache, r.GetDefaultClient())

	if metrics.Outcome != models.NoRepos {
		t.Errorf("expected outcome to be NoRepos, got %v", metrics.Outcome)
	}

	// Should not have attempted fallback to description
	for _, note := range metrics.Notes {
		if strings.Contains(note, "attempting extraction from description") || strings.Contains(note, "attempting to extract from CPE") {
			t.Errorf("unexpected fallback note present when repos is empty: %s", note)
		}
	}

	if v.DatabaseSpecific == nil {
		t.Fatalf("expected DatabaseSpecific to be populated with unresolved_ranges")
	}

	fields := v.DatabaseSpecific.GetFields()
	if _, ok := fields["unresolved_ranges"]; !ok {
		t.Errorf("expected unresolved_ranges in DatabaseSpecific")
	}
}

func TestExtractVersions_Curl_WithGitRanges(t *testing.T) {
	cve := models.CVE5{
		Metadata: models.CVE5Metadata{
			CVEID:             "CVE-2026-8926",
			AssignerShortName: "curl",
		},
		Containers: struct {
			CNA models.CNA   `json:"cna"`
			ADP []models.CNA `json:"adp,omitempty"`
		}{
			CNA: models.CNA{
				Affected: []models.Affected{
					{
						Vendor:  "curl",
						Product: "curl",
						Versions: []models.Versions{
							{
								Version:     "8.11.1",
								Status:      "affected",
								VersionType: "semver",
								LessThan:    "8.14.2",
							},
							{
								Version:     "8.15.0",
								Status:      "affected",
								VersionType: "semver",
								LessThan:    "8.16.1",
							},
						},
					},
					{
						Vendor:  "curl",
						Product: "curl",
						Repo:    "https://github.com/curl/curl.git",
						Versions: []models.Versions{
							{
								Version:     "e9b9bbac22c26cf67316fa8e6c6b9e831af31949",
								Status:      "affected",
								VersionType: "git",
								LessThan:    "4ae1d7cc2643e4773a136395f12bc02fc6867854",
							},
						},
					},
					{
						Vendor:  "curl",
						Product: "curl",
						Versions: []models.Versions{
							{Version: "8.14.1", Status: "affected"},
							{Version: "8.14.0", Status: "affected"},
							{Version: "8.13.0", Status: "affected"},
							{Version: "8.12.0", Status: "affected"},
							{Version: "8.11.1", Status: "affected"},
						},
					},
				},
			},
		},
	}

	metrics := &models.ConversionMetrics{CVEID: "CVE-2026-8926", CNA: "curl"}
	v := vulns.Vulnerability{
		Vulnerability: &osvschema.Vulnerability{
			Id: "CVE-2026-8926",
		},
	}

	extractor := GetVersionExtractor("curl")
	r := testutils.SetupGitVCR(t)
	cache := &git.InMemoryRepoTagsCache{}
	extractor.ExtractVersions(cve, &v, metrics, []string{"https://github.com/curl/curl.git"}, cache, r.GetDefaultClient())

	if metrics.Outcome != models.Successful {
		t.Errorf("expected outcome to be Successful, got %v", metrics.Outcome)
	}

	if len(v.Affected) != 1 {
		t.Fatalf("expected 1 affected block, got %d", len(v.Affected))
	}

	aff := v.Affected[0]
	// Verify that ONLY the provided Git range is added (no semver ranges, no individual version ranges)
	if len(aff.GetRanges()) != 1 {
		t.Fatalf("expected 1 range (Git only), got %d", len(aff.GetRanges()))
	}
	if aff.GetRanges()[0].GetType() != osvschema.Range_GIT {
		t.Errorf("expected Range_GIT, got %v", aff.GetRanges()[0].GetType())
	}
	if aff.GetRanges()[0].GetRepo() != "https://github.com/curl/curl.git" {
		t.Errorf("expected repo https://github.com/curl/curl.git, got %s", aff.GetRanges()[0].GetRepo())
	}
	events := aff.GetRanges()[0].GetEvents()
	if len(events) != 2 || events[0].GetIntroduced() != "e9b9bbac22c26cf67316fa8e6c6b9e831af31949" || events[1].GetFixed() != "4ae1d7cc2643e4773a136395f12bc02fc6867854" {
		t.Errorf("unexpected events: %+v", events)
	}

	// Verify that the enumerated versions are in the versions array (sorted semver-like)
	wantVersions := []string{"8.11.1", "8.12.0", "8.13.0", "8.14.0", "8.14.1"}
	if diff := cmp.Diff(wantVersions, aff.GetVersions()); diff != "" {
		t.Errorf("versions mismatch (-want +got):\n%s", diff)
	}
}

func TestExtractVersions_Curl_WithoutGitRanges(t *testing.T) {
	cve := models.CVE5{
		Metadata: models.CVE5Metadata{
			CVEID:             "CVE-2024-0001",
			AssignerShortName: "curl",
		},
		Containers: struct {
			CNA models.CNA   `json:"cna"`
			ADP []models.CNA `json:"adp,omitempty"`
		}{
			CNA: models.CNA{
				Affected: []models.Affected{
					{
						Vendor:  "curl",
						Product: "curl",
						Versions: []models.Versions{
							{
								Version:  "8.5.0",
								Status:   "affected",
								LessThan: "8.6.0",
							},
						},
					},
				},
			},
		},
	}

	metrics := &models.ConversionMetrics{CVEID: "CVE-2024-0001", CNA: "curl"}
	v := vulns.Vulnerability{
		Vulnerability: &osvschema.Vulnerability{
			Id: "CVE-2024-0001",
		},
	}

	extractor := GetVersionExtractor("curl")
	r := testutils.SetupGitVCR(t)
	cache := &git.InMemoryRepoTagsCache{}
	extractor.ExtractVersions(cve, &v, metrics, []string{"https://github.com/curl/curl"}, cache, r.GetDefaultClient())

	if len(metrics.Notes) == 0 {
		t.Errorf("expected notes to be populated from default extractor")
	}
}

// offlineTransport fails every outgoing request, proving the tests below
// resolve entirely from the pre-populated cache.
type offlineTransport struct{}

func (offlineTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unexpected network access in test")
}

func cveWithRefs(refs ...models.Reference) models.CVE5 {
	return models.CVE5{
		Containers: struct {
			CNA models.CNA   `json:"cna"`
			ADP []models.CNA `json:"adp,omitempty"`
		}{
			CNA: models.CNA{
				References: refs,
			},
		},
	}
}

// A comparison URL with version tags on both sides should be preferred over
// treating reference links as commits, yielding an introduced..fixed commit
// range resolved via the repository's tags (#2924).
func TestExtractVersionsFromCompareReference(t *testing.T) {
	const (
		repo             = "https://github.com/kovidgoyal/kitty"
		introducedCommit = "85e86bab13d8c3b3c0f3a0d1a2b3c4d5e6f70809"
		fixedCommit      = "9d09b76f4a1c2b3c4d5e6f7a8b9c0d1e2f304050"
	)

	cache := &git.InMemoryRepoTagsCache{}
	cache.SetCanonicalLink(repo, repo)
	cache.Set(repo, git.RepoTagsMap{
		NormalizedTag: map[string]git.NormalizedTag{
			"0-26-1": {OriginalTag: "v0.26.1", Commit: introducedCommit},
			"0-26-2": {OriginalTag: "v0.26.2", Commit: fixedCommit},
		},
	})

	cve := cveWithRefs(models.Reference{URL: "https://github.com/kovidgoyal/kitty/compare/v0.26.1...v0.26.2"})

	v := &vulns.Vulnerability{Vulnerability: &osvschema.Vulnerability{}}
	metrics := &models.ConversionMetrics{}
	extractor := &DefaultVersionExtractor{}
	extractor.ExtractVersions(cve, v, metrics, []string{repo}, cache, &http.Client{Transport: offlineTransport{}})

	if len(v.Affected) != 1 {
		t.Fatalf("expected one affected entry, got %d (metrics: %+v)", len(v.Affected), metrics)
	}
	ranges := v.Affected[0].GetRanges()
	if len(ranges) != 1 {
		t.Fatalf("expected one range, got %+v", ranges)
	}
	r := ranges[0]
	if r.GetRepo() != repo {
		t.Errorf("Range.Repo = %q, want %q", r.GetRepo(), repo)
	}
	if r.GetType() != osvschema.Range_GIT {
		t.Errorf("Range.Type = %v, want %v", r.GetType(), osvschema.Range_GIT)
	}
	events := r.GetEvents()
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %+v", events)
	}
	if events[0].GetIntroduced() != introducedCommit {
		t.Errorf("Introduced = %q, want %q", events[0].GetIntroduced(), introducedCommit)
	}
	if events[1].GetFixed() != fixedCommit {
		t.Errorf("Fixed = %q, want %q", events[1].GetFixed(), fixedCommit)
	}
	if !slices.Contains(metrics.VersionSources, models.VersionSourceRefsCompare) {
		t.Errorf("VersionSources = %v, want to contain %q", metrics.VersionSources, models.VersionSourceRefsCompare)
	}
}

// A branch comparison (no version-like sides) must not produce a range.
func TestExtractVersionsFromBranchCompareReference(t *testing.T) {
	const repo = "https://gitlab.com/mayan-edms/mayan-edms"

	cache := &git.InMemoryRepoTagsCache{}
	cache.SetCanonicalLink(repo, repo)

	cve := cveWithRefs(models.Reference{URL: "https://gitlab.com/mayan-edms/mayan-edms/-/compare/development...master"})

	v := &vulns.Vulnerability{Vulnerability: &osvschema.Vulnerability{}}
	metrics := &models.ConversionMetrics{}
	extractor := &DefaultVersionExtractor{}
	extractor.ExtractVersions(cve, v, metrics, []string{repo}, cache, &http.Client{Transport: offlineTransport{}})

	if len(v.Affected) != 0 {
		t.Errorf("expected no affected entries, got %+v", v.Affected)
	}
	if slices.Contains(metrics.VersionSources, models.VersionSourceRefsCompare) {
		t.Errorf("VersionSources = %v, unexpectedly contains %q", metrics.VersionSources, models.VersionSourceRefsCompare)
	}
}

func TestWordPressExtractor(t *testing.T) {
	t.Parallel()

	t.Run("Single-version preset difference: WPScan uses 0..X while Wordfence and Patchstack use X..X", func(t *testing.T) {
		t.Parallel()
		makeSingleVersCVE := func(cna string) models.CVE5 {
			cve := models.CVE5{
				Metadata: models.CVE5Metadata{CVEID: "CVE-2025-7504", AssignerShortName: cna},
			}
			cve.Containers.CNA.Affected = []models.Affected{{
				Product: "Friends",
				Versions: []models.Versions{{
					Status:  "affected",
					Version: "3.5.1",
				}},
			}}

			return cve
		}
		refs := vulns.ClassifyReferences([]models.Reference{{URL: "https://wordpress.org/plugins/friends/"}})

		// WPScan treats a single version as 0 up to X.
		vWPScan := vulns.Vulnerability{Vulnerability: &osvschema.Vulnerability{Id: "CVE-2025-7504", References: slices.Clone(refs)}}
		GetVersionExtractor("WPScan").ExtractVersions(makeSingleVersCVE("WPScan"), &vWPScan, &models.ConversionMetrics{}, nil, &git.InMemoryRepoTagsCache{}, nil)
		wantWPScan := []*osvschema.Affected{{
			Package: &osvschema.Package{Ecosystem: "WordPress:Plugin", Name: "friends"},
			Ranges: []*osvschema.Range{{
				Type:   osvschema.Range_ECOSYSTEM,
				Events: []*osvschema.Event{{Introduced: "0"}, {LastAffected: "3.5.1"}},
			}},
		}}
		if diff := cmp.Diff(wantWPScan, vWPScan.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("WPScan single-version mismatch (-want +got):\n%s", diff)
		}

		// Wordfence and Patchstack treat a single version as X only.
		for _, cna := range []string{"Wordfence", "Patchstack"} {
			vCNA := vulns.Vulnerability{Vulnerability: &osvschema.Vulnerability{Id: "CVE-2025-7504", References: slices.Clone(refs)}}
			GetVersionExtractor(cna).ExtractVersions(makeSingleVersCVE(cna), &vCNA, &models.ConversionMetrics{}, nil, &git.InMemoryRepoTagsCache{}, nil)
			wantExact := []*osvschema.Affected{{
				Package: &osvschema.Package{Ecosystem: "WordPress:Plugin", Name: "friends"},
				Ranges: []*osvschema.Range{{
					Type:   osvschema.Range_ECOSYSTEM,
					Events: []*osvschema.Event{{Introduced: "3.5.1"}, {LastAffected: "3.5.1"}},
				}},
			}}
			if diff := cmp.Diff(wantExact, vCNA.Affected, protocmp.Transform()); diff != "" {
				t.Errorf("%s single-version mismatch (-want +got):\n%s", cna, diff)
			}
		}
	})

	t.Run("emits separate GIT and WordPress ECOSYSTEM affected blocks without unresolved_ranges", func(t *testing.T) {
		t.Parallel()
		repoURL := "https://github.com/yoast/wordpress-seo"
		cve := loadTestData(t, "CVE-2026-1293")
		metrics := &models.ConversionMetrics{CVEID: "CVE-2026-1293", CNA: "Wordfence"}
		v := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2026-1293",
				References: vulns.ClassifyReferences(identifyPossibleURLs(cve)),
			},
		}

		cache := &git.InMemoryRepoTagsCache{}
		cache.SetCanonicalLink(repoURL, repoURL)
		cache.Set(repoURL, git.RepoTagsMap{
			NormalizedTag: map[string]git.NormalizedTag{
				"26-8": {
					OriginalTag: "26.8",
					Commit:      "1111111111111111111111111111111111111111",
				},
			},
		})

		extractor := GetVersionExtractor("Wordfence")
		extractor.ExtractVersions(cve, &v, metrics, []string{repoURL}, cache, nil)

		if metrics.Outcome != models.Successful {
			t.Errorf("Outcome = %v, want Successful", metrics.Outcome)
		}
		if metrics.UnresolvedRangesCount != 0 {
			t.Errorf("UnresolvedRangesCount = %d, want 0", metrics.UnresolvedRangesCount)
		}
		if v.DatabaseSpecific != nil {
			if _, ok := v.DatabaseSpecific.GetFields()["unresolved_ranges"]; ok {
				t.Errorf("unexpected unresolved_ranges in DatabaseSpecific: %v", v.DatabaseSpecific)
			}
		}

		wantAffected := []*osvschema.Affected{
			{
				Ranges: []*osvschema.Range{{
					Type: osvschema.Range_GIT,
					Repo: repoURL,
					Events: []*osvschema.Event{
						{Introduced: "0"},
						{LastAffected: "1111111111111111111111111111111111111111"},
					},
					DatabaseSpecific: mustParseDBSpecific(t, `{
						"extracted_events": [
							{
								"source": "AFFECTED_FIELD",
								"strategy": "StandardRange",
								"range": [
									{"introduced": "0"},
									{"last_affected": "26.8"}
								]
							}
						]
					}`),
				}},
			},
			{
				Package: &osvschema.Package{
					Ecosystem: "WordPress:Plugin",
					Name:      "wordpress-seo",
				},
				Ranges: []*osvschema.Range{{
					Type: osvschema.Range_ECOSYSTEM,
					Events: []*osvschema.Event{
						{Introduced: "0"},
						{LastAffected: "26.8"},
					},
				}},
			},
		}

		if diff := cmp.Diff(wantAffected, v.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("Affected mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("Wordfence trac changeset query slug, safe v-prefix normalization, and no caller slice mutation", func(t *testing.T) {
		t.Parallel()
		cve := models.CVE5{
			Metadata: models.CVE5Metadata{
				CVEID:             "CVE-2025-7327",
				AssignerShortName: "Wordfence",
			},
		}
		cve.Containers.CNA.Affected = []models.Affected{
			{
				Product: "Widget for Google Reviews",
				Versions: []models.Versions{
					{
						Status:          "affected",
						Version:         "various", // Non-version word should normalize to "0" without mutating caller slice
						LessThanOrEqual: "v3.1.2",
						Changes: []models.Change{
							{At: "V3.1.3", Status: "unaffected"},
						},
					},
				},
			},
		}
		refs := []models.Reference{
			{URL: "https://plugins.trac.wordpress.org/changeset?sfp_email=&new=3316262%40business-reviews-wp%2Ftrunk&old=3201057%40business-reviews-wp%2Ftrunk"},
		}

		metrics := &models.ConversionMetrics{CVEID: "CVE-2025-7327", CNA: "Wordfence"}
		v := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2025-7327",
				References: vulns.ClassifyReferences(refs),
			},
		}

		GetVersionExtractor("Wordfence").ExtractVersions(cve, &v, metrics, nil, &git.InMemoryRepoTagsCache{}, nil)

		if cve.Containers.CNA.Affected[0].Versions[0].Version != "various" || cve.Containers.CNA.Affected[0].Versions[0].LessThanOrEqual != "v3.1.2" {
			t.Errorf("caller CVE slice was mutated in place: %+v", cve.Containers.CNA.Affected[0].Versions[0])
		}

		wantAffected := []*osvschema.Affected{{
			Package: &osvschema.Package{
				Ecosystem: "WordPress:Plugin",
				Name:      "business-reviews-wp",
			},
			Ranges: []*osvschema.Range{{
				Type: osvschema.Range_ECOSYSTEM,
				Events: []*osvschema.Event{
					{Introduced: "0"},
					{Fixed: "3.1.3"},
				},
			}},
		}}
		if diff := cmp.Diff(wantAffected, v.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("Affected mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("Multi-product CVE maps each slug to its own Affected block and skips unmatched Pro edition", func(t *testing.T) {
		t.Parallel()
		cve := models.CVE5{
			Metadata: models.CVE5Metadata{
				CVEID:             "CVE-2025-7654",
				AssignerShortName: "Wordfence",
			},
		}
		cve.Containers.CNA.Affected = []models.Affected{
			{
				Product: "Amela",
				Versions: []models.Versions{
					{Status: "affected", Version: "*", LessThanOrEqual: "1.0.13"},
				},
			},
			{
				Product: "Amela Pro",
				Versions: []models.Versions{
					{Status: "affected", Version: "*", LessThanOrEqual: "9.9.9"},
				},
			},
			{
				Product: "FunnelKit Automations – Email Marketing Automation",
				Versions: []models.Versions{
					{Status: "affected", Version: "0", LessThanOrEqual: "3.6.3"},
				},
			},
		}
		refs := []models.Reference{
			{URL: "https://themes.trac.wordpress.org/changeset?old=196757%40amela&new=196757%40amela"},
			{URL: "https://plugins.trac.wordpress.org/browser/wp-marketing-automations/tags/3.6.3/file.php"},
		}

		metrics := &models.ConversionMetrics{CVEID: "CVE-2025-7654", CNA: "Wordfence"}
		v := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2025-7654",
				References: vulns.ClassifyReferences(refs),
			},
		}

		GetVersionExtractor("Wordfence").ExtractVersions(cve, &v, metrics, nil, &git.InMemoryRepoTagsCache{}, nil)

		wantAffected := []*osvschema.Affected{
			{
				Package: &osvschema.Package{
					Ecosystem: "WordPress:Plugin",
					Name:      "wp-marketing-automations",
				},
				Ranges: []*osvschema.Range{{
					Type: osvschema.Range_ECOSYSTEM,
					Events: []*osvschema.Event{
						{Introduced: "0"},
						{LastAffected: "3.6.3"},
					},
				}},
			},
			{
				Package: &osvschema.Package{
					Ecosystem: "WordPress:Theme",
					Name:      "amela",
				},
				Ranges: []*osvschema.Range{{
					Type: osvschema.Range_ECOSYSTEM,
					Events: []*osvschema.Event{
						{Introduced: "0"},
						{LastAffected: "1.0.13"},
					},
				}},
			},
		}
		if diff := cmp.Diff(wantAffected, v.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("Affected mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("Wildcard all-versions, operator-prefixed bounds, and Patchstack near-duplicate reference suppression", func(t *testing.T) {
		t.Parallel()
		cve := models.CVE5{
			Metadata: models.CVE5Metadata{
				CVEID:             "CVE-2026-32567",
				AssignerShortName: "Patchstack",
			},
		}
		cve.Containers.CNA.Affected = []models.Affected{
			{
				Product: "Sample Plugin",
				Versions: []models.Versions{
					{Status: "affected", Version: "n/a", LessThanOrEqual: "< 5.3.0"},
				},
			},
		}
		refs := []models.Reference{
			{URL: "https://patchstack.com/database/Wordpress/Plugin/sample-plugin/vulnerability/vuln"},
			{URL: "https://wordpress.org/plugins/sample-plugin/#developers"},
		}
		metrics := &models.ConversionMetrics{CVEID: "CVE-2026-32567", CNA: "Patchstack"}
		v := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2026-32567",
				References: vulns.ClassifyReferences(refs),
			},
		}

		GetVersionExtractor("Patchstack").ExtractVersions(cve, &v, metrics, nil, &git.InMemoryRepoTagsCache{}, nil)

		wantAffected := []*osvschema.Affected{{
			Package: &osvschema.Package{
				Ecosystem: "WordPress:Plugin",
				Name:      "sample-plugin",
			},
			Ranges: []*osvschema.Range{{
				Type: osvschema.Range_ECOSYSTEM,
				Events: []*osvschema.Event{
					{Introduced: "0"},
					{Fixed: "5.3.0"},
				},
			}},
		}}
		if diff := cmp.Diff(wantAffected, v.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("Affected mismatch (-want +got):\n%s", diff)
		}
		if len(v.References) != 2 {
			t.Errorf("expected existing wordpress.org/#developers reference not to be duplicated, got %d refs: %+v", len(v.References), v.References)
		}

		// Verify WPScan wildcard lessThanOrEqual: "*" produces open-ended introduced: "0".
		cveWildcard := models.CVE5{
			Metadata: models.CVE5Metadata{CVEID: "CVE-2026-15413", AssignerShortName: "WPScan"},
		}
		cveWildcard.Containers.CNA.Affected = []models.Affected{
			{
				Product: "Link Factory",
				Versions: []models.Versions{
					{Status: "affected", Version: "0", LessThanOrEqual: "*"},
				},
			},
		}
		vWild := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2026-15413",
				References: vulns.ClassifyReferences([]models.Reference{{URL: "https://wordpress.org/plugins/link-factory/"}}),
			},
		}
		GetVersionExtractor("WPScan").ExtractVersions(cveWildcard, &vWild, &models.ConversionMetrics{}, nil, &git.InMemoryRepoTagsCache{}, nil)
		wantWild := []*osvschema.Affected{{
			Package: &osvschema.Package{Ecosystem: "WordPress:Plugin", Name: "link-factory"},
			Ranges: []*osvschema.Range{{
				Type:   osvschema.Range_ECOSYSTEM,
				Events: []*osvschema.Event{{Introduced: "0"}},
			}},
		}}
		if diff := cmp.Diff(wantWild, vWild.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("Wildcard Affected mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("Patchstack mixed-case URL overrides mismatched collectionURL and keeps references sorted", func(t *testing.T) {
		t.Parallel()
		cve := models.CVE5{
			Metadata: models.CVE5Metadata{
				CVEID:             "CVE-2025-53586",
				AssignerShortName: "Patchstack",
			},
		}
		cve.Containers.CNA.Affected = []models.Affected{
			{
				CollectionURL: "https://wordpress.org/plugins/",
				Product:       "WeMusic",
				Versions: []models.Versions{
					{
						Status:   "affected",
						Version:  "0",
						LessThan: "1.9.2",
					},
				},
			},
		}
		refs := []models.Reference{
			{URL: "https://patchstack.com/database/Wordpress/Theme/noo-wemusic/vulnerability/wordpress-wemusic-theme-1-9-1-vuln?_s_id=cve"},
			{URL: "https://z-example.com/advisory"},
		}

		metrics := &models.ConversionMetrics{CVEID: "CVE-2025-53586", CNA: "Patchstack"}
		v := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2025-53586",
				References: vulns.ClassifyReferences(refs),
			},
		}

		GetVersionExtractor("Patchstack").ExtractVersions(cve, &v, metrics, nil, &git.InMemoryRepoTagsCache{}, nil)

		wantAffected := []*osvschema.Affected{{
			Package: &osvschema.Package{
				Ecosystem: "WordPress:Theme",
				Name:      "noo-wemusic",
			},
			Ranges: []*osvschema.Range{{
				Type: osvschema.Range_ECOSYSTEM,
				Events: []*osvschema.Event{
					{Introduced: "0"},
					{Fixed: "1.9.2"},
				},
			}},
		}}
		if diff := cmp.Diff(wantAffected, v.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("Affected mismatch (-want +got):\n%s", diff)
		}

		if len(v.References) != 3 || v.References[1].GetUrl() != "https://wordpress.org/themes/noo-wemusic/" {
			t.Errorf("expected sorted references containing wordpress.org/themes/noo-wemusic/, got: %+v", v.References)
		}
	})

	t.Run("WPScan legacy version == lessThan normalized to 0..fixed and NoRanges outcome when versions missing", func(t *testing.T) {
		t.Parallel()
		cve := models.CVE5{
			Metadata: models.CVE5Metadata{
				CVEID:             "CVE-2020-36510",
				AssignerShortName: "WPScan",
			},
		}
		cve.Containers.CNA.Affected = []models.Affected{
			{
				Product: "WP-Stats",
				Versions: []models.Versions{
					{
						Status:   "affected",
						Version:  "2.52",
						LessThan: "2.52",
					},
				},
			},
		}
		refs := []models.Reference{
			{URL: "https://wordpress.org/plugins/wp-stats/"},
		}

		metrics := &models.ConversionMetrics{CVEID: "CVE-2020-36510", CNA: "WPScan"}
		v := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2020-36510",
				References: vulns.ClassifyReferences(refs),
			},
		}

		GetVersionExtractor("WPScan").ExtractVersions(cve, &v, metrics, nil, &git.InMemoryRepoTagsCache{}, nil)

		wantAffected := []*osvschema.Affected{{
			Package: &osvschema.Package{
				Ecosystem: "WordPress:Plugin",
				Name:      "wp-stats",
			},
			Ranges: []*osvschema.Range{{
				Type: osvschema.Range_ECOSYSTEM,
				Events: []*osvschema.Event{
					{Introduced: "0"},
					{Fixed: "2.52"},
				},
			}},
		}}
		if diff := cmp.Diff(wantAffected, v.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("Affected mismatch (-want +got):\n%s", diff)
		}

		// Also verify NoRanges outcome when slug exists cleanly, repos is empty, and no versions can be extracted.
		cveNoVers := models.CVE5{
			Metadata: models.CVE5Metadata{CVEID: "CVE-2026-9999", AssignerShortName: "Wordfence"},
		}
		metricsNoVers := &models.ConversionMetrics{CVEID: "CVE-2026-9999", CNA: "Wordfence"}
		vNoVers := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2026-9999",
				References: vulns.ClassifyReferences(refs),
			},
		}
		GetVersionExtractor("Wordfence").ExtractVersions(cveNoVers, &vNoVers, metricsNoVers, nil, &git.InMemoryRepoTagsCache{}, nil)
		models.DetermineOutcome(metricsNoVers)
		if metricsNoVers.Outcome != models.NoRanges {
			t.Errorf("Outcome = %v, want NoRanges", metricsNoVers.Outcome)
		}
	})

	t.Run("Legacy V4 version == lessThanOrEqual, hyphen ranges, and release-date parentheticals", func(t *testing.T) {
		t.Parallel()
		cve := models.CVE5{
			Metadata: models.CVE5Metadata{
				CVEID:             "CVE-2022-0210",
				AssignerShortName: "Wordfence",
			},
		}
		cve.Containers.CNA.Affected = []models.Affected{
			{
				Product: "Random Banner",
				Versions: []models.Versions{
					{Status: "affected", Version: "4.1.4", LessThanOrEqual: "4.1.4"},
					{Status: "affected", Version: "5.0.0 - 5.2.3"},
				},
			},
		}
		refs := []models.Reference{
			{URL: "https://plugins.trac.wordpress.org/browser/random-banner/tags/4.1.4/model.php"},
		}
		v := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2022-0210",
				References: vulns.ClassifyReferences(refs),
			},
		}
		GetVersionExtractor("Wordfence").ExtractVersions(cve, &v, &models.ConversionMetrics{}, nil, &git.InMemoryRepoTagsCache{}, nil)

		wantAffected := []*osvschema.Affected{{
			Package: &osvschema.Package{Ecosystem: "WordPress:Plugin", Name: "random-banner"},
			Ranges: []*osvschema.Range{
				{
					Type:   osvschema.Range_ECOSYSTEM,
					Events: []*osvschema.Event{{Introduced: "0"}, {LastAffected: "4.1.4"}},
				},
				{
					Type:   osvschema.Range_ECOSYSTEM,
					Events: []*osvschema.Event{{Introduced: "5.0.0"}, {LastAffected: "5.2.3"}},
				},
			},
		}}
		if diff := cmp.Diff(wantAffected, v.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("Affected mismatch (-want +got):\n%s", diff)
		}

		// Patchstack release-date parenthetical and non-wordpress.org collectionURL (no wordpress.org link added).
		cvePS := models.CVE5{
			Metadata: models.CVE5Metadata{
				CVEID:             "CVE-2025-31100",
				AssignerShortName: "Patchstack",
			},
		}
		cvePS.Containers.CNA.Affected = []models.Affected{
			{
				CollectionURL: "https://codecanyon.net",
				PackageName:   "school-management",
				Product:       "School Management",
				Versions: []models.Versions{
					{Status: "affected", Version: "n/a", LessThanOrEqual: "1.93.1 (02-07-2025)"},
				},
			},
		}
		psRefs := []models.Reference{
			{URL: "https://patchstack.com/database/wordpress/plugin/school-management/vulnerability/vuln"},
		}
		vPS := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2025-31100",
				References: vulns.ClassifyReferences(psRefs),
			},
		}
		GetVersionExtractor("Patchstack").ExtractVersions(cvePS, &vPS, &models.ConversionMetrics{}, nil, &git.InMemoryRepoTagsCache{}, nil)

		wantPS := []*osvschema.Affected{{
			Package: &osvschema.Package{Ecosystem: "WordPress:Plugin", Name: "school-management"},
			Ranges: []*osvschema.Range{{
				Type:   osvschema.Range_ECOSYSTEM,
				Events: []*osvschema.Event{{Introduced: "0"}, {LastAffected: "1.93.1"}},
			}},
		}}
		if diff := cmp.Diff(wantPS, vPS.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("Patchstack Affected mismatch (-want +got):\n%s", diff)
		}
		if len(vPS.References) != 1 {
			t.Errorf("expected codecanyon.net plugin not to synthesize wordpress.org link, got refs: %+v", vPS.References)
		}
	})

	t.Run("WPScan legacy V4 wildcard-suffixed lessThan quirks", func(t *testing.T) {
		t.Parallel()
		// 1. Single-entry {version: X, lessThan: "X*", changes: [{at: X, status: "unaffected"}]} -> 0..X (CVE-2022-1281).
		cveSingle := models.CVE5{
			Metadata: models.CVE5Metadata{CVEID: "CVE-2022-1281", AssignerShortName: "WPScan"},
		}
		cveSingle.Containers.CNA.Affected = []models.Affected{
			{
				Product: "Photo Gallery",
				Versions: []models.Versions{
					{
						Status:   "affected",
						Version:  "1.6.3",
						LessThan: "1.6.3*",
						Changes:  []models.Change{{At: "1.6.3", Status: "unaffected"}},
					},
				},
			},
		}
		vSingle := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2022-1281",
				References: vulns.ClassifyReferences([]models.Reference{{URL: "https://plugins.trac.wordpress.org/changeset/2706797/photo-gallery/trunk/file.php"}}),
			},
		}
		GetVersionExtractor("WPScan").ExtractVersions(cveSingle, &vSingle, &models.ConversionMetrics{}, nil, &git.InMemoryRepoTagsCache{}, nil)

		wantSingle := []*osvschema.Affected{{
			Package: &osvschema.Package{Ecosystem: "WordPress:Plugin", Name: "photo-gallery"},
			Ranges: []*osvschema.Range{{
				Type:   osvschema.Range_ECOSYSTEM,
				Events: []*osvschema.Event{{Introduced: "0"}, {LastAffected: "1.6.3"}},
			}},
		}}
		if diff := cmp.Diff(wantSingle, vSingle.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("CVE-2022-1281 mismatch (-want +got):\n%s", diff)
		}

		// 2. Paired {version: A, lessThan: "A*"} + {version: B, lessThan: B} -> A..B fixed (CVE-2021-25118).
		cvePaired := models.CVE5{
			Metadata: models.CVE5Metadata{CVEID: "CVE-2021-25118", AssignerShortName: "WPScan"},
		}
		cvePaired.Containers.CNA.Affected = []models.Affected{
			{
				Product: "Yoast SEO",
				Versions: []models.Versions{
					{Status: "affected", Version: "16.7", LessThan: "16.7*"},
					{Status: "affected", Version: "17.3", LessThan: "17.3"},
				},
			},
		}
		vPaired := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2021-25118",
				References: vulns.ClassifyReferences([]models.Reference{{URL: "https://wordpress.org/plugins/wordpress-seo/"}}),
			},
		}
		GetVersionExtractor("WPScan").ExtractVersions(cvePaired, &vPaired, &models.ConversionMetrics{}, nil, &git.InMemoryRepoTagsCache{}, nil)

		wantPaired := []*osvschema.Affected{{
			Package: &osvschema.Package{Ecosystem: "WordPress:Plugin", Name: "wordpress-seo"},
			Ranges: []*osvschema.Range{{
				Type:   osvschema.Range_ECOSYSTEM,
				Events: []*osvschema.Event{{Introduced: "16.7"}, {Fixed: "17.3"}},
			}},
		}}
		if diff := cmp.Diff(wantPaired, vPaired.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("CVE-2021-25118 mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("Wildcard upper bound with unaffected change prefers fix version over open-ended range", func(t *testing.T) {
		t.Parallel()
		cve := models.CVE5{
			Metadata: models.CVE5Metadata{CVEID: "CVE-2026-9001", AssignerShortName: "Wordfence"},
		}
		cve.Containers.CNA.Affected = []models.Affected{
			{
				Product: "Sample Plugin",
				Versions: []models.Versions{
					{
						Status:          "affected",
						Version:         "0",
						LessThanOrEqual: "*",
						Changes:         []models.Change{{At: "2.0.0", Status: "unaffected"}},
					},
				},
			},
		}
		v := vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				Id:         "CVE-2026-9001",
				References: vulns.ClassifyReferences([]models.Reference{{URL: "https://wordpress.org/plugins/sample-plugin/"}}),
			},
		}
		GetVersionExtractor("Wordfence").ExtractVersions(cve, &v, &models.ConversionMetrics{}, nil, &git.InMemoryRepoTagsCache{}, nil)

		want := []*osvschema.Affected{{
			Package: &osvschema.Package{Ecosystem: "WordPress:Plugin", Name: "sample-plugin"},
			Ranges: []*osvschema.Range{{
				Type:   osvschema.Range_ECOSYSTEM,
				Events: []*osvschema.Event{{Introduced: "0"}, {Fixed: "2.0.0"}},
			}},
		}}
		if diff := cmp.Diff(want, v.Affected, protocmp.Transform()); diff != "" {
			t.Errorf("Affected mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("Host-anchored wordpress.org regexes reject developer docs, accept locale subdomains, and anchor Trac changeset params", func(t *testing.T) {
		t.Parallel()
		// 1. developer.wordpress.org/plugins/security/... must NOT be extracted as plugin slug "security".
		vDev := &vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				References: vulns.ClassifyReferences([]models.Reference{
					{URL: "https://developer.wordpress.org/plugins/security/nonces/"},
					{URL: "https://developer.wordpress.org/themes/basics/"},
				}),
			},
		}
		if got := extractWordPressPackages(models.CVE5{}, vDev); len(got) != 0 {
			t.Errorf("expected developer.wordpress.org doc links to be ignored, got %+v", got)
		}

		// 2. Localized wordpress.org subdomains (e.g. en-gb., it.) must still extract valid slugs.
		vLocale := &vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				References: vulns.ClassifyReferences([]models.Reference{
					{URL: "https://en-gb.wordpress.org/plugins/custom-field-suite/"},
					{URL: "https://it.wordpress.org/themes/meris/"},
				}),
			},
		}
		gotLocale := extractWordPressPackages(models.CVE5{}, vLocale)
		if len(gotLocale) != 2 || gotLocale[0].slug != "custom-field-suite" || gotLocale[0].ecosystem != wpEcosystemPlugin || gotLocale[1].slug != "meris" || gotLocale[1].ecosystem != wpEcosystemTheme {
			t.Errorf("unexpected localized wordpress.org targets: %+v", gotLocale)
		}

		// 3. Trac changeset query params with a trailing @ email must not capture the email domain.
		vTrac := &vulns.Vulnerability{
			Vulnerability: &osvschema.Vulnerability{
				References: vulns.ClassifyReferences([]models.Reference{
					{URL: "https://plugins.trac.wordpress.org/changeset?new=3316262%40business-reviews-wp%2Ftrunk&sfp_email=user@example.com"},
					{URL: "https://themes.trac.wordpress.org/changeset?old=196757%40amela&sfp_email=user@example.com"},
				}),
			},
		}
		gotTrac := extractWordPressPackages(models.CVE5{}, vTrac)
		if len(gotTrac) != 2 || gotTrac[0].slug != "business-reviews-wp" || gotTrac[0].ecosystem != wpEcosystemPlugin || gotTrac[1].slug != "amela" || gotTrac[1].ecosystem != wpEcosystemTheme {
			t.Errorf("unexpected Trac changeset targets with trailing email param: %+v", gotTrac)
		}
	})
}

func TestExtractVersions_Linux_MixedGitAndSemver(t *testing.T) {
	const linuxRepo = "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git"

	tests := []struct {
		name         string
		affected     []models.Affected
		wantAffected []*osvschema.Affected
	}{
		{
			name: "backported semver in git block is routed to ECOSYSTEM instead of GIT (CVE-2026-99276)",
			affected: []models.Affected{
				{
					Vendor:        "Linux",
					Product:       "Linux",
					Repo:          linuxRepo,
					DefaultStatus: "unaffected",
					Versions: []models.Versions{
						{
							Version:     "d7fd1fa8be5d3752dc0c78349eb7a0f86ffc1642",
							LessThan:    "4e4e8b76cc5f2f53a6f7f128fd5171e50b868190",
							Status:      "affected",
							VersionType: "git",
						},
						{
							Version:     "d7fd1fa8be5d3752dc0c78349eb7a0f86ffc1642",
							LessThan:    "b4bae7c2bb07ec8d83f5b17e649f7b72bf1fb1bf",
							Status:      "affected",
							VersionType: "git",
						},
						{
							Version:     "e7fb6b0adca9ff3ee145217b4be6bd61ffdbbd6c",
							LessThan:    "2e8c094bbcf6b249e13fd4c735db9fd6d11986be",
							Status:      "affected",
							VersionType: "git",
						},
						{
							Version:     "7.2.8",
							LessThan:    "7.3",
							Status:      "affected",
							VersionType: "semver",
						},
					},
				},
				{
					Vendor:        "Linux",
					Product:       "Linux",
					Repo:          linuxRepo,
					DefaultStatus: "affected",
					Versions: []models.Versions{
						{Version: "7.3", Status: "affected", VersionType: "semver"},
						{Version: "0", LessThan: "7.3", Status: "unaffected", VersionType: "semver"},
						{Version: "7.3.2", LessThanOrEqual: "7.3.*", Status: "unaffected", VersionType: "semver"},
						{Version: "7.4", LessThanOrEqual: "*", Status: "unaffected", VersionType: "semver"},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: linuxRepo,
							Events: []*osvschema.Event{
								{Introduced: "d7fd1fa8be5d3752dc0c78349eb7a0f86ffc1642"},
								{Fixed: "4e4e8b76cc5f2f53a6f7f128fd5171e50b868190"},
								{Fixed: "b4bae7c2bb07ec8d83f5b17e649f7b72bf1fb1bf"},
							},
						},
						{
							Type: osvschema.Range_GIT,
							Repo: linuxRepo,
							Events: []*osvschema.Event{
								{Introduced: "e7fb6b0adca9ff3ee145217b4be6bd61ffdbbd6c"},
								{Fixed: "2e8c094bbcf6b249e13fd4c735db9fd6d11986be"},
							},
						},
					},
				},
				{
					Package: &osvschema.Package{Ecosystem: "Linux", Name: "Kernel"},
					Ranges: []*osvschema.Range{
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "7.2.8"}, {Fixed: "7.3"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "7.3.0"}, {Fixed: "7.3.2"}}},
					},
				},
			},
		},
		{
			name: "zero-introduced semver ranges in git block do not pollute GIT or widen inverse branches (CVE-2026-100080)",
			affected: []models.Affected{
				{
					Vendor:        "Linux",
					Product:       "Linux",
					Repo:          linuxRepo,
					DefaultStatus: "unaffected",
					Versions: []models.Versions{
						{
							Version:     "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2",
							LessThan:    "a3e77da9f843e4ab93917d30c314f0283e28c124",
							Status:      "affected",
							VersionType: "git",
						},
						{
							Version:     "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2",
							LessThan:    "213ba5bd81b7e97ac6e6190b8f3bc6ba76123625",
							Status:      "affected",
							VersionType: "git",
						},
						{Version: "0", LessThan: "5.10.274", Status: "affected", VersionType: "semver"},
						{Version: "0", LessThan: "5.15.225", Status: "affected", VersionType: "semver"},
						{Version: "0", LessThan: "6.1.192", Status: "affected", VersionType: "semver"},
					},
				},
				{
					Vendor:        "Linux",
					Product:       "Linux",
					Repo:          linuxRepo,
					DefaultStatus: "affected",
					Versions: []models.Versions{
						{Version: "5.10.274", LessThanOrEqual: "5.10.*", Status: "unaffected", VersionType: "semver"},
						{Version: "5.15.225", LessThanOrEqual: "5.15.*", Status: "unaffected", VersionType: "semver"},
						{Version: "6.1.192", LessThanOrEqual: "6.1.*", Status: "unaffected", VersionType: "semver"},
						{Version: "6.2", LessThanOrEqual: "*", Status: "unaffected", VersionType: "semver"},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: linuxRepo,
							Events: []*osvschema.Event{
								{Introduced: "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2"},
								{Fixed: "a3e77da9f843e4ab93917d30c314f0283e28c124"},
								{Fixed: "213ba5bd81b7e97ac6e6190b8f3bc6ba76123625"},
							},
						},
					},
				},
				{
					Package: &osvschema.Package{Ecosystem: "Linux", Name: "Kernel"},
					Ranges: []*osvschema.Range{
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "0"}, {Fixed: "5.10.274"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "5.11.0"}, {Fixed: "5.15.225"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "5.16.0"}, {Fixed: "6.1.192"}}},
					},
				},
			},
		},
		{
			name: "multiple backports with mainline introduction reconcile to tight disjoint intervals (CVE-2023-52457)",
			affected: []models.Affected{
				{
					Vendor:        "Linux",
					Product:       "Linux",
					Repo:          linuxRepo,
					DefaultStatus: "unaffected",
					Versions: []models.Versions{
						{
							Version:     "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
							LessThan:    "f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3b2a1f6e5",
							Status:      "affected",
							VersionType: "git",
						},
						{Version: "5.4.225", LessThan: "5.4.268", Status: "affected", VersionType: "semver"},
						{Version: "5.10.156", LessThan: "5.10.209", Status: "affected", VersionType: "semver"},
						{Version: "5.15.80", LessThan: "5.15.148", Status: "affected", VersionType: "semver"},
						{Version: "6.0.10", LessThan: "6.1", Status: "affected", VersionType: "semver"},
					},
				},
				{
					Vendor:        "Linux",
					Product:       "Linux",
					Repo:          linuxRepo,
					DefaultStatus: "affected",
					Versions: []models.Versions{
						{Version: "6.1", Status: "affected", VersionType: "semver"},
						{Version: "0", LessThan: "6.1", Status: "unaffected", VersionType: "semver"},
						{Version: "5.4.268", LessThanOrEqual: "5.4.*", Status: "unaffected", VersionType: "semver"},
						{Version: "5.10.209", LessThanOrEqual: "5.10.*", Status: "unaffected", VersionType: "semver"},
						{Version: "5.15.148", LessThanOrEqual: "5.15.*", Status: "unaffected", VersionType: "semver"},
						{Version: "6.1.75", LessThanOrEqual: "6.1.*", Status: "unaffected", VersionType: "semver"},
						{Version: "6.6.14", LessThanOrEqual: "6.6.*", Status: "unaffected", VersionType: "semver"},
						{Version: "6.7.2", LessThanOrEqual: "6.7.*", Status: "unaffected", VersionType: "semver"},
						{Version: "6.8", LessThanOrEqual: "*", Status: "unaffected", VersionType: "semver"},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: linuxRepo,
							Events: []*osvschema.Event{
								{Introduced: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"},
								{Fixed: "f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3b2a1f6e5"},
							},
						},
					},
				},
				{
					Package: &osvschema.Package{Ecosystem: "Linux", Name: "Kernel"},
					Ranges: []*osvschema.Range{
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "5.4.225"}, {Fixed: "5.4.268"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "5.10.156"}, {Fixed: "5.10.209"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "5.15.80"}, {Fixed: "5.15.148"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "6.0.10"}, {Fixed: "6.1"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "6.1.0"}, {Fixed: "6.1.75"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "6.2.0"}, {Fixed: "6.6.14"}}},
						{Type: osvschema.Range_ECOSYSTEM, Events: []*osvschema.Event{{Introduced: "6.7.0"}, {Fixed: "6.7.2"}}},
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cve := models.CVE5{
				Metadata: models.CVE5Metadata{
					CVEID:             "CVE-2026-99999",
					AssignerShortName: "Linux",
				},
			}
			cve.Containers.CNA.Affected = tc.affected

			metrics := &models.ConversionMetrics{CVEID: "CVE-2026-99999", CNA: "Linux"}
			v := vulns.Vulnerability{
				Vulnerability: &osvschema.Vulnerability{Id: "CVE-2026-99999"},
			}

			extractor := GetVersionExtractor("Linux")
			extractor.ExtractVersions(cve, &v, metrics, []string{linuxRepo}, &git.InMemoryRepoTagsCache{}, nil)
			conversion.GroupAffectedRanges(v.Affected)

			if diff := cmp.Diff(tc.wantAffected, v.Affected, protocmp.Transform()); diff != "" {
				t.Errorf("Linux ExtractVersions + GroupAffectedRanges mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
