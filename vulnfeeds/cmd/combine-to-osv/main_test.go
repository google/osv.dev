package main

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv.dev/vulnfeeds/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func mustParseDBSpecific(t *testing.T, jsonStr string) *structpb.Struct {
	t.Helper()
	var s structpb.Struct
	if err := protojson.Unmarshal([]byte(jsonStr), &s); err != nil {
		t.Fatalf("failed to unmarshal database_specific JSON: %v", err)
	}

	return &s
}

func TestPickAffectedInformation(t *testing.T) {
	repoA := "https://example.com/repo/a"
	repoB := "https://example.com/repo/b"

	// Base data for tests
	cve5Base := []*osvschema.Affected{
		{
			Ranges: []*osvschema.Range{
				{
					Type: osvschema.Range_GIT,
					Repo: repoA,
					Events: []*osvschema.Event{
						{Introduced: "1.0.0"},
						{Fixed: "1.0.1"},
					},
				},
			},
		},
	}

	nvdBase := []*osvschema.Affected{
		{
			Ranges: []*osvschema.Range{
				{
					Type: osvschema.Range_GIT,
					Repo: repoA,
					Events: []*osvschema.Event{
						{Introduced: "1.0.0"},
						{Fixed: "1.0.2"}, // Different fixed version
					},
				},
			},
		},
	}

	testCases := []struct {
		name         string
		cve5Affected []*osvschema.Affected
		nvdAffected  []*osvschema.Affected
		wantAffected []*osvschema.Affected
	}{
		{
			name:         "NVD has more affected packages",
			cve5Affected: cve5Base,
			nvdAffected: append(append([]*osvschema.Affected(nil), nvdBase...), &osvschema.Affected{
				Package: &osvschema.Package{Name: "another"},
			}),
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type:   osvschema.Range_GIT,
							Repo:   repoA,
							Events: cve5Base[0].GetRanges()[0].GetEvents(),
						},
					},
				},
				{
					Package: &osvschema.Package{Name: "another"},
				},
			},
		},
		{
			name:         "Same repo, same number of ranges, cve5 data is preferred",
			cve5Affected: cve5Base,
			nvdAffected:  nvdBase,
			// cve5's "1.0.1" fixed version should be kept
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type:   osvschema.Range_GIT,
							Repo:   repoA,
							Events: cve5Base[0].GetRanges()[0].GetEvents(),
						},
					},
				},
			},
		},
		{
			name:         "cve5 is empty, use nvd",
			cve5Affected: []*osvschema.Affected{},
			nvdAffected:  nvdBase,
			wantAffected: nvdBase,
		},
		{
			name:         "nvd is empty, use cve5",
			cve5Affected: cve5Base,
			nvdAffected:  []*osvschema.Affected{},
			wantAffected: cve5Base,
		},
		{
			name: "NVD provides missing introduced version",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Fixed: "1.0.1"}, // No introduced
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"}, // NVD has introduced
								{Fixed: "1.0.2"},
							},
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
		},
		{
			name: "NVD provides missing fixed version",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"}, // No fixed
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0.9.0"},
								{Fixed: "1.0.2"}, // NVD has fixed
							},
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "1.0.2"},
							},
						},
					},
				},
			},
		},
		{
			name:         "NVD has unmatched repo, should be added",
			cve5Affected: cve5Base,
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoB, // Different repo
							Events: []*osvschema.Event{
								{Introduced: "2.0.0"},
								{Fixed: "2.0.1"},
							},
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						cve5Base[0].GetRanges()[0],
						{
							Type: osvschema.Range_GIT,
							Repo: repoB,
							Events: []*osvschema.Event{
								{Introduced: "2.0.0"},
								{Fixed: "2.0.1"},
							},
						},
					},
				},
			},
		},
		{
			name: "Fixed overrides LastAffected (CVE5 has Fixed)",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{LastAffected: "1.0.2"},
							},
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
		},
		{
			name: "Fixed overrides LastAffected (NVD has Fixed)",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{LastAffected: "1.0.1"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.2"},
							},
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.2"},
							},
						},
					},
				},
			},
		},
		{
			name: "Prefer constrained range (non-zero introduced)",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0.9.0"},
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0.9.0"},
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
		},
		{
			name: "Prefer CPE_RANGE source over CVE5",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{"source": "CPE_RANGE"}`),
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{"source": "CPE_RANGE"}`),
						},
					},
				},
			},
		},
		{
			name: "Prefer CPE_RANGE source over CVE5 when source is array",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{"source": ["CPE_RANGE", "REFERENCES"]}`),
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{"source": ["CPE_RANGE", "REFERENCES"]}`),
						},
					},
				},
			},
		},
		{
			name: "Cleanup last_affected if fixed exists",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Fixed: "1.0.1"},
								{LastAffected: "1.0.0"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
		},
		{
			name: "Merge references-only range with CVE range",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{LastAffected: "1.0.1"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{"source": "AFFECTED_FIELD"}`),
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "2c1762b85acb"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{"source": "REFERENCES"}`),
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "2c1762b85acb"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{"source": ["AFFECTED_FIELD", "REFERENCES"]}`),
						},
					},
				},
			},
		},
		{
			name: "Merge references-only range with extracted_events source with CVE range",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{LastAffected: "1.0.1"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{"source": "AFFECTED_FIELD"}`),
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "2c1762b85acb"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{
								"extracted_events": [
									{"source": "REFERENCES"}
								]
							}`),
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "2c1762b85acb"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{
								"source": "AFFECTED_FIELD",
								"extracted_events": [
									{"source": "REFERENCES"}
								]
							}`),
						},
					},
				},
			},
		},
		{
			name: "Merge references-only range (CVE-2016-15012): single fixed in base, references adds patch fixed, replace base fixed",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: "https://github.com/forcedotcom/salesforcemobilesdk-windows",
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "e4dd3fa3182d0fd382e229e0c25d1bfd8b77a711"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{"source": "AFFECTED_FIELD"}`),
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: "https://github.com/forcedotcom/salesforcemobilesdk-windows",
							Events: []*osvschema.Event{
								{Fixed: "83b3e91e0c1e84873a6d3ca3c5887eb5b4f5a3d8"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{"source": "REFERENCES"}`),
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: "https://github.com/forcedotcom/salesforcemobilesdk-windows",
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "83b3e91e0c1e84873a6d3ca3c5887eb5b4f5a3d8"},
							},
							DatabaseSpecific: mustParseDBSpecific(t, `{"source": ["AFFECTED_FIELD", "REFERENCES"]}`),
						},
					},
				},
			},
		},
		{
			name: "Multiple events, preferred source (CVE5) with more events is chosen",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "1.0.1"},
								{Introduced: "2.0.0"},
								{Fixed: "2.0.1"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "2.0.0"},
								{Fixed: "2.0.1"},
							},
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "1.0.1"},
								{Introduced: "2.0.0"},
								{Fixed: "2.0.1"},
							},
						},
					},
				},
			},
		},
		{
			name: "Multiple events, NVD has more events and is chosen",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "2.0.0"},
								{Fixed: "2.0.1"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "1.0.1"},
								{Introduced: "2.0.0"},
								{Fixed: "2.0.1"},
							},
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "1.0.1"},
								{Introduced: "2.0.0"},
								{Fixed: "2.0.1"},
							},
						},
					},
				},
			},
		},
		{
			name: "Same repo with different casing (e.g. GitHub case-insensitivity)",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: "https://github.com/User/Repo",
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: "https://github.com/user/repo",
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "1.0.2"},
							},
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: "https://github.com/User/Repo", // Should preserve casing of cve5's repo
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "1.0.1"}, // Preferred CVE5 fixed version
							},
						},
					},
				},
			},
		},
		{
			name: "Introduced and LastAffected (no fixed) should preserve LastAffected",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{LastAffected: "1.0.1"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{LastAffected: "1.0.1"},
							},
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{LastAffected: "1.0.1"},
							},
						},
					},
				},
			},
		},
		{
			name: "Keep LastAffected if Introduced is in between Fixed and LastAffected",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
								{Introduced: "1.1.0"},
								{LastAffected: "1.1.5"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
								{Introduced: "1.1.0"},
								{LastAffected: "1.1.5"},
							},
						},
					},
				},
			},
		},
		{
			name: "Remove LastAffected if it comes before Fixed",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{LastAffected: "1.1.5"},
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.1"},
							},
						},
					},
				},
			},
		},
		{
			name: "Keep LastAffected if it introduced between fixed",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{LastAffected: "1.1.1"},
								{Introduced: "1.2.0"},
								{Fixed: "1.2.1"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{LastAffected: "1.1.1"},
								{Introduced: "1.2.0"},
								{Fixed: "1.2.1"},
							},
						},
					},
				},
			},
		},
		{
			name: "jumbled case",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{LastAffected: "1.1.1"},
								{LastAffected: "1.1.2"},
								{Introduced: "1.2.0"},
								{Fixed: "1.2.1"},
								{LastAffected: "1.2.4"},
								{Introduced: "1.2.3"},
								{LastAffected: "1.2.4"},
								{LastAffected: "1.2.5"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{LastAffected: "1.1.1"},
								{LastAffected: "1.1.2"},
								{Introduced: "1.2.0"},
								{Fixed: "1.2.1"},
								{Introduced: "1.2.3"},
								{LastAffected: "1.2.4"},
								{LastAffected: "1.2.5"},
							},
						},
					},
				},
			},
		},
		{
			name: "Preserve CVE5 ECOSYSTEM ranges separately from GIT ranges without attaching Package to GIT",
			cve5Affected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "deadbeef"},
							},
						},
					},
				},
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Plugin",
						Name:      "wordpress-seo",
					},
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{LastAffected: "26.8"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{LastAffected: "cafebabe"},
							},
						},
					},
				},
				{
					Package: &osvschema.Package{
						Name: "wordpress-seo",
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_GIT,
							Repo: repoA,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "deadbeef"},
							},
						},
					},
				},
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Plugin",
						Name:      "wordpress-seo",
					},
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{LastAffected: "26.8"},
							},
						},
					},
				},
			},
		},
		{
			name: "Preserve CVE5 ECOSYSTEM ranges when neither CVE5 nor NVD has GIT ranges",
			cve5Affected: []*osvschema.Affected{
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Plugin",
						Name:      "accelerated-mobile-pages",
					},
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.77.33"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Package: &osvschema.Package{
						Name: "accelerated_mobile_pages",
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Plugin",
						Name:      "accelerated-mobile-pages",
					},
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.77.33"},
							},
						},
					},
				},
				{
					Package: &osvschema.Package{
						Name: "accelerated_mobile_pages",
					},
				},
			},
		},
		{
			name: "Skip non-repo range with nil Package and keep distinct ecosystems with same package name",
			cve5Affected: []*osvschema.Affected{
				{
					// Malformed non-repo range without Package should be skipped.
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "1.0.0"},
							},
						},
					},
				},
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Plugin",
						Name:      "shared-slug",
					},
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "2.0.0"},
							},
						},
					},
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Theme",
						Name:      "shared-slug",
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Plugin",
						Name:      "shared-slug",
					},
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "2.0.0"},
							},
						},
					},
				},
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Theme",
						Name:      "shared-slug",
					},
				},
			},
		},
		{
			name: "Preserve multiple non-repo Affected blocks for the same (ecosystem, name) within CVE5 while still shadowing NVD",
			cve5Affected: []*osvschema.Affected{
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Plugin",
						Name:      "multi-branch-plugin",
					},
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "1.2.0"},
							},
						},
					},
					EcosystemSpecific: mustParseDBSpecific(t, `{"branch": "1.x"}`),
				},
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Plugin",
						Name:      "multi-branch-plugin",
					},
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "2.0.0"},
								{Fixed: "2.1.0"},
							},
						},
					},
					EcosystemSpecific: mustParseDBSpecific(t, `{"branch": "2.x"}`),
				},
			},
			nvdAffected: []*osvschema.Affected{
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Plugin",
						Name:      "multi-branch-plugin",
					},
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "0"},
								{Fixed: "9.9.9"},
							},
						},
					},
				},
			},
			wantAffected: []*osvschema.Affected{
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Plugin",
						Name:      "multi-branch-plugin",
					},
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "1.0.0"},
								{Fixed: "1.2.0"},
							},
						},
					},
					EcosystemSpecific: mustParseDBSpecific(t, `{"branch": "1.x"}`),
				},
				{
					Package: &osvschema.Package{
						Ecosystem: "WordPress:Plugin",
						Name:      "multi-branch-plugin",
					},
					Ranges: []*osvschema.Range{
						{
							Type: osvschema.Range_ECOSYSTEM,
							Events: []*osvschema.Event{
								{Introduced: "2.0.0"},
								{Fixed: "2.1.0"},
							},
						},
					},
					EcosystemSpecific: mustParseDBSpecific(t, `{"branch": "2.x"}`),
				},
			},
		},
	}

	// Sorter for comparing slices of Affected, ignoring order.
	sorter := cmpopts.SortSlices(func(a, b *osvschema.Affected) bool {
		var repoA, repoB string
		if len(a.GetRanges()) > 0 {
			repoA = a.GetRanges()[0].GetRepo()
		}
		if len(b.GetRanges()) > 0 {
			repoB = b.GetRanges()[0].GetRepo()
		}
		if repoA != repoB {
			return repoA < repoB
		}
		if a.GetPackage().GetEcosystem() != b.GetPackage().GetEcosystem() {
			return a.GetPackage().GetEcosystem() < b.GetPackage().GetEcosystem()
		}

		return a.GetPackage().GetName() < b.GetPackage().GetName()
	})

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Create a copy to avoid modifying the test case data
			cve5Actual := make([]*osvschema.Affected, len(tc.cve5Affected))
			copy(cve5Actual, tc.cve5Affected)

			gotAffected := pickAffectedInformation(cve5Actual, tc.nvdAffected)

			if diff := cmp.Diff(tc.wantAffected, gotAffected, sorter, protocmp.Transform()); diff != "" {
				t.Errorf("pickAffectedInformation() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCombineTwoOSVRecords(t *testing.T) {
	cve5Modified, _ := time.Parse(time.RFC3339, "2023-01-01T12:00:00Z")
	cve5Published, _ := time.Parse(time.RFC3339, "2023-01-01T10:00:00Z")
	nvdModified, _ := time.Parse(time.RFC3339, "2023-01-02T12:00:00Z")  // Later
	nvdPublished, _ := time.Parse(time.RFC3339, "2023-01-01T09:00:00Z") // Earlier

	cve5 := &osvschema.Vulnerability{
		Id:        "CVE-2023-1234",
		Modified:  timestamppb.New(cve5Modified),
		Published: timestamppb.New(cve5Published),
		Aliases:   []string{"GHSA-1234"},
		References: []*osvschema.Reference{
			{Type: osvschema.Reference_WEB, Url: "https://example.com/cve5"},
		},
		Affected: []*osvschema.Affected{
			{
				Package: &osvschema.Package{Name: "package-a"},
			},
		},
	}

	nvd := &osvschema.Vulnerability{
		Id:        "CVE-2023-1234",
		Modified:  timestamppb.New(nvdModified),
		Published: timestamppb.New(nvdPublished),
		Aliases:   []string{"GHSA-1234", "GHSA-5678"},
		References: []*osvschema.Reference{
			{Type: osvschema.Reference_WEB, Url: "https://example.com/cve5"}, // Duplicate
			{Type: osvschema.Reference_WEB, Url: "https://example.com/nvd"},
		},
		Affected: []*osvschema.Affected{
			{
				Package: &osvschema.Package{Name: "package-a"},
			},
			{
				Package: &osvschema.Package{Name: "package-b"},
			},
		},
	}

	expected := &osvschema.Vulnerability{
		Id:        "CVE-2023-1234",
		Modified:  timestamppb.New(nvdModified),  // Should take later date from NVD
		Published: timestamppb.New(nvdPublished), // Should take earlier date from NVD
		Aliases:   []string{"GHSA-1234", "GHSA-5678"},
		References: []*osvschema.Reference{
			{Type: osvschema.Reference_WEB, Url: "https://example.com/cve5"},
			{Type: osvschema.Reference_WEB, Url: "https://example.com/nvd"},
		},
		// pickAffectedInformation prefers nvd if it has more packages
		Affected: nvd.GetAffected(),
	}

	got := combineTwoOSVRecords(cve5, nvd)

	// Sort slices for consistent comparison
	sort.Strings(got.GetAliases())
	sort.Strings(expected.GetAliases())
	sort.Slice(got.GetReferences(), func(i, j int) bool {
		return got.GetReferences()[i].GetUrl() < got.GetReferences()[j].GetUrl()
	})
	sort.Slice(expected.GetReferences(), func(i, j int) bool {
		return expected.GetReferences()[i].GetUrl() < expected.GetReferences()[j].GetUrl()
	})

	if diff := cmp.Diff(expected, got, protocmp.Transform()); diff != "" {
		t.Errorf("combineTwoOSVRecords() mismatch (-want +got):\n%s", diff)
	}
}

func TestCombineIntoOSV(t *testing.T) {
	cve5WithdrawnTime, _ := time.Parse(time.RFC3339, "2023-01-01T12:00:00Z")
	nvdWithdrawnTime, _ := time.Parse(time.RFC3339, "2023-01-02T12:00:00Z")

	validCVE5 := &osvschema.Vulnerability{Id: "CVE-2023-1234", Details: "CVE5 Details"}
	validNVD := &osvschema.Vulnerability{Id: "CVE-2023-1234", Details: "NVD Details"}

	withdrawnCVE5 := &osvschema.Vulnerability{
		Id:        "CVE-2023-1234",
		Withdrawn: timestamppb.New(cve5WithdrawnTime),
	}
	withdrawnNVD := &osvschema.Vulnerability{
		Id:        "CVE-2023-1234",
		Withdrawn: timestamppb.New(nvdWithdrawnTime),
	}

	tests := []struct {
		name string
		cve5 *osvschema.Vulnerability
		nvd  *osvschema.Vulnerability
		want *osvschema.Vulnerability
	}{
		{
			name: "CVE5 withdrawn, NVD valid",
			cve5: withdrawnCVE5,
			nvd:  validNVD,
			want: nil,
		},
		{
			name: "CVE5 valid, NVD withdrawn",
			cve5: validCVE5,
			nvd:  withdrawnNVD,
			want: nil,
		},
		{
			name: "Both withdrawn",
			cve5: withdrawnCVE5,
			nvd:  withdrawnNVD,
			want: nil,
		},
		{
			name: "CVE5 withdrawn, NVD nil",
			cve5: withdrawnCVE5,
			nvd:  nil,
			want: nil,
		},
		{
			name: "CVE5 nil, NVD withdrawn",
			cve5: nil,
			nvd:  withdrawnNVD,
			want: nil,
		},
		{
			name: "CVE5 valid, NVD nil",
			cve5: validCVE5,
			nvd:  nil,
			want: validCVE5,
		},
		{
			name: "CVE5 nil, NVD valid",
			cve5: nil,
			nvd:  validNVD,
			want: validNVD,
		},
		{
			name: "Both nil",
			cve5: nil,
			nvd:  nil,
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := combineIntoOSV(tc.cve5, tc.nvd)
			if diff := cmp.Diff(tc.want, got, protocmp.Transform()); diff != "" {
				t.Errorf("combineIntoOSV() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCombineTwoOSVRecords_ReferencesDeterminism(t *testing.T) {
	cve5 := &osvschema.Vulnerability{
		Id: "CVE-2023-1234",
		References: []*osvschema.Reference{
			{Type: osvschema.Reference_WEB, Url: "https://example.com/cve5/A"},
			{Type: osvschema.Reference_REPORT, Url: "https://example.com/cve5/B"},
		},
	}

	nvd := &osvschema.Vulnerability{
		Id: "CVE-2023-1234",
		References: []*osvschema.Reference{
			{Type: osvschema.Reference_WEB, Url: "https://example.com/cve5/A"},
			{Type: osvschema.Reference_WEB, Url: "https://example.com/nvd/C"},
			{Type: osvschema.Reference_ADVISORY, Url: "https://example.com/nvd/D"},
		},
	}

	var firstResult *osvschema.Vulnerability
	for i := range 10 {
		got := combineTwoOSVRecords(cve5, nvd)

		if i == 0 {
			firstResult = got
			continue
		}

		if diff := cmp.Diff(firstResult.GetReferences(), got.GetReferences(), protocmp.Transform()); diff != "" {
			t.Fatalf("Iteration %d produced different references result:\n%s", i, diff)
		}
	}
}

func TestReadAndCombineWorker_Withdrawn(t *testing.T) {
	dir := t.TempDir()
	writeVulnFile := func(sub, name string, v *osvschema.Vulnerability) string {
		t.Helper()
		subDir := filepath.Join(dir, sub)
		if err := os.MkdirAll(subDir, 0755); err != nil {
			t.Fatalf("failed to mkdir %s: %v", subDir, err)
		}
		b, err := protojson.Marshal(v)
		if err != nil {
			t.Fatalf("failed to marshal %s: %v", name, err)
		}
		p := filepath.Join(subDir, name+".json")
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatalf("failed to write %s: %v", p, err)
		}

		return p
	}

	withdrawnAt := timestamppb.New(time.Date(2026, 11, 4, 18, 21, 29, 0, time.UTC))

	cve1CVE5 := writeVulnFile("cve5", "CVE-2026-0001", &osvschema.Vulnerability{Id: "CVE-2026-0001", Details: "Valid CVE5"})
	cve1NVD := writeVulnFile("nvd", "CVE-2026-0001", &osvschema.Vulnerability{Id: "CVE-2026-0001", Details: "Valid NVD"})

	cve2CVE5 := writeVulnFile("cve5", "CVE-2026-0002", &osvschema.Vulnerability{Id: "CVE-2026-0002", Withdrawn: withdrawnAt})
	cve2NVD := writeVulnFile("nvd", "CVE-2026-0002", &osvschema.Vulnerability{Id: "CVE-2026-0002", Details: "Stale NVD"})

	cve3CVE5 := writeVulnFile("cve5", "CVE-2026-0003", &osvschema.Vulnerability{Id: "CVE-2026-0003", Details: "Stale CVE5"})
	cve3NVD := writeVulnFile("nvd", "CVE-2026-0003", &osvschema.Vulnerability{Id: "CVE-2026-0003", Withdrawn: withdrawnAt})

	cve4CVE5 := writeVulnFile("cve5", "CVE-2026-0004", &osvschema.Vulnerability{Id: "CVE-2026-0004", Withdrawn: withdrawnAt})

	workItems := []*CVEWorkItem{
		{ID: models.CVEID("CVE-2026-0001"), CVE5Path: cve1CVE5, NVDPath: cve1NVD},
		{ID: models.CVEID("CVE-2026-0002"), CVE5Path: cve2CVE5, NVDPath: cve2NVD},
		{ID: models.CVEID("CVE-2026-0003"), CVE5Path: cve3CVE5, NVDPath: cve3NVD},
		{ID: models.CVEID("CVE-2026-0004"), CVE5Path: cve4CVE5},
		{ID: models.CVEID("CVE-2026-0005"), CVE5Path: filepath.Join(dir, "missing.json")},
	}

	workChan := make(chan *CVEWorkItem, len(workItems))
	vulnChan := make(chan *osvschema.Vulnerability, len(workItems))
	withdrawnChan := make(chan string, len(workItems))

	for _, item := range workItems {
		workChan <- item
	}
	close(workChan)

	readAndCombineWorker(context.Background(), nil, workChan, vulnChan, withdrawnChan)
	close(vulnChan)
	close(withdrawnChan)

	var gotValid []string
	for v := range vulnChan {
		gotValid = append(gotValid, v.GetId())
	}

	var gotWithdrawn []string
	for id := range withdrawnChan {
		gotWithdrawn = append(gotWithdrawn, id)
	}

	wantValid := []string{"CVE-2026-0001"}
	if diff := cmp.Diff(wantValid, gotValid, cmpopts.SortSlices(func(a, b string) bool { return a < b })); diff != "" {
		t.Errorf("valid IDs mismatch (-want +got):\n%s", diff)
	}

	wantWithdrawn := []string{"CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"}
	if diff := cmp.Diff(wantWithdrawn, gotWithdrawn, cmpopts.SortSlices(func(a, b string) bool { return a < b })); diff != "" {
		t.Errorf("withdrawn IDs mismatch (-want +got):\n%s", diff)
	}
}

func TestIsReferencesOnly(t *testing.T) {
	tests := []struct {
		ds   string
		want bool
	}{
		{`{"extracted_events": [{"source": "REFERENCES_COMMIT"}, {"source": "REFERENCES_TAG"}]}`, true},
		{`{"extracted_events": [{"source": "DESCRIPTION"}, {"source": "REFERENCES_COMMIT"}]}`, false},
		{`{"source": ["REFERENCES_TAG"]}`, true},
		{`{"source": "AFFECTED_FIELD"}`, false},
	}

	for _, tc := range tests {
		r := &osvschema.Range{DatabaseSpecific: mustParseDBSpecific(t, tc.ds)}
		if got := isReferencesOnly(r); got != tc.want {
			t.Errorf("isReferencesOnly(%s) = %v, want %v", tc.ds, got, tc.want)
		}
	}
}
