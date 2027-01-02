// Package cve5 converts a single given CVEList JSON to OSV format.
package cve5

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/osv.dev/vulnfeeds/conversion"
	"github.com/google/osv.dev/vulnfeeds/git"
	"github.com/google/osv.dev/vulnfeeds/models"
	"github.com/google/osv.dev/vulnfeeds/utility"
	"github.com/google/osv.dev/vulnfeeds/utility/logger"
	"github.com/google/osv.dev/vulnfeeds/vulns"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// extractConversionMetrics examines a CVE and its generated OSV references to populate
// the ConversionMetrics struct with heuristics about the conversion process.
// It captures the assigning CNA and counts the occurrences of each reference type.
func extractConversionMetrics(cve models.CVE5, refs []*osvschema.Reference, metrics *models.ConversionMetrics) {
	// Capture the CNA for heuristic analysis.
	metrics.CNA = cve.Metadata.AssignerShortName
	// TODO(jesslowe): more CNA based analysis

	// Count number of references of each type
	refTypeCounts := make(map[osvschema.Reference_Type]int)
	for _, ref := range refs {
		refTypeCounts[ref.GetType()]++
	}
	metrics.RefTypesCount = refTypeCounts
	for refType, count := range refTypeCounts {
		metrics.AddNotef("[%s]: Reference Type %s: %d", cve.Metadata.CVEID, refType, count)
	}

	// TODO(jesslowe): Add more analysis based on ADP containers, CVSS, KEV, CWE, etc.
}

// getCWEs extracts and adds CWE IDs from the CVE5 problem-types
func getCWEs(cna models.CNA, metrics *models.ConversionMetrics) []string {
	var cwes []string

	for _, pt := range cna.ProblemTypes {
		for _, desc := range pt.Descriptions {
			if desc.CWEID == "" {
				continue
			}
			cwes = append(cwes, desc.CWEID)
		}
	}
	if len(cwes) == 0 {
		return nil
	}

	// Sort and remove duplicates
	slices.Sort(cwes)
	cwes = slices.Compact(cwes)

	metrics.AddNotef("Extracted CWEIDs: %v", cwes)

	return cwes
}

// FromCVE5 creates a `vulns.Vulnerability` object from a `models.CVE5` object.
// It populates the main fields of the OSV record, including ID, summary, details,
// references, timestamps, severity, and version information.
func FromCVE5(cve models.CVE5, refs []models.Reference, metrics *models.ConversionMetrics, sourceLink string) *vulns.Vulnerability {
	published, err := models.ParseCVE5Timestamp(cve.Metadata.DatePublished)
	if err != nil {
		metrics.AddNotef("[%s]: Published date failed to parse, falling back to Epoch", cve.Metadata.CVEID)
		published = time.Unix(0, 0).UTC()
	}

	modified, err := models.ParseCVE5Timestamp(cve.Metadata.DateUpdated)
	if err != nil {
		metrics.AddNotef("[%s]: Modified date failed to parse, falling back to Published time", cve.Metadata.CVEID)
		modified = published
	}

	var withdrawnTime *timestamppb.Timestamp
	if cve.Metadata.State == "REJECTED" {
		withdrawn, err := models.ParseCVE5Timestamp(cve.Metadata.DateRejected)
		if err != nil {
			metrics.AddNotef("[%s]: Rejected date failed to parse or missing, falling back to Modified time", cve.Metadata.CVEID)
			withdrawn = modified
		}
		withdrawnTime = timestamppb.New(withdrawn)
	}

	aliases, related := vulns.ExtractReferencedVulns(cve.Metadata.CVEID, cve.Metadata.CVEID, refs)

	v := vulns.Vulnerability{
		Vulnerability: &osvschema.Vulnerability{
			SchemaVersion: osvconstants.SchemaVersion,
			Id:            string(cve.Metadata.CVEID),
			Summary:       cve.Containers.CNA.Title,
			Details:       models.EnglishDescription(cve.Containers.CNA.Descriptions),
			Aliases:       aliases,
			Related:       related,
			References:    vulns.ClassifyReferences(refs),
			Withdrawn:     withdrawnTime,
			Published:     timestamppb.New(published),
			Modified:      timestamppb.New(modified),
		}}

	// Try to extract repository URLs from references.
	repos := conversion.ReposFromReferencesCVEList(refs, models.RefTagDenyList, metrics)
	metrics.Repos = repos

	// Create a map to hold DatabaseSpecific fields
	dbSpecific := buildDBSpecific(cve, metrics, sourceLink)

	if len(dbSpecific) > 0 {
		databaseSpecific, err := utility.NewStructpbFromMap(dbSpecific)
		if err != nil {
			metrics.AddNotef("Failed to convert database specific: %v", err)
		} else {
			v.DatabaseSpecific = databaseSpecific
		}
	}

	// Sort references for deterministic output
	sort.Slice(v.References, func(i, j int) bool {
		if v.References[i].GetUrl() != v.References[j].GetUrl() {
			return v.References[i].GetUrl() < v.References[j].GetUrl()
		}

		return v.References[i].GetType() < v.References[j].GetType()
	})

	// Combine severity metrics from both CNA and ADP containers.
	var severity []models.Metrics
	if len(cve.Containers.CNA.Metrics) != 0 {
		severity = append(severity, cve.Containers.CNA.Metrics...)
	}
	for _, adp := range cve.Containers.ADP {
		if len(adp.Metrics) != 0 {
			severity = append(severity, adp.Metrics...)
		}
	}
	if len(severity) > 0 {
		if sev := vulns.FindSeverity(severity); sev != nil {
			v.Severity = []*osvschema.Severity{sev}
		}
	}

	return &v
}

// CVEToOSV converts a models.CVE5 object into an OSV Vulerability record and returns it along with its conversion metrics.
func CVEToOSV(cve models.CVE5, sourceLink string, cache git.RepoTagsCache, httpClient *http.Client) (*vulns.Vulnerability, *models.ConversionMetrics) {
	if httpClient == nil {
		panic("http client not set")
	}
	if cache == nil {
		panic("git cache not set")
	}

	cveID := cve.Metadata.CVEID
	cnaAssigner := cve.Metadata.AssignerShortName
	references := identifyPossibleURLs(cve)

	// Add NVD and computed source link to references
	references = append(references, models.Reference{URL: fmt.Sprintf("https://nvd.nist.gov/vuln/detail/%s", cveID)})
	if sourceLink != "" {
		references = append(references, models.Reference{URL: sourceLink})
	}

	references = conversion.DeduplicateRefs(references)

	metrics := models.ConversionMetrics{CVEID: cveID, CNA: cnaAssigner, UnresolvedRangesCount: 0, ResolvedRangesCount: 0}

	// Create a base OSV record from the CVE.
	v := FromCVE5(cve, references, &metrics, sourceLink)

	// Collect metrics about the conversion.
	extractConversionMetrics(cve, v.References, &metrics)

	if cve.Metadata.State == "REJECTED" {
		metrics.Outcome = models.Rejected
		return v, &metrics
	}

	// Add affected version information.
	versionExtractor := GetVersionExtractor(cve.Metadata.AssignerShortName)
	versionExtractor.ExtractVersions(cve, v, &metrics, metrics.Repos, cache, httpClient)

	conversion.GroupAffectedRanges(v.Affected)

	models.DetermineOutcome(&metrics)

	return v, &metrics
}

// ConvertAndExportCVEToOSV is the main function for this file. It takes a CVE,
// converts it into an OSV record, collects metrics, and writes both to disk.
func ConvertAndExportCVEToOSV(cve models.CVE5, vulnSink io.Writer, metricsSink io.Writer, sourceLink string, cache git.RepoTagsCache, httpClient *http.Client) (*models.ConversionMetrics, error) {
	v, metrics := CVEToOSV(cve, sourceLink, cache, httpClient)

	if vulnSink != nil {
		if err := v.ToJSON(vulnSink); err != nil {
			logger.Info("Failed to write", slog.Any("err", err))
			return metrics, err
		}
	}

	if metricsSink != nil {
		marshalledMetrics, err := json.MarshalIndent(metrics, "", "  ")
		if err != nil {
			logger.Info("Failed to marshal", slog.Any("err", err))
			return metrics, err
		}
		if _, err := metricsSink.Write(marshalledMetrics); err != nil {
			logger.Info("Failed to write", slog.Any("err", err))
			return metrics, err
		}
	}

	return metrics, nil
}

// ignoredURLs are generic landing/registry URLs that shouldn't be added as references on their own.
var ignoredURLs = map[string]bool{
	"bitbucket.org":                true,
	"crates.io":                    true,
	"github.com":                   true,
	"gitlab.com":                   true,
	"npmjs.com":                    true,
	"nuget.org":                    true,
	"packagist.org":                true,
	"pkg.go.dev":                   true,
	"pypi.org":                     true,
	"registry.npmjs.org":           true,
	"repo.hex.pm":                  true,
	"repo.maven.apache.org":        true,
	"repo.maven.apache.org/maven2": true,
	"rubygems.org":                 true,
	"wordpress.org/plugins":        true,
	"wordpress.org/themes":         true,
}

func isIgnoredURL(u string) bool {
	s := strings.ToLower(strings.TrimSpace(u))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "www.")
	s = strings.TrimRight(s, "/")

	return ignoredURLs[s]
}

// identifyPossibleURLs extracts all URLs from a CVE object.
// It searches for URLs in the CNA and ADP reference sections, as well as in
// the 'collectionUrl' and 'repo' fields of the 'affected' entries.
func identifyPossibleURLs(cve models.CVE5) []models.Reference {
	refs := cve.Containers.CNA.References

	for _, adp := range cve.Containers.ADP {
		if adp.References != nil {
			refs = append(refs, adp.References...)
		}
	}

	for _, affected := range cve.Containers.CNA.Affected {
		if affected.CollectionURL != "" {
			refs = append(refs, models.Reference{URL: affected.CollectionURL})
		}
		if affected.Repo != "" {
			refs = append(refs, models.Reference{URL: affected.Repo})
		}
	}

	// Filter out empty or generic/unhelpful URLs (e.g. wordpress.org/plugins).
	filteredRefs := make([]models.Reference, 0, len(refs))
	for _, ref := range refs {
		if ref.URL == "" || isIgnoredURL(ref.URL) {
			continue
		}
		filteredRefs = append(filteredRefs, ref)
	}

	return filteredRefs
}

func buildDBSpecific(cve models.CVE5, metrics *models.ConversionMetrics, sourceLink string) map[string]any {
	dbSpecific := make(map[string]any)

	if sourceLink != "" {
		dbSpecific["osv_generated_from"] = sourceLink
	} else {
		dbSpecific["osv_generated_from"] = "unknown"
	}

	if cve.Metadata.AssignerShortName != "" {
		dbSpecific["cna_assigner"] = cve.Metadata.AssignerShortName
	}

	if slices.Contains(cve.Containers.CNA.Tags, "disputed") {
		dbSpecific["isDisputed"] = true
	}

	cwes := getCWEs(cve.Containers.CNA, metrics)
	if len(cwes) > 0 {
		dbSpecific["cwe_ids"] = cwes
	}

	return dbSpecific
}
