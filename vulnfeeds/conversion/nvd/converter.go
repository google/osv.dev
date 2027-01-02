// Package nvd converts NVD CVEs to OSV format.
package nvd

import (
	"cmp"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	c "github.com/google/osv.dev/vulnfeeds/conversion"
	"github.com/google/osv.dev/vulnfeeds/git"
	"github.com/google/osv.dev/vulnfeeds/models"
	"github.com/google/osv.dev/vulnfeeds/utility"
	"github.com/google/osv.dev/vulnfeeds/utility/logger"
	"github.com/google/osv.dev/vulnfeeds/vulns"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

var ErrNoRanges = errors.New("no ranges")

var ErrUnresolvedFix = errors.New("fixes not resolved to commits")

// CVEToOSV Takes an NVD CVE record and returns an OSV Vulnerability object, ConversionMetrics, and the outcome.
func CVEToOSV(cve models.NVDCVE, repos []string, vpRepoCache *c.VPRepoCache, cache git.RepoTagsCache, metrics *models.ConversionMetrics, httpClient *http.Client) (*vulns.Vulnerability, *models.ConversionMetrics, models.ConversionOutcome) {
	if httpClient == nil {
		panic("http client not set")
	}
	CPEs := c.CPEs(cve)
	metrics.CPEs = CPEs
	refs := c.DeduplicateRefs(cve.References)
	// The vendor name and product name are used to construct the output `vulnDir` below, so need to be set to *something* to keep the output tidy.

	if cve.VulnStatus != nil && *cve.VulnStatus == "Rejected" {
		metrics.SetOutcome(models.Rejected)
		v := vulns.FromNVDCVE(cve.ID, cve)
		databaseSpecific, err := utility.NewStructpbFromMap(make(map[string]any))
		if err == nil {
			v.DatabaseSpecific = databaseSpecific
		}

		return v, metrics, models.Rejected
	}

	if len(CPEs) > 0 {
		_, err := c.ParseCPE(CPEs[0]) // For naming the subdirectory used for output.
		if err != nil {
			metrics.AddNotef("Can't generate an OSV record without valid CPE data")
			return nil, metrics, models.ConversionUnknown
		}
	}

	// Create basic OSV record
	v := vulns.FromNVDCVE(cve.ID, cve)
	refTypeCounts := make(map[osvschema.Reference_Type]int)
	for _, ref := range v.References {
		refTypeCounts[ref.GetType()]++
	}
	metrics.RefTypesCount = refTypeCounts

	databaseSpecific, err := utility.NewStructpbFromMap(make(map[string]any))
	if err != nil {
		metrics.AddNotef("Failed to convert database specific: %v", err)
	} else {
		v.DatabaseSpecific = databaseSpecific
	}

	// At the bare minimum, we want to attempt to extract the raw version information
	// from CPEs, whether or not they can resolve to commits.
	cpeRanges := c.ExtractVersionsFromCPEs(cve, nil, vpRepoCache, metrics)

	// If there are no repos, there are no commits from the refs either
	if len(cpeRanges) == 0 && len(repos) == 0 {
		metrics.SetOutcome(models.NoRepos)
		return v, metrics, models.NoRepos
	}

	successfulRepos := make(map[string]bool)
	var resolvedRanges []models.RangeWithMetadata
	var unresolvedRanges []models.RangeWithMetadata

	// Exit early if there are no repositories
	if len(repos) == 0 {
		metrics.SetOutcome(models.NoRepos)
		metrics.UnresolvedRangesCount += len(cpeRanges)

		unresolvedRangesList := c.CreateUnresolvedRanges(cpeRanges)
		if unresolvedRangesList != nil {
			if err := c.AddFieldToDatabaseSpecific(v.DatabaseSpecific, "unresolved_ranges", unresolvedRangesList); err != nil {
				logger.Warn("failed to add unresolved ranges to database specific: %v", err)
			}
		}

		// Exit early
		return v, metrics, models.NoRepos
	}

	// If we have ranges, try to resolve them
	r, un, sR := c.ProcessRanges(cpeRanges, repos, metrics, cache, httpClient)
	if metrics.Outcome == models.Error {
		return nil, metrics, models.Error
	}
	resolvedRanges = append(resolvedRanges, r...)
	unresolvedRanges = append(unresolvedRanges, un...)
	for _, s := range sR {
		successfulRepos[s] = true
	}

	// Extract Commits
	commits, err := c.ExtractCommitsFromRefs(refs, httpClient, cache)
	if err != nil {
		metrics.AddNotef("Failed to extract commits from refs: %v", err)
		if git.IsRateLimit(err) {
			metrics.SetError(err)
			return nil, metrics, models.Error
		}
	}
	if len(commits) > 0 {
		metrics.AddNotef("Extracted commits from refs: %v", commits)
		for _, commit := range commits {
			successfulRepos[commit.Repo] = true
		}
		metrics.SetOutcome(models.Successful)
		metrics.VersionSources = append(metrics.VersionSources, models.VersionSourceRefs)
	}

	// Extract Versions From Text if no CPE versions found
	if len(resolvedRanges) == 0 {
		textRanges := c.ExtractVersionsFromText(nil, models.EnglishDescription(cve.Descriptions), metrics, models.VersionSourceDescription)
		if len(textRanges) > 0 {
			metrics.AddNotef("Extracted versions from description: %v", textRanges)
		}
		r, un, sR := c.ProcessRanges(textRanges, repos, metrics, cache, httpClient)
		if metrics.Outcome == models.Error {
			return nil, metrics, models.Error
		}
		resolvedRanges = append(resolvedRanges, r...)
		unresolvedRanges = append(unresolvedRanges, un...)
		for _, s := range sR {
			successfulRepos[s] = true
		}
	}

	if len(resolvedRanges) == 0 && len(commits) == 0 {
		metrics.AddNotef("No ranges detected")
		metrics.SetOutcome(models.NoRanges)
	}

	// Use the successful repos for more efficient merging.
	keys := slices.Collect(maps.Keys(successfulRepos))
	groupedRanges := c.GroupRanges(resolvedRanges)
	affected := c.MergeRangesAndCreateAffected(groupedRanges, commits, keys, metrics)
	if metrics.Outcome == models.Error {
		return nil, metrics, metrics.Outcome
	}

	v.Affected = append(v.Affected, affected...)

	// sort affected by repository name alphabetically to ensure deterministic output and caching hashes
	slices.SortFunc(v.Affected, func(a, b *osvschema.Affected) int {
		var repoA, repoB string
		if len(a.GetRanges()) > 0 {
			repoA = a.GetRanges()[0].GetRepo()
		}
		if len(b.GetRanges()) > 0 {
			repoB = b.GetRanges()[0].GetRepo()
		}

		return cmp.Compare(repoA, repoB)
	})

	unresolvedRanges = c.FilterUnresolvedRanges(resolvedRanges, unresolvedRanges)
	unresolvedRangesList := c.CreateUnresolvedRanges(unresolvedRanges)
	if unresolvedRangesList != nil {
		if err := c.AddFieldToDatabaseSpecific(v.DatabaseSpecific, "unresolved_ranges", unresolvedRangesList); err != nil {
			logger.Warn("failed to add unresolved ranges to database specific: %v", err)
		}
	}

	return v, metrics, metrics.Outcome
}

// FindRepos attempts to find the source code repositories for a given CVE.
func FindRepos(cve models.NVDCVE, vpRepoCache *c.VPRepoCache, repoTagsCache git.RepoTagsCache, metrics *models.ConversionMetrics, httpClient *http.Client) []string {
	// Find repos
	refs := c.DeduplicateRefs(cve.References)
	CPEs := c.CPEs(cve)
	CVEID := cve.ID
	var reposForCVE []string

	if len(refs) == 0 && len(CPEs) == 0 {
		metrics.AddNotef("Skipping due to lack of CPEs and lack of references")
		// 100% of these in 2022 were rejected CVEs
		metrics.SetOutcome(models.Rejected)

		return nil
	}

	if len(refs) > 0 && len(CPEs) == 0 {
		repos := c.ReposFromReferences(nil, nil, refs, c.RefTagDenyList, repoTagsCache, metrics, httpClient)
		if len(repos) == 0 {
			metrics.AddNotef("Failed to derive any repos and there were no CPEs")
			return nil
		}
		metrics.AddNotef("Derived repos for CVE with no CPEs: %v", repos)
		reposForCVE = repos
	}
	vendorProductCombinations := make(map[c.VendorProduct]bool)
	for _, CPEstr := range CPEs {
		CPE, err := c.ParseCPE(CPEstr)
		if err != nil {
			metrics.AddNotef("Failed to parse CPE: %v", CPEstr)
			continue
		}
		if CPE.Part != "a" { // only care about application CPEs
			continue
		}
		vendorProductCombinations[c.VendorProduct{Vendor: CPE.Vendor, Product: CPE.Product}] = true
	}

	vendorProductKeys := slices.Collect(maps.Keys(vendorProductCombinations))
	slices.SortFunc(vendorProductKeys, func(a, b c.VendorProduct) int {
		return cmp.Or(
			cmp.Compare(a.Vendor, b.Vendor),
			cmp.Compare(a.Product, b.Product),
		)
	})

	// First check the CPE Dictionary cache across all vendor/product combinations.
	for _, vendorProductKey := range vendorProductKeys {
		if repos, ok := vpRepoCache.Get(vendorProductKey); ok {
			metrics.AddNotef("Pre-references, derived repos using cache: %v", repos)
			for _, repo := range repos {
				if !slices.Contains(reposForCVE, repo) {
					reposForCVE = append(reposForCVE, repo)
				}
			}
		}
	}

	// If there wasn't a repo from the CPE Dictionary, derive from references at most once.
	if len(reposForCVE) == 0 && len(refs) > 0 {
		for _, vendorProductKey := range vendorProductKeys {
			if slices.Contains(c.VendorProductDenyList, vendorProductKey) {
				continue
			}
			repos := c.ReposFromReferences(vpRepoCache, &vendorProductKey, refs, c.RefTagDenyList, repoTagsCache, metrics, httpClient)
			if len(repos) == 0 {
				metrics.AddNotef("Failed to derive any repos for %s/%s", vendorProductKey.Vendor, vendorProductKey.Product)
				break
			}
			metrics.AddNotef("Derived repos: %v", repos)
			reposForCVE = append(reposForCVE, repos...)

			break
		}
	}

	filteredRepos := make([]string, 0, len(reposForCVE))
	for _, repo := range reposForCVE {
		if IsLinuxKernelURL(repo) {
			metrics.AddNotef("Disregarding Linux kernel repository: %s", repo)
			continue
		}
		filteredRepos = append(filteredRepos, repo)
	}
	reposForCVE = filteredRepos

	if len(reposForCVE) == 0 {
		// We have nothing useful to work with, so we'll assume it's out of scope
		metrics.AddNotef("Passing due to lack of viable repository")

		return nil
	}

	metrics.AddNotef("Found Repos for CVE %s: %v", string(CVEID), reposForCVE)

	return reposForCVE
}

// IsLinuxKernelVulnerability checks if a CVE is a Linux kernel vulnerability.
func IsLinuxKernelVulnerability(cve models.NVDCVE) bool {
	for _, CPEstr := range c.CPEs(cve) {
		CPE, err := c.ParseCPE(CPEstr)
		if err != nil {
			continue
		}
		if strings.ToLower(CPE.Vendor) == "linux" && (strings.ToLower(CPE.Product) == "linux_kernel" || strings.ToLower(CPE.Product) == "linux") {
			return true
		}
	}

	for _, ref := range cve.References {
		if IsLinuxKernelURL(ref.URL) {
			return true
		}
	}

	return false
}

// IsLinuxKernelURL checks if a URL belongs to a Linux kernel repository.
func IsLinuxKernelURL(u string) bool {
	u = strings.ToLower(u)
	return (strings.Contains(u, "git.kernel.org") && (strings.Contains(u, "linux/kernel") || strings.Contains(u, "/stable/") || strings.Contains(u, "/torvalds/"))) ||
		strings.Contains(u, "github.com/torvalds/linux") ||
		strings.Contains(u, "github.com/stable/linux")
}
