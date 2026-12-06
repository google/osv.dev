// Package conversion implements common utilities for converting vulnerability data
// from various sources into the OSV schema.
package conversion

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	gcs "github.com/google/osv.dev/vulnfeeds/gcs-tools"
	"github.com/google/osv.dev/vulnfeeds/git"
	"github.com/google/osv.dev/vulnfeeds/models"
	"github.com/google/osv.dev/vulnfeeds/utility"
	"github.com/google/osv.dev/vulnfeeds/utility/logger"
	"github.com/google/osv.dev/vulnfeeds/vulns"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/types/known/structpb"
)

// AddAffected adds an osvschema.Affected to a vulnerability, ensuring that no duplicate ranges are added.
func AddAffected(v *vulns.Vulnerability, aff *osvschema.Affected, metrics *models.ConversionMetrics) {
	allExistingRanges := make(map[string]struct{})
	for _, existingAff := range v.Affected {
		for _, r := range existingAff.GetRanges() {
			rangeBytes, err := json.Marshal(r)
			if err == nil {
				allExistingRanges[string(rangeBytes)] = struct{}{}
			}
		}
	}

	uniqueRanges := []*osvschema.Range{}
	for _, r := range aff.GetRanges() {
		rangeBytes, err := json.Marshal(r)
		if err != nil {
			metrics.AddNotef("Could not marshal range to check for duplicates, adding anyway: %+v", r)
			uniqueRanges = append(uniqueRanges, r)

			continue
		}
		rangeStr := string(rangeBytes)
		if _, exists := allExistingRanges[rangeStr]; !exists {
			uniqueRanges = append(uniqueRanges, r)
			allExistingRanges[rangeStr] = struct{}{}
		} else {
			metrics.AddNotef("Skipping duplicate range: %+v", r)
		}
	}

	if len(uniqueRanges) > 0 {
		newAff := &osvschema.Affected{
			Package:          aff.GetPackage(),
			Ranges:           uniqueRanges,
			DatabaseSpecific: aff.GetDatabaseSpecific(),
		}
		v.Affected = append(v.Affected, newAff)
		metrics.ResolvedRangesCount += len(uniqueRanges)
	}
}

func DeduplicateRefs(refs []models.Reference) []models.Reference {
	// Deduplicate references by URL.
	refs = slices.Clone(refs)
	slices.SortStableFunc(refs, func(a, b models.Reference) int {
		return strings.Compare(a.URL, b.URL)
	})
	refs = slices.CompactFunc(refs, func(a, b models.Reference) bool {
		return a.URL == b.URL
	})

	return refs
}

// ConductAnalysis conducts an analysis of the conversion results after completion by reading
// all of the .metrics.json files and extracting conversion outcomes.
func ConductAnalysis(prefix string, year string, metricsDir string, csvDir string) {
	ConductAnalysisAndUpload(prefix, year, metricsDir, csvDir, nil, "")
}

func inferConverterName(prefix, gcsOutcomesPrefix string) string {
	lowerPrefix := strings.ToLower(prefix)
	lowerGCS := strings.ToLower(gcsOutcomesPrefix)
	switch {
	case strings.Contains(lowerPrefix, "cve5") || strings.Contains(lowerGCS, "cve5"):
		return "cve5"
	case strings.Contains(lowerPrefix, "nvd") || strings.Contains(lowerGCS, "nvd"):
		return "nvd"
	default:
		name := strings.TrimSuffix(prefix, "-")
		if name == "" {
			return "unknown"
		}

		return name
	}
}

// ConductAnalysisAndUpload conducts an analysis of the conversion results after completion by reading
// all of the .metrics.json files, writing the outcomes CSV and JSON summary/scorecard artifacts locally,
// and uploading them to GCS if a helper is provided.
func ConductAnalysisAndUpload(prefix string, year string, metricsDir string, csvDir string, gcsHelper *gcs.Helper, gcsOutcomesPrefix string) string {
	if csvDir == "" {
		csvDir = metricsDir
	}
	// get the current time in minutes
	now := time.Now().UTC()
	currentTime := now.Format("2006-01-02T15:04")
	outcomesCSV := prefix + year + "-" + currentTime + ".csv"
	csvPath := filepath.Join(csvDir, outcomesCSV)

	if err := os.MkdirAll(csvDir, 0755); err != nil {
		logger.Fatal("Failed to create output directory for analysis CSV file", slog.Any("err", err))
	}

	csvFile, err := os.Create(csvPath)
	if err != nil {
		logger.Fatal("Failed to create analysis CSV file", slog.Any("err", err))
	}
	defer csvFile.Close()

	csvWriter := csv.NewWriter(csvFile)

	header := []string{"CVEID", "Outcome"}
	if err := csvWriter.Write(header); err != nil {
		logger.Fatal("Failed to write header to CSV", slog.Any("err", err))
	}

	converterName := inferConverterName(prefix, gcsOutcomesPrefix)
	summary := models.ConversionSummaryReport{
		Converter:      converterName,
		GeneratedAt:    now.Format(time.RFC3339),
		OutcomeCounts:  make(map[string]int),
		VersionSources: make(map[string]int),
		ReferenceTypes: make(map[string]int),
	}
	cnaMap := make(map[string]*models.CNAScorecard)

	err = filepath.WalkDir(metricsDir, func(filePath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".metrics.json") {
			data, err := os.ReadFile(filePath)
			if err != nil {
				logger.Warn("Failed to read metrics file", slog.String("path", filePath), slog.Any("err", err))
				return nil // Continue
			}

			var m models.ConversionMetrics
			if err := json.Unmarshal(data, &m); err != nil {
				logger.Warn("Failed to unmarshal metrics JSON", slog.String("path", filePath), slog.Any("err", err))
				return nil // Continue
			}

			outcomeStr := m.Outcome.String()
			record := []string{
				string(m.CVEID),
				outcomeStr,
			}
			if err := csvWriter.Write(record); err != nil {
				logger.Warn("Failed to write record to CSV", slog.String("cve", string(m.CVEID)), slog.Any("err", err))
			}

			summary.TotalCVEs++
			summary.OutcomeCounts[outcomeStr]++
			summary.ResolvedRanges += m.ResolvedRangesCount
			summary.UnresolvedRanges += m.UnresolvedRangesCount

			seenSources := make(map[models.VersionSource]bool)
			for _, src := range m.VersionSources {
				if src != "" && !seenSources[src] {
					seenSources[src] = true
					summary.VersionSources[string(src)]++
				}
			}
			for refType, cnt := range m.RefTypesCount {
				if cnt > 0 {
					summary.ReferenceTypes[refType.String()] += cnt
				}
			}

			cna := m.CNA
			if cna == "" {
				cna = converterName
			}
			card, ok := cnaMap[cna]
			if !ok {
				card = &models.CNAScorecard{
					CNA:      cna,
					Outcomes: make(map[string]int),
				}
				cnaMap[cna] = card
			}
			card.TotalCVEs++
			card.Outcomes[outcomeStr]++
			card.ResolvedRanges += m.ResolvedRangesCount
			card.UnresolvedRanges += m.UnresolvedRangesCount
			switch m.Outcome {
			case models.ConversionUnknown:
				// Tracked in card.Outcomes map above.
			case models.Successful:
				card.Successful++
			case models.Rejected:
				card.Rejected++
			case models.NoSoftware:
				card.NoSoftware++
			case models.NoRepos:
				card.NoRepos++
			case models.NoCommitRanges:
				card.NoCommitRanges++
			case models.NoRanges:
				card.NoRanges++
			case models.FixUnresolvable:
				card.FixUnresolvable++
			case models.Error:
				card.Error++
			}
		}

		return nil
	})

	if err != nil {
		logger.Error("Failed to walk directory for analysis", slog.Any("err", err))
	}

	csvWriter.Flush()
	_ = csvFile.Sync()

	scorecards := make([]models.CNAScorecard, 0, len(cnaMap))
	for _, card := range cnaMap {
		actionable := card.TotalCVEs - card.Rejected - card.NoSoftware
		if actionable > 0 {
			card.SuccessRatePct = math.Round((float64(card.Successful)/float64(actionable))*10000) / 100
		} else if card.TotalCVEs > 0 {
			card.SuccessRatePct = math.Round((float64(card.Successful)/float64(card.TotalCVEs))*10000) / 100
		}
		scorecards = append(scorecards, *card)
	}
	slices.SortFunc(scorecards, func(a, b models.CNAScorecard) int {
		if a.TotalCVEs != b.TotalCVEs {
			return cmp.Compare(b.TotalCVEs, a.TotalCVEs)
		}

		return cmp.Compare(a.CNA, b.CNA)
	})
	summary.CNAScorecards = scorecards

	summaryData, marshalErr := json.MarshalIndent(summary, "", "  ")
	if marshalErr != nil {
		logger.Error("Failed to marshal conversion summary JSON", slog.Any("err", marshalErr))
	} else {
		summaryPath := filepath.Join(csvDir, "conversion-summary.json")
		if writeErr := os.WriteFile(summaryPath, summaryData, 0600); writeErr != nil {
			logger.Warn("Failed to write conversion summary JSON locally", slog.String("path", summaryPath), slog.Any("err", writeErr))
		}
		scorecardsPath := filepath.Join(csvDir, "cna-scorecards.json")
		if writeErr := os.WriteFile(scorecardsPath, summaryData, 0600); writeErr != nil {
			logger.Warn("Failed to write CNA scorecards JSON locally", slog.String("path", scorecardsPath), slog.Any("err", writeErr))
		}
	}

	if gcsHelper != nil {
		csvData, err := os.ReadFile(csvPath)
		if err != nil {
			logger.Error("Failed to read outcome CSV for GCS upload", slog.Any("err", err))
		} else {
			gcsObjName := outcomesCSV
			if gcsOutcomesPrefix != "" {
				gcsObjName = path.Join(gcsOutcomesPrefix, outcomesCSV)
			}
			gcsHelper.Upload(gcsObjName, bytes.NewReader(csvData), "", "text/csv")
			logger.Info("Queued outcome CSV upload to GCS", slog.String("object", gcsObjName))
		}

		if marshalErr == nil {
			summaryObjName := "conversion-summary.json"
			scorecardsObjName := "cna-scorecards.json"
			if gcsOutcomesPrefix != "" {
				summaryObjName = path.Join(gcsOutcomesPrefix, "conversion-summary.json")
				scorecardsObjName = path.Join(gcsOutcomesPrefix, "cna-scorecards.json")
			}
			gcsHelper.Upload(summaryObjName, bytes.NewReader(summaryData), "", "application/json")
			gcsHelper.Upload(scorecardsObjName, bytes.NewReader(summaryData), "", "application/json")
			if converterName == "cve5" && gcsOutcomesPrefix != "" {
				gcsHelper.Upload("cna-scorecards.json", bytes.NewReader(summaryData), "", "application/json")
			}
			logger.Info("Queued conversion summary and CNA scorecards upload to GCS",
				slog.String("summary_object", summaryObjName),
				slog.String("scorecards_object", scorecardsObjName))
		}
	}

	return csvPath
}

// GitVersionsToCommits examines repos and tries to convert versions to commits by treating them as Git tags.
// Returns the resolved ranges, unresolved ranges, and successful repos involved.
func GitVersionsToCommits(versionRanges []models.RangeWithMetadata, repos []string, metrics *models.ConversionMetrics, cache git.RepoTagsCache, httpClient *http.Client) ([]models.RangeWithMetadata, []models.RangeWithMetadata, []string) {
	var newVersionRanges []models.RangeWithMetadata
	unresolvedRanges := versionRanges
	var successfulRepos []string

	// claimedRepos tracks repositories explicitly specified in version ranges.
	// This prevents generic version ranges (without a repo) from being processed
	// against repositories that are explicitly targeted by other ranges.
	claimedRepos := make(map[string]bool)
	for _, vr := range versionRanges {
		if vr.Range.GetRepo() != "" {
			claimedRepos[vr.Range.GetRepo()] = true // Always claim the raw repository URL.
			canonicalRepo, err := git.FindCanonicalLink(vr.Range.GetRepo(), httpClient, cache)
			if err != nil {
				if git.IsRateLimit(err) {
					metrics.SetError(err)
					return nil, nil, nil
				}
			} else {
				claimedRepos[canonicalRepo] = true // Also claim the canonical URL if different.
			}
		}
	}

	for _, repo := range repos {
		if len(unresolvedRanges) == 0 {
			break // All ranges have been resolved.
		}
		if cache.IsInvalid(repo) {
			logger.Debug("Repo is marked invalid in cache", slog.String("repo", repo))
			continue
		}

		repo, err := git.FindCanonicalLink(repo, httpClient, cache)
		if err != nil {
			metrics.AddNotef("Failed to find canonical link - %s %v", repo, err)
			if git.IsRateLimit(err) {
				metrics.SetError(err)
				return nil, nil, nil
			}

			continue
		}

		normalizedTags, err := git.NormalizeRepoTags(repo, cache, httpClient)
		if err != nil {
			metrics.AddNotef("Failed to normalize tags - %s: %v", repo, err)
			if git.IsRateLimit(err) {
				metrics.SetError(err)
				return nil, nil, nil
			}

			continue
		}

		resolvedVersions := make(map[string]string)
		resolveVersion := func(ver string) string {
			if ver == "" {
				return ""
			}
			if ver == "0" {
				return "0"
			}
			if commit, seen := resolvedVersions[ver]; seen {
				return commit
			}
			commit, err := git.VersionToCommit(ver, normalizedTags)
			if err != nil {
				metrics.AddNotef("error resolving version to commit - %s - %s", ver, err)
			}
			resolvedVersions[ver] = commit

			return commit
		}

		var stillUnresolvedRanges []models.RangeWithMetadata
		for _, vr := range unresolvedRanges {
			vRepo := vr.Range.GetRepo()
			if vRepo != "" {
				canonicalVRepo, err := git.FindCanonicalLink(vRepo, httpClient, cache)
				if err != nil {
					if git.IsRateLimit(err) {
						metrics.SetError(err)
						return nil, nil, nil
					}
				} else {
					vRepo = canonicalVRepo
				}
			}
			if (vRepo != "" && vRepo != repo) || (vRepo == "" && claimedRepos[repo]) {
				stillUnresolvedRanges = append(stillUnresolvedRanges, vr)
				continue
			}
			var introduced, fixed, lastAffected string
			for _, e := range vr.Range.GetEvents() {
				if e.GetIntroduced() != "" {
					introduced = e.GetIntroduced()
				}
				if e.GetFixed() != "" {
					fixed = e.GetFixed()
				}
				if e.GetLastAffected() != "" {
					lastAffected = e.GetLastAffected()
				}
			}

			introducedCommit := resolveVersion(introduced)
			fixedCommit := resolveVersion(fixed)
			lastAffectedCommit := resolveVersion(lastAffected)

			if fixedCommit != "" || lastAffectedCommit != "" {
				var newVR *osvschema.Range

				if fixedCommit != "" {
					newVR = BuildGitVersionRange(introducedCommit, "", fixedCommit, repo)
				} else {
					newVR = BuildGitVersionRange(introducedCommit, lastAffectedCommit, "", repo)
				}
				successfulRepos = append(successfulRepos, repo)
				if len(vr.Range.GetEvents()) > 0 {
					databaseSpecific, err := buildRangeDatabaseSpecific(vr)
					if err != nil {
						metrics.AddNotef("failed to make database specific: %v", err)
					} else {
						newVR.DatabaseSpecific = databaseSpecific
					}
				}

				newVersionRanges = append(newVersionRanges, models.RangeWithMetadata{
					Range:    newVR,
					Metadata: vr.Metadata,
				})
			} else {
				stillUnresolvedRanges = append(stillUnresolvedRanges, vr)
			}
		}
		unresolvedRanges = stillUnresolvedRanges
	}

	return newVersionRanges, unresolvedRanges, successfulRepos
}

func buildRangeDatabaseSpecific(vr models.RangeWithMetadata) (*structpb.Struct, error) {
	extractedEventGroup := map[string]any{
		"range": vr.Range.GetEvents(),
	}
	if vr.Metadata.CPE != "" {
		extractedEventGroup["cpe"] = vr.Metadata.CPE
	}
	if string(vr.Metadata.Source) != "" {
		extractedEventGroup["source"] = string(vr.Metadata.Source)
	}
	if vr.Metadata.Strategy != "" {
		extractedEventGroup["strategy"] = vr.Metadata.Strategy
	}
	if vr.Metadata.OriginalTag != "" {
		extractedEventGroup["original_tag"] = vr.Metadata.OriginalTag
	}
	dbSpecificMap := map[string]any{
		"extracted_events": []any{extractedEventGroup},
	}

	return utility.NewStructpbFromMap(dbSpecificMap)
}

// BuildVersionRange is a helper function that adds 'introduced', 'fixed', or 'last_affected'
// events to an OSV version range. If 'intro' is empty, it defaults to "0".
func BuildVersionRange(intro string, lastAff string, fixed string) *osvschema.Range {
	var versionRange osvschema.Range
	var i string
	if intro == "" {
		i = "0"
	} else {
		i = intro
	}
	versionRange.Events = append(versionRange.Events, &osvschema.Event{
		Introduced: i})

	if fixed != "" {
		versionRange.Events = append(versionRange.Events, &osvschema.Event{
			Fixed: fixed})
	} else if lastAff != "" {
		versionRange.Events = append(versionRange.Events, &osvschema.Event{
			LastAffected: lastAff,
		})
	}

	return &versionRange
}

func BuildGitVersionRange(intro string, lastAff string, fixed string, repo string) *osvschema.Range {
	versionRange := BuildVersionRange(intro, lastAff, fixed)
	versionRange.Repo = repo
	versionRange.Type = osvschema.Range_GIT

	return versionRange
}

// MergeTwoRanges combines two osvschema.Range objects into a single range.
// It merges the events and the DatabaseSpecific fields. If the ranges are
// not for the same repository or are of different types, it returns an error.
// When merging DatabaseSpecific fields, it handles lists, maps, and simple
// strings. If there are mismatching types for the same key, it returns an error.
func MergeTwoRanges(range1, range2 *osvschema.Range) (*osvschema.Range, error) {
	// check if the ranges are the same
	if range1.GetRepo() != range2.GetRepo() || range1.GetType() != range2.GetType() {
		// return an error if not the case
		return nil, errors.New("ranges are not the same repo or type")
	}

	mergedRange := &osvschema.Range{
		Repo:   range1.GetRepo(),
		Type:   range1.GetType(),
		Events: append(range1.Events, range2.GetEvents()...),
	}

	db1 := range1.GetDatabaseSpecific()
	db2 := range2.GetDatabaseSpecific()

	if db1 == nil && db2 == nil {
		return mergedRange, nil
	}

	mergedMap := make(map[string]any)

	if db1 != nil {
		for k, v := range db1.GetFields() {
			mergedMap[k] = v.AsInterface()
		}
	}

	if db2 != nil {
		for k, v := range db2.GetFields() {
			val2 := v.AsInterface()
			if existing, ok := mergedMap[k]; ok {
				mergedVal, err := MergeDatabaseSpecificValues(existing, val2)
				if err != nil {
					logger.Info("Failed to merge database specific key", "key", k, "err", err)
				}
				mergedMap[k] = mergedVal
			} else {
				mergedMap[k] = val2
			}
		}
	}

	if len(mergedMap) > 0 {
		if ds, err := utility.NewStructpbFromMap(mergedMap); err == nil {
			mergedRange.DatabaseSpecific = ds
		} else {
			logger.Warn("Failed to create DatabaseSpecific for merged range: %v", err)
		}
	}

	return mergedRange, nil
}

// MergeDatabaseSpecificValues is a helper function that recursively merges two
// values from a DatabaseSpecific field. It handles lists (by appending), maps
// (by recursively merging keys), and simple strings (by creating a list if they
// differ). It returns an error if the types of the two values do not match.
func MergeDatabaseSpecificValues(val1, val2 any) (any, error) {
	switch v1 := val1.(type) {
	case []any:
		if v2, ok := val2.([]any); ok {
			return deduplicateList(append(v1, v2...)), nil
		}

		// Check if the list contains elements of the same type as val2
		if len(v1) > 0 {
			if reflect.TypeOf(v1[0]) != reflect.TypeOf(val2) {
				return nil, fmt.Errorf("mismatching types: list of %T and %T", v1[0], val2)
			}
		}

		// Append single value to list
		return deduplicateList(append(v1, val2)), nil
	case map[string]any:
		if v2, ok := val2.(map[string]any); ok {
			merged := make(map[string]any)
			maps.Copy(merged, v1)
			for k, v := range v2 {
				if existing, ok := merged[k]; ok {
					mergedVal, err := MergeDatabaseSpecificValues(existing, v)
					if err != nil {
						return nil, err
					}
					merged[k] = mergedVal
				} else {
					merged[k] = v
				}
			}

			return merged, nil
		}

		return nil, fmt.Errorf("mismatching types: %T and %T", val1, val2)
	case string:
		if v2, ok := val2.(string); ok {
			if v1 == v2 {
				return v1, nil
			}

			return deduplicateList([]any{v1, v2}), nil
		}
		if v2, ok := val2.([]any); ok {
			if len(v2) > 0 {
				if _, isString := v2[0].(string); !isString {
					return nil, fmt.Errorf("mismatching types: string and list of %T", v2[0])
				}
			}

			return deduplicateList(append([]any{v1}, v2...)), nil
		}

		return nil, fmt.Errorf("mismatching types: %T and %T", val1, val2)
	default:
		if v2, ok := val2.([]any); ok {
			if len(v2) > 0 {
				if fmt.Sprintf("%T", val1) != fmt.Sprintf("%T", v2[0]) {
					return nil, fmt.Errorf("mismatching types: %T and list of %T", val1, v2[0])
				}
			}

			return deduplicateList(append([]any{val1}, v2...)), nil
		}
		if fmt.Sprintf("%T", val1) != fmt.Sprintf("%T", val2) {
			return nil, fmt.Errorf("mismatching types: %T and %T", val1, val2)
		}
		if val1 == val2 {
			return val1, nil
		}

		return deduplicateList([]any{val1, val2}), nil
	}
}

// deduplicateList removes duplicate elements from a list.
func deduplicateList(list []any) []any {
	var unique []any
	seenComparable := make(map[any]bool)
	var seenUncomparable []any
	for _, item := range list {
		if item == nil {
			if !seenComparable[nil] {
				seenComparable[nil] = true
				unique = append(unique, item)
			}

			continue
		}
		typ := reflect.TypeOf(item)
		if typ.Comparable() {
			if !seenComparable[item] {
				seenComparable[item] = true
				unique = append(unique, item)
			}
		} else {
			found := false
			for _, seen := range seenUncomparable {
				if reflect.DeepEqual(seen, item) {
					found = true
					break
				}
			}
			if !found {
				seenUncomparable = append(seenUncomparable, item)
				unique = append(unique, item)
			}
		}
	}

	return unique
}

func ToRangeWithMetadata(r []*osvschema.Range, s models.VersionSource) []models.RangeWithMetadata {
	nr := make([]models.RangeWithMetadata, 0, len(r))
	for _, rng := range r {
		nr = append(nr, models.RangeWithMetadata{
			Range: rng,
			Metadata: models.Metadata{
				Source: s,
			},
		})
	}

	return nr
}

func CreateUnresolvedRanges(unresolvedRanges []models.RangeWithMetadata) *structpb.ListValue {
	if len(unresolvedRanges) == 0 {
		return nil
	}

	type key struct {
		Source        string
		Strategy      string
		VendorProduct string
		OriginalTag   string
	}

	rangesByKey := make(map[key][]models.RangeWithMetadata)
	var keys []key

	for _, ur := range unresolvedRanges {
		vendorProduct := ""
		if ur.Metadata.CPE != "" {
			if CPE, err := ParseCPE(ur.Metadata.CPE); err == nil {
				vendorProduct = CPE.Vendor + ":" + CPE.Product
			} else {
				vendorProduct = ur.Metadata.CPE
			}
		}
		k := key{
			Source:        string(ur.Metadata.Source),
			Strategy:      ur.Metadata.Strategy,
			VendorProduct: vendorProduct,
			OriginalTag:   ur.Metadata.OriginalTag,
		}
		if _, ok := rangesByKey[k]; !ok {
			keys = append(keys, k)
		}
		rangesByKey[k] = append(rangesByKey[k], ur)
	}

	slices.SortFunc(keys, func(a, b key) int {
		return cmp.Or(
			cmp.Compare(a.Source, b.Source),
			cmp.Compare(a.Strategy, b.Strategy),
			cmp.Compare(a.VendorProduct, b.VendorProduct),
			cmp.Compare(a.OriginalTag, b.OriginalTag),
		)
	})

	listElements := make([]any, 0, len(keys))

	for _, k := range keys {
		ranges := rangesByKey[k]
		unresolvedRangesMap := make(map[string]any)
		var events []*osvschema.Event
		cpesSet := make(map[string]bool)

		for _, ur := range ranges {
			if ur.Metadata.CPE != "" {
				cpesSet[ur.Metadata.CPE] = true
			}
			urEvents := ur.Range.GetEvents()

			for _, e := range urEvents {
				if e.GetIntroduced() != "0" && e.GetIntroduced() != "" {
					events = append(events, e)
					continue
				}
				if e.GetLastAffected() != "" {
					events = append(events, e)
					continue
				}
				if e.GetFixed() != "" {
					events = append(events, e)
				}
			}
		}

		var cpes []string
		for cpe := range cpesSet {
			cpes = append(cpes, cpe)
		}
		slices.Sort(cpes)

		if k.VendorProduct != "" {
			unresolvedRangesMap["vendor_product"] = k.VendorProduct
		}
		if len(cpes) > 0 {
			unresolvedRangesMap["cpes"] = cpes
		}

		extractedEventGroup := map[string]any{
			"range": events,
		}
		if k.Source != "" {
			extractedEventGroup["source"] = k.Source
		}
		if k.Strategy != "" {
			extractedEventGroup["strategy"] = k.Strategy
		}
		if k.OriginalTag != "" {
			extractedEventGroup["original_tag"] = k.OriginalTag
		}

		unresolvedRangesMap["extracted_events"] = []any{extractedEventGroup}
		listElements = append(listElements, unresolvedRangesMap)
	}

	ds, err := utility.NewStructpbFromMap(map[string]any{
		"list": listElements,
	})
	if err != nil {
		logger.Warn("failed to convert unresolved ranges to structpb", "err", err)
		return nil
	}

	return ds.GetFields()["list"].GetListValue()
}

// FilterUnresolvedRanges compares resolved and unresolved version ranges by their CPE criteria
// and raw version boundaries. If an unresolved CPE range has been successfully resolved on at least
// one repository in the CVE (recorded in resolved), it will filter out/exclude that unresolved range
// copy from being outputted in database_specific, preventing duplicate unresolved product listings.
func FilterUnresolvedRanges(resolved []models.RangeWithMetadata, unresolved []models.RangeWithMetadata) []models.RangeWithMetadata {
	type rangeKey struct {
		CPE    string
		Events string
	}

	resolvedKeys := make(map[rangeKey]bool)
	for _, r := range resolved {
		var eventStrings []string
		if r.Range.GetDatabaseSpecific() != nil && r.Range.GetDatabaseSpecific().GetFields()["extracted_events"] != nil {
			listValue := r.Range.GetDatabaseSpecific().GetFields()["extracted_events"].GetListValue()
			if listValue != nil {
				for _, val := range listValue.GetValues() {
					strct := val.GetStructValue()
					if strct != nil {
						introduced := strct.GetFields()["introduced"].GetStringValue()
						fixed := strct.GetFields()["fixed"].GetStringValue()
						lastAffected := strct.GetFields()["last_affected"].GetStringValue()
						eventStrings = append(eventStrings, fmt.Sprintf("%s|%s|%s", introduced, fixed, lastAffected))
					}
				}
			}
		}
		if len(eventStrings) == 0 {
			for _, e := range r.Range.GetEvents() {
				eventStrings = append(eventStrings, fmt.Sprintf("%s|%s|%s", e.GetIntroduced(), e.GetFixed(), e.GetLastAffected()))
			}
		}
		slices.Sort(eventStrings)
		k := rangeKey{
			CPE:    r.Metadata.CPE,
			Events: strings.Join(eventStrings, ","),
		}
		resolvedKeys[k] = true
	}

	filtered := make([]models.RangeWithMetadata, 0, len(unresolved))
	for _, ur := range unresolved {
		eventStrings := make([]string, 0, len(ur.Range.GetEvents()))
		for _, e := range ur.Range.GetEvents() {
			eventStrings = append(eventStrings, fmt.Sprintf("%s|%s|%s", e.GetIntroduced(), e.GetFixed(), e.GetLastAffected()))
		}
		slices.Sort(eventStrings)
		k := rangeKey{
			CPE:    ur.Metadata.CPE,
			Events: strings.Join(eventStrings, ","),
		}
		if resolvedKeys[k] {
			continue
		}
		filtered = append(filtered, ur)
	}

	return filtered
}

func AddFieldToDatabaseSpecific(ds *structpb.Struct, field string, value any) error {
	if ds == nil {
		return errors.New("database specific is nil")
	}
	if ds.Fields == nil {
		return errors.New("database specific fields is nil")
	}
	if ds.GetFields()[field] != nil {
		return fmt.Errorf("field %s already exists", field)
	}

	switch v := value.(type) {
	case *structpb.Value:
		ds.Fields[field] = v
	case *structpb.Struct:
		ds.Fields[field] = structpb.NewStructValue(v)
	case *structpb.ListValue:
		ds.Fields[field] = structpb.NewListValue(v)
	default:
		val, err := structpb.NewValue(v)
		if err != nil {
			return fmt.Errorf("failed to create structpb value: %w", err)
		}
		ds.Fields[field] = val
	}

	return nil
}

// IsGitCommitSHA checks whether a string is a valid 40-character (SHA-1) or 64-character (SHA-256) hexadecimal Git commit hash.
func IsGitCommitSHA(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}

	return true
}

// normalizeCommitSHA trims whitespace, lowercases hex characters, and returns
// the canonical full-length Git commit SHA if valid per the OSV schema.
func normalizeCommitSHA(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !IsGitCommitSHA(s) {
		return "", false
	}

	return s, true
}

// isHexCommitPrefix checks whether a string is a 7-to-64 character hexadecimal Git commit hash/prefix.
func isHexCommitPrefix(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}

	return true
}

// IsDirectGitRange determines if a range is already composed of full-length Git commit hashes rather than tag/version names.
func IsDirectGitRange(vr models.RangeWithMetadata) bool {
	if vr.Range == nil {
		return false
	}
	events := vr.Range.GetEvents()
	if len(events) == 0 {
		return false
	}

	hasCommit := false
	for _, e := range events {
		intro := e.GetIntroduced()
		if intro != "" && intro != "0" {
			if !IsGitCommitSHA(intro) {
				return false
			}
			hasCommit = true
		}
		fixed := e.GetFixed()
		if fixed != "" {
			if !IsGitCommitSHA(fixed) {
				return false
			}
			hasCommit = true
		}
		lastAffected := e.GetLastAffected()
		if lastAffected != "" {
			if !IsGitCommitSHA(lastAffected) {
				return false
			}
			hasCommit = true
		}
		limit := e.GetLimit()
		if limit != "" {
			if !IsGitCommitSHA(limit) {
				return false
			}
			hasCommit = true
		}
	}

	return hasCommit
}

// hasAbbreviatedGitSHA reports whether a GIT range contains a short hex commit
// prefix (not a full-length 40/64-char SHA) so ProcessRanges can treat it as
// unresolved rather than attempting to match it as a Git tag.
func hasAbbreviatedGitSHA(vr models.RangeWithMetadata) bool {
	if vr.Range == nil || vr.Range.GetType() != osvschema.Range_GIT {
		return false
	}
	for _, e := range vr.Range.GetEvents() {
		for _, v := range []string{e.GetIntroduced(), e.GetFixed(), e.GetLastAffected(), e.GetLimit()} {
			if v == "" || v == "0" || IsGitCommitSHA(v) {
				continue
			}
			if isLikelyGitSHA(v) {
				return true
			}
		}
	}

	return false
}

// normalizeRangeCommitSHAs lowercases and trims commit hashes on a direct GIT range
// to satisfy the OSV schema pattern ^(0|[a-f0-9]{40}|[a-f0-9]{64})$.
func normalizeRangeCommitSHAs(r *osvschema.Range) {
	for _, e := range r.GetEvents() {
		if v := e.GetIntroduced(); v != "" && v != "0" {
			if sha, ok := normalizeCommitSHA(v); ok {
				e.Introduced = sha
			}
		}
		if v := e.GetFixed(); v != "" {
			if sha, ok := normalizeCommitSHA(v); ok {
				e.Fixed = sha
			}
		}
		if v := e.GetLastAffected(); v != "" {
			if sha, ok := normalizeCommitSHA(v); ok {
				e.LastAffected = sha
			}
		}
		if v := e.GetLimit(); v != "" {
			if sha, ok := normalizeCommitSHA(v); ok {
				e.Limit = sha
			}
		}
	}
}

// ProcessRanges attempts to resolve the given ranges to commits and updates the metrics accordingly.
func ProcessRanges(ranges []models.RangeWithMetadata, repos []string, metrics *models.ConversionMetrics, cache git.RepoTagsCache, httpClient *http.Client) ([]models.RangeWithMetadata, []models.RangeWithMetadata, []string) {
	if len(ranges) == 0 {
		return nil, nil, nil
	}

	var resolvedRanges []models.RangeWithMetadata
	var unresolvedRanges []models.RangeWithMetadata
	var successfulRepos []string
	var tagVersionRanges []models.RangeWithMetadata

	for _, vr := range ranges {
		if IsDirectGitRange(vr) {
			repo := vr.Range.GetRepo()
			if repo == "" && len(repos) > 0 {
				repo = repos[0]
			}
			if repo != "" {
				vr.Range.Repo = repo
				vr.Range.Type = osvschema.Range_GIT
				normalizeRangeCommitSHAs(vr.Range)
				if len(vr.Range.GetEvents()) > 0 && vr.Range.GetDatabaseSpecific() == nil {
					if databaseSpecific, err := buildRangeDatabaseSpecific(vr); err != nil {
						metrics.AddNotef("failed to make database specific: %v", err)
					} else {
						vr.Range.DatabaseSpecific = databaseSpecific
					}
				}
				resolvedRanges = append(resolvedRanges, vr)
				successfulRepos = append(successfulRepos, repo)
			} else {
				metrics.AddNotef("no repository available for git commit range")
				unresolvedRanges = append(unresolvedRanges, vr)
			}
		} else if hasAbbreviatedGitSHA(vr) {
			metrics.AddNotef("skipping abbreviated git commit hash in range")
			unresolvedRanges = append(unresolvedRanges, vr)
		} else {
			tagVersionRanges = append(tagVersionRanges, vr)
		}
	}

	if len(tagVersionRanges) > 0 {
		r, un, sR := GitVersionsToCommits(tagVersionRanges, repos, metrics, cache, httpClient)
		resolvedRanges = append(resolvedRanges, r...)
		unresolvedRanges = append(unresolvedRanges, un...)
		successfulRepos = append(successfulRepos, sR...)
	}

	if len(resolvedRanges) > 0 {
		metrics.ResolvedRangesCount += len(resolvedRanges)
		metrics.SetOutcome(models.Successful)
	}

	if len(unresolvedRanges) > 0 {
		metrics.UnresolvedRangesCount += len(unresolvedRanges)
		if len(resolvedRanges) == 0 {
			hasRepo := len(repos) > 0 || slices.ContainsFunc(ranges, func(ra models.RangeWithMetadata) bool {
				return ra.Range.GetRepo() != ""
			})
			if !hasRepo {
				metrics.SetOutcome(models.NoRepos)
			} else {
				metrics.SetOutcome(models.NoCommitRanges)
			}
		}
	}

	// Dynamically record the precise sources from each processed range's metadata.
	// This ensures that granular version sources (such as CPE_RANGE or CPE_STRING) are tracked in
	// the final conversion metrics instead of a single generic fallback source.
	for _, ra := range ranges {
		if ra.Metadata.Source == "" {
			continue
		}
		if !slices.Contains(metrics.VersionSources, ra.Metadata.Source) {
			metrics.VersionSources = append(metrics.VersionSources, ra.Metadata.Source)
		}
	}

	return resolvedRanges, unresolvedRanges, successfulRepos
}

func LoadCPEDictionary(productToRepo *VPRepoCache, f string) error {
	data, err := os.ReadFile(f)
	if err != nil {
		return err
	}

	var tempMap VendorProductToRepoMap
	if err := json.Unmarshal(data, &tempMap); err != nil {
		return err
	}
	productToRepo.Initialize(tempMap)

	return nil
}
