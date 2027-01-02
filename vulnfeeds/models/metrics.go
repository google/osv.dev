package models

import (
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/google/osv.dev/vulnfeeds/utility/logger"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

type ConversionOutcome int

const (
	Extension = ".json"
)

const (
	// Set of enums for categorizing conversion outcomes.
	ConversionUnknown ConversionOutcome = iota // Shouldn't happen
	Successful                                 // It worked!
	Rejected                                   // The CVE was rejected
	NoSoftware                                 // The CVE had no CPEs relating to software (i.e. Operating Systems or Hardware).
	NoRepos                                    // The CPE Vendor/Product had no repositories derived for it.
	NoCommitRanges                             // No viable commit ranges could be calculated from the repository for the CVE's CPE(s).
	NoRanges                                   // No version ranges could be extracted from the record.
	FixUnresolvable                            // Partial resolution of versions, resulting in a false positive.
	Error                                      // An error occurred during conversion, e.g. a rate limit.
)

// RefTagDenyList contains reference tags that are often associated with unreliable or
// irrelevant repository URLs. References with these tags are currently ignored
// to avoid incorrect repository associations.
var RefTagDenyList = []string{
	// "Exploit",
	// "Third Party Advisory",
	"Broken Link", // Actively ignore these.
}

var conversionOutcomeStrings = [...]string{
	"ConversionUnknown", "Successful", "Rejected", "NoSoftware", "NoRepos", "NoCommitRanges", "NoRanges", "FixUnresolvable", "Error",
}

func (c ConversionOutcome) String() string {
	if int(c) >= 0 && int(c) < len(conversionOutcomeStrings) {
		return conversionOutcomeStrings[c]
	}

	return conversionOutcomeStrings[ConversionUnknown]
}

// ShouldEmit returns true if the record should be emitted based on its outcome and the rejectFailed flag.
// Records with an Error outcome are never emitted so transient conversion failures do not overwrite valid outputs.
func (c ConversionOutcome) ShouldEmit(rejectFailed bool) bool {
	if c == Error {
		return false
	}
	if !rejectFailed {
		return true
	}

	return c == Successful || c == Rejected
}

func (c ConversionOutcome) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.String())
}

func (c *ConversionOutcome) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	for i, val := range conversionOutcomeStrings {
		if val == s {
			*c = ConversionOutcome(i)

			return nil
		}
	}

	return fmt.Errorf("invalid ConversionOutcome %q", s)
}

// ConversionMetrics holds the collected data about the conversion process for a single CVE.
type ConversionMetrics struct {
	CVEID                 CVEID                            `json:"id"`              // The CVE ID
	CNA                   string                           `json:"cna"`             // The CNA that assigned the CVE.
	Outcome               ConversionOutcome                `json:"outcome"`         // The final outcome of the conversion (e.g., "Successful", "Failed").
	Repos                 []string                         `json:"repos"`           // A list of repositories extracted from the CVE's references.
	RefTypesCount         map[osvschema.Reference_Type]int `json:"ref_types_count"` // A count of each type of reference found.
	VersionSources        []VersionSource                  `json:"version_sources"` // A list of the ways the versions were extracted
	Notes                 []string                         `json:"notes"`           // A collection of notes and warnings generated during conversion.
	CPEs                  []string                         `json:"cpes"`
	UnresolvedRangesCount int                              `json:"unresolved_ranges_count"`
	ResolvedRangesCount   int                              `json:"resolved_ranges_count"`
}

// AddNotef adds a formatted note to the ConversionMetrics.
func (m *ConversionMetrics) AddNotef(format string, a ...any) {
	m.Notes = append(m.Notes, fmt.Sprintf(format, a...))
	logger.Debug(fmt.Sprintf(format, a...), slog.String("cna", m.CNA), slog.String("cve", string(m.CVEID)))
}

// SetOutcome sets the outcome of the conversion only if it's not already set, or has become successful.
// Once Outcome is Error, it is not overwritten.
func (m *ConversionMetrics) SetOutcome(outcome ConversionOutcome) {
	if m.Outcome == Error {
		return
	}
	if m.Outcome == ConversionUnknown || outcome == Successful {
		m.Outcome = outcome
	}
}

// SetError sets the outcome to Error and logs the error to the metrics notes.
func (m *ConversionMetrics) SetError(err error) {
	m.Outcome = Error
	if err != nil {
		m.AddNotef("Conversion error: %v", err)
	}
}

// AddSource appends a source to the ConversionMetrics
func (m *ConversionMetrics) AddSource(source VersionSource) {
	m.VersionSources = append(m.VersionSources, source)
}

// VersionSource indicates the source of the extracted version information.
type VersionSource string

const (
	VersionSourceNone        VersionSource = "NO_SOURCE"
	VersionSourceAffected    VersionSource = "AFFECTED_FIELD"
	VersionSourceGit         VersionSource = "AFFECTED_FIELD_GIT"
	VersionSourceCPE         VersionSource = "CPE_FIELD"
	VersionSourceCPERange    VersionSource = "CPE_RANGE"
	VersionSourceCPEString   VersionSource = "CPE_STRING"
	VersionSourceDescription VersionSource = "DESCRIPTION"
	VersionSourceText        VersionSource = "TEXT_EXTRACTION"
	VersionSourceRefs        VersionSource = "REFERENCES"
	VersionSourceRefsCommit  VersionSource = "REFERENCES_COMMIT"
	VersionSourceRefsTag     VersionSource = "REFERENCES_TAG"
	// VersionSourceRefsCompare is for version ranges inferred from the two
	// sides of a Git compare URL, e.g.
	// https://github.com/kovidgoyal/kitty/compare/v0.26.1...v0.26.2
	VersionSourceRefsCompare VersionSource = "REFERENCES_COMPARE"
)

func DetermineOutcome(metrics *ConversionMetrics) {
	if metrics.Outcome == Error {
		return
	}
	// check if we have affected ranges/versions.
	if len(metrics.Repos) == 0 {
		// Fix unlikely, as no repos to resolve
		metrics.SetOutcome(NoRepos)
		return
	}

	if metrics.ResolvedRangesCount > 0 {
		metrics.SetOutcome(Successful)
	} else if metrics.UnresolvedRangesCount > 0 {
		metrics.SetOutcome(NoCommitRanges)
	} else {
		metrics.SetOutcome(NoRanges)
	}
}

// CNAScorecard summarizes conversion outcomes and range statistics for a single Assigner CNA.
type CNAScorecard struct {
	CNA              string         `json:"cna"`
	TotalCVEs        int            `json:"total_cves"`
	Successful       int            `json:"successful"`
	Rejected         int            `json:"rejected"`
	NoSoftware       int            `json:"no_software"`
	NoRepos          int            `json:"no_repos"`
	NoCommitRanges   int            `json:"no_commit_ranges"`
	NoRanges         int            `json:"no_ranges"`
	FixUnresolvable  int            `json:"fix_unresolvable"`
	Error            int            `json:"error"`
	SuccessRatePct   float64        `json:"success_rate_pct"`
	ResolvedRanges   int            `json:"resolved_ranges"`
	UnresolvedRanges int            `json:"unresolved_ranges"`
	Outcomes         map[string]int `json:"outcomes,omitempty"`
}

// ConversionSummaryReport aggregates conversion outcomes, range extraction sources,
// reference types, and per-CNA scorecards across a bulk conversion run.
type ConversionSummaryReport struct {
	Converter        string         `json:"converter"`
	GeneratedAt      string         `json:"generated_at"`
	TotalCVEs        int            `json:"total_cves"`
	OutcomeCounts    map[string]int `json:"outcome_counts"`
	VersionSources   map[string]int `json:"version_sources"`
	ReferenceTypes   map[string]int `json:"reference_types"`
	ResolvedRanges   int            `json:"resolved_ranges"`
	UnresolvedRanges int            `json:"unresolved_ranges"`
	CNAScorecards    []CNAScorecard `json:"cna_scorecards"`
}
