// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/google/osv.dev/go/internal/models"
	"github.com/google/osv.dev/go/internal/website"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
	"go.yaml.in/yaml/v4"
)

// rawYAMLEntry represents a single source entry in source.yaml / source_test.yaml.
// Parsed with yaml.WithKnownFields() so unknown or dynamic runtime fields
// (e.g. last_synced_hash, last_update_date, rest_http_last_modified,
// ignore_last_import_time, ignore_deletion_threshold) are rejected automatically.
type rawYAMLEntry struct {
	Name                string   `yaml:"name"`
	Type                *int     `yaml:"type"` // Pointer distinguishes omitted from 0 (Git).
	RepoURL             string   `yaml:"repo_url"`
	RepoBranch          string   `yaml:"repo_branch"`
	Bucket              string   `yaml:"bucket"`
	RESTAPIURL          string   `yaml:"rest_api_url"`
	DirectoryPath       string   `yaml:"directory_path"`
	Extension           string   `yaml:"extension"`
	KeyPath             string   `yaml:"key_path"`
	DBPrefix            []string `yaml:"db_prefix"`
	AcceptedEcosystems  []string `yaml:"accepted_ecosystems"`
	IgnorePatterns      []string `yaml:"ignore_patterns"`
	Link                string   `yaml:"link"`
	HumanLink           string   `yaml:"human_link"`
	WorkPool            string   `yaml:"work_pool"`
	StrictValidation    bool     `yaml:"strict_validation"`
	Archived            bool     `yaml:"archived"`
	IgnoreGit           bool     `yaml:"ignore_git"`
	DetectCherrypicks   bool     `yaml:"detect_cherrypicks"`
	ConsiderAllBranches bool     `yaml:"consider_all_branches"`
	VersionsFromRepo    bool     `yaml:"versions_from_repo"`
}

func (r rawYAMLEntry) toModel() *models.SourceRepository {
	ecos := make([]osvconstants.Ecosystem, 0, len(r.AcceptedEcosystems))
	for _, e := range r.AcceptedEcosystems {
		ecos = append(ecos, osvconstants.Ecosystem(e))
	}

	repoType := models.SourceRepositoryType(*r.Type)
	msr := &models.SourceRepository{
		Name:               r.Name,
		IDPrefixes:         r.DBPrefix,
		Type:               repoType,
		Strictness:         r.StrictValidation,
		Archived:           r.Archived,
		IgnorePatterns:     r.IgnorePatterns,
		Extension:          r.Extension,
		KeyPath:            r.KeyPath,
		AcceptedEcosystems: ecos,
		Link:               r.Link,
		HumanLink:          r.HumanLink,
		WorkPool:           r.WorkPool,
		GitAnalysis: &models.GitAnalysisConfig{
			IgnoreGit:           r.IgnoreGit,
			DetectCherrypicks:   r.DetectCherrypicks,
			ConsiderAllBranches: r.ConsiderAllBranches,
			VersionsFromRepo:    r.VersionsFromRepo,
		},
	}

	switch repoType {
	case models.SourceRepositoryTypeGit:
		msr.Git = &models.SourceRepoGit{
			URL:    r.RepoURL,
			Branch: r.RepoBranch,
			Path:   r.DirectoryPath,
		}
	case models.SourceRepositoryTypeBucket:
		msr.Bucket = &models.SourceRepoBucket{
			Name: r.Bucket,
			Path: r.DirectoryPath,
		}
	case models.SourceRepositoryTypeREST:
		msr.REST = &models.SourceRepoREST{
			URL: r.RESTAPIURL,
		}
	}

	return msr
}

func loadAndParseYAML(filePath string, collectAllErrors bool) ([]*models.SourceRepository, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed reading file %s: %w", filePath, err)
	}
	entries, err := parseYAMLEntries(data, collectAllErrors)
	if err != nil {
		return nil, fmt.Errorf("failed parsing YAML from %s: %w", filePath, err)
	}

	return entries, nil
}

// parseYAMLEntries unmarshals and validates source repository YAML entries.
// When collectAllErrors is true (validate mode), all validation issues are collected
// and returned together; otherwise it returns on the first error.
func parseYAMLEntries(data []byte, collectAllErrors bool) ([]*models.SourceRepository, error) {
	var rawEntries []rawYAMLEntry
	if err := yaml.Load(data, &rawEntries, yaml.WithKnownFields()); err != nil {
		if strings.Contains(err.Error(), "no documents in stream") {
			return nil, errors.New("YAML file is empty; expected at least one source repository")
		}

		return nil, fmt.Errorf("failed parsing YAML: %w", err)
	}
	if len(rawEntries) == 0 {
		return nil, errors.New("YAML file contains no source repositories; expected at least one")
	}

	seenNames := make(map[string]int, len(rawEntries))
	entries := make([]*models.SourceRepository, 0, len(rawEntries))
	var validationErrs []error

	for i, raw := range rawEntries {
		if err := validateRawEntry(i+1, raw, seenNames); err != nil {
			if !collectAllErrors {
				return nil, err
			}
			validationErrs = append(validationErrs, err)

			continue
		}
		entries = append(entries, raw.toModel())
	}

	if len(validationErrs) > 0 {
		return nil, errors.Join(validationErrs...)
	}

	return entries, nil
}

func validateRawEntry(entryNum int, raw rawYAMLEntry, seenNames map[string]int) error {
	name := raw.Name
	if name == "" || name == "null" || strings.TrimSpace(name) != name {
		return fmt.Errorf("entry %d: invalid or empty source name %q", entryNum, name)
	}
	if name == ossFuzzLegacySourceName {
		return fmt.Errorf("entry %d (%q): reserved legacy source must not be managed via YAML", entryNum, name)
	}
	if prev, ok := seenNames[name]; ok {
		return fmt.Errorf("entry %d (%q): duplicate source name (previously seen at entry %d)", entryNum, name, prev)
	}
	seenNames[name] = entryNum

	if raw.Type == nil {
		return fmt.Errorf("entry %d (%q): missing required field 'type'", entryNum, name)
	}

	switch models.SourceRepositoryType(*raw.Type) {
	case models.SourceRepositoryTypeGit:
		if raw.RepoURL == "" {
			return fmt.Errorf("entry %d (%q): git source requires 'repo_url'", entryNum, name)
		}
		if raw.Bucket != "" {
			return fmt.Errorf("entry %d (%q): git source must not set 'bucket'", entryNum, name)
		}
		if raw.RESTAPIURL != "" {
			return fmt.Errorf("entry %d (%q): git source must not set 'rest_api_url'", entryNum, name)
		}
	case models.SourceRepositoryTypeBucket:
		if raw.Bucket == "" {
			return fmt.Errorf("entry %d (%q): bucket source requires 'bucket'", entryNum, name)
		}
		if raw.RepoURL != "" || raw.RepoBranch != "" {
			return fmt.Errorf("entry %d (%q): bucket source must not set 'repo_url' or 'repo_branch'", entryNum, name)
		}
		if raw.RESTAPIURL != "" {
			return fmt.Errorf("entry %d (%q): bucket source must not set 'rest_api_url'", entryNum, name)
		}
	case models.SourceRepositoryTypeREST:
		if raw.RESTAPIURL == "" {
			return fmt.Errorf("entry %d (%q): rest source requires 'rest_api_url'", entryNum, name)
		}
		if raw.RepoURL != "" || raw.RepoBranch != "" {
			return fmt.Errorf("entry %d (%q): rest source must not set 'repo_url' or 'repo_branch'", entryNum, name)
		}
		if raw.Bucket != "" {
			return fmt.Errorf("entry %d (%q): rest source must not set 'bucket'", entryNum, name)
		}
		if raw.DirectoryPath != "" {
			return fmt.Errorf("entry %d (%q): rest source must not set 'directory_path'", entryNum, name)
		}
	default:
		return fmt.Errorf("entry %d (%q): unsupported type %d (want 0=git, 1=bucket, 2=rest)", entryNum, name, *raw.Type)
	}

	if raw.Link != "" && !strings.HasSuffix(raw.Link, "/") {
		return fmt.Errorf("entry %d (%q): link %q must end with '/'", entryNum, name, raw.Link)
	}

	if err := website.ValidateHumanLink(raw.HumanLink); err != nil {
		return fmt.Errorf("entry %d (%q): invalid human_link template %q: %w", entryNum, name, raw.HumanLink, err)
	}

	for _, pat := range raw.IgnorePatterns {
		if pat == "" {
			return fmt.Errorf("entry %d (%q): ignore_patterns contains empty pattern", entryNum, name)
		}
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("entry %d (%q): invalid ignore_pattern %q: %w", entryNum, name, pat, err)
		}
	}

	if slices.Contains(raw.DBPrefix, "") {
		return fmt.Errorf("entry %d (%q): db_prefix contains empty prefix", entryNum, name)
	}

	if slices.Contains(raw.AcceptedEcosystems, "") {
		return fmt.Errorf("entry %d (%q): accepted_ecosystems contains empty value", entryNum, name)
	}

	// Keep in sync with pubsub_subscription_default_work_pool_name and extra_work_pools
	// in deployment/terraform/ (Pub/Sub subscriptions filter strictly on attributes.work_pool).
	switch raw.WorkPool {
	case "", "default", "cves", "reimport":
	default:
		return fmt.Errorf("entry %d (%q): unknown work_pool %q (want empty, 'default', 'cves', or 'reimport')", entryNum, name, raw.WorkPool)
	}

	return nil
}
