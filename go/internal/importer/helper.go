package importer

import (
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	"github.com/google/osv.dev/go/internal/models"
	"github.com/google/osv.dev/go/internal/osvutil/schema"
	"github.com/google/osv.dev/go/logger"
)

// isValidID reports whether id uses only characters permitted by the OSV schema,
// is within the maximum ID length, and is not a relative path segment ("." or "..").
func isValidID(id string) bool {
	return schema.IsValidID(id)
}

// hasValidPrefix reports whether name starts with any of the configured ID prefixes
// (or returns true when no prefixes are configured).
func hasValidPrefix(name string, idPrefixes []string) bool {
	return schema.HasValidPrefix(name, idPrefixes)
}

func compileIgnorePatterns(sourceRepo *models.SourceRepository) []*regexp.Regexp {
	compiledIgnorePatterns := make([]*regexp.Regexp, 0, len(sourceRepo.IgnorePatterns))
	for _, pattern := range sourceRepo.IgnorePatterns {
		compiledPattern, err := regexp.Compile(pattern)
		if err != nil {
			logger.Warn("Failed to compile ignore pattern",
				slog.String("source", sourceRepo.Name),
				slog.String("pattern", pattern),
				slog.Any("error", err))

			continue
		}

		compiledIgnorePatterns = append(compiledIgnorePatterns, compiledPattern)
	}

	return compiledIgnorePatterns
}

// shouldIgnore checks if the given name matches any of the ID prefixes and ignore patterns.
func shouldIgnore(name string, idPrefixes []string, ignorePatterns []*regexp.Regexp) bool {
	if !hasValidPrefix(name, idPrefixes) {
		return true
	}

	for _, compiledIgnorePattern := range ignorePatterns {
		if compiledIgnorePattern.MatchString(name) {
			return true
		}
	}

	return false
}

func extensionToFormat(extension string) RecordFormat {
	switch strings.ToLower(extension) {
	case ".json":
		return RecordFormatJSON
	case ".yaml", ".yml":
		return RecordFormatYAML
	default:
		return RecordFormatUnknown
	}
}

func formatEntries(toDelete []*models.VulnSourceRef, maxEntries int) []string {
	if len(toDelete) == 0 {
		return nil
	}
	if maxEntries <= 0 {
		maxEntries = 250
	}

	limit := min(len(toDelete), maxEntries)
	result := make([]string, 0, limit+1)
	for i := range limit {
		result = append(result, toDelete[i].ID)
	}

	if len(toDelete) > maxEntries {
		result = append(result, fmt.Sprintf("... and %d more", len(toDelete)-maxEntries))
	}

	return result
}
