package models

import (
	"errors"
	"strings"
	"testing"
)

func TestConversionMetrics_SetError(t *testing.T) {
	metrics := &ConversionMetrics{
		CVEID: "CVE-2026-0001",
		CNA:   "test",
	}

	testErr := errors.New("rate limit reached: 429 Too Many Requests")
	metrics.SetError(testErr)

	if metrics.Outcome != Error {
		t.Errorf("expected Outcome to be Error, got %v", metrics.Outcome)
	}

	found := false
	for _, note := range metrics.Notes {
		if strings.Contains(note, "Conversion error:") && strings.Contains(note, "rate limit reached: 429 Too Many Requests") {
			found = true
			break
		}
	}

	if !found {
		t.Errorf("expected error note in metrics.Notes, got notes: %v", metrics.Notes)
	}
}

func TestConversionMetrics_ErrorOutcome(t *testing.T) {
	metrics := &ConversionMetrics{
		CVEID:               "CVE-2026-5125",
		Repos:               []string{"https://github.com/org/repo"},
		ResolvedRangesCount: 2,
	}
	metrics.SetError(errors.New("429 Too Many Requests"))

	metrics.SetOutcome(Successful)
	DetermineOutcome(metrics)
	if metrics.Outcome != Error {
		t.Errorf("Outcome = %v, want Error", metrics.Outcome)
	}
	if metrics.Outcome.ShouldEmit(false) || metrics.Outcome.ShouldEmit(true) {
		t.Errorf("Error.ShouldEmit should always return false")
	}
}
