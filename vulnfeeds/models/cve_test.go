package models

import "testing"

func TestCVEIDValidate(t *testing.T) {
	for _, id := range []CVEID{"CVE-2024-1234", "CVE-2026-1234567"} {
		if err := id.Validate(); err != nil {
			t.Errorf("CVEID(%q).Validate() unexpected error: %v", id, err)
		}
	}
	for _, id := range []CVEID{"", "..", "../osv-output-overrides/CVE-2026-1234", `CVE-2026-1234\x`, "GHSA-xxxx-yyyy-zzzz"} {
		if err := id.Validate(); err == nil {
			t.Errorf("CVEID(%q).Validate() expected error, got nil", id)
		}
	}
}
