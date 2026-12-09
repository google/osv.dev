package models

import "testing"

func TestCVEIDValidate(t *testing.T) {
	tests := []struct {
		name    string
		id      CVEID
		wantErr bool
	}{
		{name: "valid 4-digit", id: "CVE-2024-1234"},
		{name: "valid 7-digit", id: "CVE-2026-1234567"},
		{name: "empty", id: "", wantErr: true},
		{name: "dotdot", id: "..", wantErr: true},
		{name: "traversal", id: "../osv-output-overrides/CVE-2026-1234", wantErr: true},
		{name: "backslash", id: `CVE-2026-1234\x`, wantErr: true},
		{name: "non-cve id", id: "GHSA-xxxx-yyyy-zzzz", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.id.Validate()
			if (err != nil) != tc.wantErr {
				t.Errorf("CVEID(%q).Validate() error = %v, wantErr %v", tc.id, err, tc.wantErr)
			}
		})
	}
}
