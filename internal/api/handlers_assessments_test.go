package api

import "testing"

func TestFindingFingerprintStableAndDistinct(t *testing.T) {
	a := findingFingerprint("pkg:npm/left-pad@1.0.0", "GHSA-1", "package-lock.json")
	b := findingFingerprint("pkg:npm/left-pad@1.0.0", "GHSA-1", "package-lock.json")
	if a != b || len(a) != 64 {
		t.Fatalf("fingerprint is not stable sha256: %q", a)
	}
	if a == findingFingerprint("pkg:npm/left-pad@1.0.0", "GHSA-1", "nested/package-lock.json") {
		t.Fatal("fingerprint does not include source path")
	}
	if a == findingFingerprint("pkg:npm/left-pad@1.0.0", "GHSA-2", "package-lock.json") {
		t.Fatal("fingerprint does not include vulnerability id")
	}
}

func TestValidateAssessmentInput(t *testing.T) {
	tests := []struct {
		name, state, justification, want string
	}{
		{"investigation", "under_investigation", "", ""},
		{"affected", "affected", "", ""},
		{"fixed", "fixed", "", ""},
		{"not affected justified", "not_affected", "component_not_present", ""},
		{"not affected requires justification", "not_affected", "", "requires"},
		{"justification only for not affected", "affected", "component_not_present", "valid only"},
		{"bad state", "closed", "", "state"},
		{"bad justification", "not_affected", "because", "justification"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := validateAssessmentInput(tc.state, tc.justification, "", "", "")
			if tc.want == "" && got != "" {
				t.Fatalf("unexpected validation error: %s", got)
			}
			if tc.want != "" && (got == "" || !containsString(got, tc.want)) {
				t.Fatalf("expected error containing %q, got %q", tc.want, got)
			}
		})
	}
}

func containsString(value, needle string) bool {
	for i := 0; i+len(needle) <= len(value); i++ {
		if value[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
