package evidence

import "testing"

func TestEvaluateSemverRangeFollowsOSVPseudocode(t *testing.T) {
	events := []RangeEvent{{Introduced: "1.0.0"}, {Fixed: "1.0.2"}, {Introduced: "3.0.0"}, {LastAffected: "3.2.5"}}
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"0.9.9", false}, {"1.0.0", true}, {"1.0.1", true}, {"1.0.2", false},
		{"2.0.0", false}, {"3.0.0", true}, {"3.2.5", true}, {"3.2.6", false},
	} {
		got, invalid := evaluateSemverRange(tc.version, events)
		if invalid || got != tc.want {
			t.Fatalf("evaluateSemverRange(%s) = %v invalid=%t, want %v", tc.version, got, invalid, tc.want)
		}
	}
	affected, invalid := evaluateSemverRange("1.3.1", []RangeEvent{{Introduced: "0"}, {Fixed: "1.3.2"}})
	if invalid || !affected {
		t.Fatalf("zero-introduced fixed range rejected: affected=%t invalid=%t", affected, invalid)
	}
	if _, invalid := evaluateSemverRange("1.0b1", []RangeEvent{{Introduced: "0"}}); !invalid {
		t.Fatal("non-semver package version was evaluated as semver")
	}
}
