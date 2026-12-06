package api

import (
	"encoding/json"
	"testing"

	"github.com/dvorinka/hexu/internal/intel"
	"github.com/dvorinka/hexu/internal/store"
)

func TestExploitationAssessment(t *testing.T) {
	epssHigh := 0.72
	epssLow := 0.02
	def := intel.DefaultSeverityPolicy()
	tests := []struct {
		name  string
		match store.IntelligenceMatch
		want  string
	}{
		{
			name:  "kev takes priority over epss",
			match: store.IntelligenceMatch{KEVExploited: true, MaxEPSS: &epssHigh},
			want:  "observed_exploitation",
		},
		{
			name:  "high epss",
			match: store.IntelligenceMatch{MaxEPSS: &epssHigh},
			want:  "high_probability",
		},
		{
			name:  "low epss",
			match: store.IntelligenceMatch{MaxEPSS: &epssLow},
			want:  "low_modeled_probability",
		},
		{
			name: "advisory corroborated without kev or epss",
			match: store.IntelligenceMatch{
				Signals: json.RawMessage(`[{"source_key":"osv"},{"source_key":"ghsa"},{"source_key":"osv"}]`),
			},
			want: "advisory_corroborated",
		},
		{
			name:  "unscored without signals",
			match: store.IntelligenceMatch{},
			want:  "unscored",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateIntelligenceMatch(def, tc.match)
			if got.ExploitationLikelihood != tc.want || len(got.PriorityExplanation) == 0 || len(got.ScoreBreakdown) == 0 {
				t.Fatalf("evaluateIntelligenceMatch() = %+v, want %q", got, tc.want)
			}
		})
	}
}
