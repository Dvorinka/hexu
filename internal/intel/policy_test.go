package intel

import (
	"math"
	"testing"
)

func TestDefaultPolicyValidation(t *testing.T) {
	def := DefaultSeverityPolicy()
	if err := def.Validate(); err != nil {
		t.Fatalf("DefaultSeverityPolicy failed validation: %v", err)
	}

	badCases := []struct {
		name   string
		mutate func(*SeverityPolicy)
	}{
		{"nan high", func(p *SeverityPolicy) { p.EPSSHighThreshold = math.NaN() }},
		{"inf elevated", func(p *SeverityPolicy) { p.EPSSElevatedThreshold = math.Inf(1) }},
		{"high zero", func(p *SeverityPolicy) { p.EPSSHighThreshold = 0 }},
		{"high gt 1", func(p *SeverityPolicy) { p.EPSSHighThreshold = 1.01 }},
		{"elevated neg", func(p *SeverityPolicy) { p.EPSSElevatedThreshold = -0.01 }},
		{"elevated eq high", func(p *SeverityPolicy) { p.EPSSElevatedThreshold = p.EPSSHighThreshold }},
		{"elevated gt high", func(p *SeverityPolicy) { p.EPSSElevatedThreshold = 0.8 }},
		{"bad kev floor", func(p *SeverityPolicy) { p.KEVMinSeverity = "EXTREME" }},
		{"negative weight", func(p *SeverityPolicy) { p.BaseWeightHigh = -1 }},
		{"weight over 100", func(p *SeverityPolicy) { p.KEVBonus = 101 }},
		{"advisory over 50", func(p *SeverityPolicy) { p.AdvisoryCorroborationBonus = 51 }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultSeverityPolicy()
			tc.mutate(&p)
			if err := p.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestEvaluateMatchScoringAndEscalation(t *testing.T) {
	def := DefaultSeverityPolicy()
	epssHigh := 0.91
	epssMid := 0.30

	// Low scanner severity with KEV + EPSS escalates to CRITICAL and clamps score at 100.
	crit := 0.99
	evMax := EvaluateMatch(def, MatchEvaluationInput{
		Severity:     "CRITICAL",
		KEVExploited: true,
		MaxEPSS:      &crit,
		SourceKeys:   []string{"cisa-kev", "first-epss", "osv", "nvd"},
	})
	if evMax.ExploitationLikelihood != "observed_exploitation" || evMax.EffectiveSeverity != "CRITICAL" || evMax.PriorityScore != 100 {
		t.Fatalf("unexpected KEV max eval: %+v", evMax)
	}

	// Medium advisory finding with KEV escalates to CRITICAL, never downgrades HIGH when floor=MEDIUM.
	evEsc := EvaluateMatch(def, MatchEvaluationInput{
		Severity:     "LOW",
		KEVExploited: true,
		MaxEPSS:      &epssHigh,
		SourceKeys:   []string{"cisa-kev"},
	})
	if evEsc.EffectiveSeverity != "CRITICAL" || evEsc.PriorityScore != 10+35+23 {
		t.Fatalf("unexpected KEV escalation eval: %+v", evEsc)
	}

	noDowngrade := DefaultSeverityPolicy()
	noDowngrade.KEVMinSeverity = "LOW"
	evNoDown := EvaluateMatch(noDowngrade, MatchEvaluationInput{
		Severity:     "HIGH",
		KEVExploited: true,
		SourceKeys:   []string{"cisa-kev"},
	})
	if evNoDown.EffectiveSeverity != "HIGH" {
		t.Fatalf("scanner HIGH must never downgrade to LOW: got %q", evNoDown.EffectiveSeverity)
	}

	// Advisory corroboration without KEV/EPSS: HIGH(45) + advisory(5) = 50 default, 60 with bonus=15.
	evAdv := EvaluateMatch(def, MatchEvaluationInput{
		Severity:   "HIGH",
		SourceKeys: []string{"ghsa", "osv"},
	})
	if evAdv.ExploitationLikelihood != "advisory_corroborated" || evAdv.EffectiveSeverity != "HIGH" || evAdv.PriorityScore != 50 {
		t.Fatalf("unexpected default advisory eval: %+v", evAdv)
	}
	tuned := def
	tuned.AdvisoryCorroborationBonus = 15
	evAdvTuned := EvaluateMatch(tuned, MatchEvaluationInput{
		Severity:   "HIGH",
		SourceKeys: []string{"ghsa", "osv"},
	})
	if evAdvTuned.PriorityScore != 60 {
		t.Fatalf("expected tuned advisory score 60, got %d", evAdvTuned.PriorityScore)
	}

	// EPSS threshold tuning shifts high vs elevated vs low probability tiers.
	evElev := EvaluateMatch(def, MatchEvaluationInput{Severity: "7.5", MaxEPSS: &epssMid, SourceKeys: []string{"first-epss"}})
	if evElev.EffectiveSeverity != "HIGH" || evElev.ExploitationLikelihood != "elevated_probability" {
		t.Fatalf("unexpected CVSS/EPSS elevated eval: %+v", evElev)
	}
	tunedHigh := def
	tunedHigh.EPSSHighThreshold = 0.25
	evPromoted := EvaluateMatch(tunedHigh, MatchEvaluationInput{Severity: "LOW", MaxEPSS: &epssMid, SourceKeys: []string{"first-epss"}})
	if evPromoted.ExploitationLikelihood != "high_probability" || evPromoted.EffectiveSeverity != "HIGH" {
		t.Fatalf("expected promoted EPSS threshold tier: %+v", evPromoted)
	}
}

func TestSeverityFromCVSSV4VectorsUsesExactScores(t *testing.T) {
	cases := []struct {
		vector string
		score  float64
		want   string
	}{
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3, "CRITICAL"},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 8.7, "HIGH"},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 6.9, "MEDIUM"},
		// The keyword approximation rated these CRITICAL, CRITICAL, HIGH and MEDIUM.
		{"CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.5, "HIGH"},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 8.1, "HIGH"},
		{"CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 4.1, "MEDIUM"},
		{"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.0, "LOW"},
	}
	for _, tc := range cases {
		score, ok := CVSSV4Score(tc.vector)
		if !ok || math.Abs(score-tc.score) > 1e-9 {
			t.Errorf("CVSSV4Score(%s) = %.1f, %t; want %.1f", tc.vector, score, ok, tc.score)
		}
		if got := SeverityFromCVSSVector(tc.vector); got != tc.want {
			t.Errorf("SeverityFromCVSSVector(%s) = %s, want %s", tc.vector, got, tc.want)
		}
	}
	if _, ok := CVSSV4Score("CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"); ok {
		t.Error("out-of-order CVSS v4 vector scored")
	}
}
