package intel

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	gocvss40 "github.com/pandatix/go-cvss/40"
)

// SeverityPolicy holds organization-tunable exploitation thresholds, severity
// escalation floors, and additive bounded scoring weights (0..100).
type SeverityPolicy struct {
	EPSSHighThreshold          float64 `json:"epss_high_threshold"`
	EPSSElevatedThreshold      float64 `json:"epss_elevated_threshold"`
	KEVMinSeverity             string  `json:"kev_min_severity"`
	EPSSHighMinSeverity        string  `json:"epss_high_min_severity"`
	EPSSElevatedMinSeverity    string  `json:"epss_elevated_min_severity"`
	BaseWeightCritical         int     `json:"base_weight_critical"`
	BaseWeightHigh             int     `json:"base_weight_high"`
	BaseWeightMedium           int     `json:"base_weight_medium"`
	BaseWeightLow              int     `json:"base_weight_low"`
	BaseWeightUnknown          int     `json:"base_weight_unknown"`
	KEVBonus                   int     `json:"kev_bonus"`
	EPSSMaxBonus               int     `json:"epss_max_bonus"`
	AdvisoryCorroborationBonus int     `json:"advisory_corroboration_bonus"`
}

// DefaultSeverityPolicy returns HEXU's baseline evidence-weighted policy.
func DefaultSeverityPolicy() SeverityPolicy {
	return SeverityPolicy{
		EPSSHighThreshold:          0.5,
		EPSSElevatedThreshold:      0.1,
		KEVMinSeverity:             "CRITICAL",
		EPSSHighMinSeverity:        "HIGH",
		EPSSElevatedMinSeverity:    "MEDIUM",
		BaseWeightCritical:         60,
		BaseWeightHigh:             45,
		BaseWeightMedium:           25,
		BaseWeightLow:              10,
		BaseWeightUnknown:          15,
		KEVBonus:                   35,
		EPSSMaxBonus:               25,
		AdvisoryCorroborationBonus: 5,
	}
}

var severityRanks = map[string]int{
	"UNKNOWN":  0,
	"LOW":      1,
	"MEDIUM":   2,
	"HIGH":     3,
	"CRITICAL": 4,
}

func validMinSeverity(value string) (string, bool) {
	trimmed := strings.ToUpper(strings.TrimSpace(value))
	switch trimmed {
	case "", "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return trimmed, true
	default:
		return "", false
	}
}

// NormalizeAndValidate checks threshold ordering, float validity, severity floors,
// and weight bounds fail-closed, returning canonicalized severity floor casing.
func (p SeverityPolicy) NormalizeAndValidate() (SeverityPolicy, error) {
	if math.IsNaN(p.EPSSHighThreshold) || math.IsInf(p.EPSSHighThreshold, 0) ||
		math.IsNaN(p.EPSSElevatedThreshold) || math.IsInf(p.EPSSElevatedThreshold, 0) {
		return SeverityPolicy{}, fmt.Errorf("EPSS thresholds must be finite numbers")
	}
	if p.EPSSHighThreshold <= 0 || p.EPSSHighThreshold > 1 {
		return SeverityPolicy{}, fmt.Errorf("epss_high_threshold must be > 0 and <= 1")
	}
	if p.EPSSElevatedThreshold < 0 || p.EPSSElevatedThreshold >= 1 {
		return SeverityPolicy{}, fmt.Errorf("epss_elevated_threshold must be >= 0 and < 1")
	}
	if p.EPSSElevatedThreshold >= p.EPSSHighThreshold {
		return SeverityPolicy{}, fmt.Errorf("epss_elevated_threshold must be strictly less than epss_high_threshold")
	}

	var ok bool
	if p.KEVMinSeverity, ok = validMinSeverity(p.KEVMinSeverity); !ok {
		return SeverityPolicy{}, fmt.Errorf("kev_min_severity must be empty, CRITICAL, HIGH, MEDIUM, or LOW")
	}
	if p.EPSSHighMinSeverity, ok = validMinSeverity(p.EPSSHighMinSeverity); !ok {
		return SeverityPolicy{}, fmt.Errorf("epss_high_min_severity must be empty, CRITICAL, HIGH, MEDIUM, or LOW")
	}
	if p.EPSSElevatedMinSeverity, ok = validMinSeverity(p.EPSSElevatedMinSeverity); !ok {
		return SeverityPolicy{}, fmt.Errorf("epss_elevated_min_severity must be empty, CRITICAL, HIGH, MEDIUM, or LOW")
	}

	for _, pair := range []struct {
		name string
		val  int
		max  int
	}{
		{"base_weight_critical", p.BaseWeightCritical, 100},
		{"base_weight_high", p.BaseWeightHigh, 100},
		{"base_weight_medium", p.BaseWeightMedium, 100},
		{"base_weight_low", p.BaseWeightLow, 100},
		{"base_weight_unknown", p.BaseWeightUnknown, 100},
		{"kev_bonus", p.KEVBonus, 100},
		{"epss_max_bonus", p.EPSSMaxBonus, 100},
		{"advisory_corroboration_bonus", p.AdvisoryCorroborationBonus, 50},
	} {
		if pair.val < 0 || pair.val > pair.max {
			return SeverityPolicy{}, fmt.Errorf("%s must be between 0 and %d", pair.name, pair.max)
		}
	}
	return p, nil
}

// Validate checks severity policy validity without altering receiver.
func (p SeverityPolicy) Validate() error {
	_, err := p.NormalizeAndValidate()
	return err
}

// MatchEvaluationInput carries deterministic finding + mirror evidence for scoring.
type MatchEvaluationInput struct {
	Severity     string
	KEVExploited bool
	MaxEPSS      *float64
	SourceKeys   []string
}

// ScoreFactor explains one additive contribution to PriorityScore.
type ScoreFactor struct {
	Factor string `json:"factor"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

// MatchEvaluation captures policy-driven exploitation tier, escalated severity,
// bounded 0..100 score, and itemized explanation.
type MatchEvaluation struct {
	ExploitationLikelihood string        `json:"exploitation_likelihood"`
	EffectiveSeverity      string        `json:"effective_severity"`
	PriorityScore          int           `json:"priority_score"`
	ScoreBreakdown         []ScoreFactor `json:"score_breakdown"`
	PriorityExplanation    []string      `json:"priority_explanation"`
}

// NormalizeSeverity canonicalizes scanner severity strings and numeric CVSS strings
// into CRITICAL, HIGH, MEDIUM, LOW, or UNKNOWN.
func NormalizeSeverity(raw string) string {
	trimmed := strings.ToUpper(strings.TrimSpace(raw))
	switch trimmed {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return trimmed
	case "MODERATE":
		return "MEDIUM"
	case "", "UNKNOWN", "NONE", "INFO", "INFORMATIONAL":
		return "UNKNOWN"
	}
	if score, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(score) && !math.IsInf(score, 0) {
		switch {
		case score >= 9.0:
			return "CRITICAL"
		case score >= 7.0:
			return "HIGH"
		case score >= 4.0:
			return "MEDIUM"
		case score > 0:
			return "LOW"
		}
	}
	return "UNKNOWN"
}

// SeverityRank returns monotonic severity ordering: UNKNOWN(0) < LOW(1) < MEDIUM(2) < HIGH(3) < CRITICAL(4).
func SeverityRank(raw string) int {
	switch NormalizeSeverity(raw) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

// SeverityFromCVSSScore maps a numeric CVSS base score into CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN.
func SeverityFromCVSSScore(score float64) string {
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return "UNKNOWN"
	}
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

// CVSSV3BaseScore calculates a CVSS v3.0/v3.1 base score from a vector string.
func CVSSV3BaseScore(vector string) (float64, bool) {
	parts := strings.Split(strings.ToUpper(strings.TrimSpace(vector)), "/")
	if len(parts) < 9 || (parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1") {
		return 0, false
	}
	metrics := make(map[string]string, len(parts)-1)
	for _, p := range parts[1:] {
		k, val, ok := strings.Cut(p, ":")
		if ok {
			metrics[k] = val
		}
	}
	avWeights := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	acWeights := map[string]float64{"L": 0.77, "H": 0.44}
	uiWeights := map[string]float64{"N": 0.85, "R": 0.62}
	ciaWeights := map[string]float64{"N": 0.0, "L": 0.22, "H": 0.56}

	scope := metrics["S"]
	if scope != "U" && scope != "C" {
		return 0, false
	}
	var pr float64
	if scope == "U" {
		pr = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[metrics["PR"]]
	} else {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}[metrics["PR"]]
	}
	av, okAV := avWeights[metrics["AV"]]
	ac, okAC := acWeights[metrics["AC"]]
	ui, okUI := uiWeights[metrics["UI"]]
	c, okC := ciaWeights[metrics["C"]]
	i, okI := ciaWeights[metrics["I"]]
	a, okA := ciaWeights[metrics["A"]]
	if !okAV || !okAC || pr == 0 || !okUI || !okC || !okI || !okA {
		return 0, false
	}
	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0.0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	var raw float64
	if scope == "U" {
		raw = math.Min(impact+exploitability, 10.0)
	} else {
		raw = math.Min(1.08*(impact+exploitability), 10.0)
	}
	intInput := int(math.Round(raw * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0, true
	}
	return float64(intInput/10000+1) / 10.0, true
}

// CVSSV4Score calculates a CVSS v4.0 score with FIRST's macrovector method,
// using the same scorer as osv-scanner. Threat and environmental metrics in
// the vector are applied, so the result may be a CVSS-BT or CVSS-BTE score.
func CVSSV4Score(vector string) (float64, bool) {
	parsed, err := gocvss40.ParseVector(strings.TrimSpace(vector))
	if err != nil {
		return 0, false
	}
	return parsed.Score(), true
}

// ApproximateCVSSVectorSeverity infers severity from CVSS v2/v3/v4 vector strings when exact base scoring is unavailable.
func ApproximateCVSSVectorSeverity(vec string) string {
	upper := strings.ToUpper(strings.TrimSpace(vec))
	if strings.HasPrefix(upper, "CVSS:4.") {
		highImpact := (strings.Contains(upper, "/VC:H") || strings.Contains(upper, "/SC:H")) &&
			(strings.Contains(upper, "/VI:H") || strings.Contains(upper, "/SI:H")) &&
			(strings.Contains(upper, "/VA:H") || strings.Contains(upper, "/SA:H"))
		networkHigh := strings.Contains(upper, "/AV:N") && strings.Contains(upper, "/AT:N") && strings.Contains(upper, "/PR:N")
		if highImpact && networkHigh {
			return "CRITICAL"
		}
		if strings.Contains(upper, "/VC:H") || strings.Contains(upper, "/VI:H") || strings.Contains(upper, "/VA:H") ||
			strings.Contains(upper, "/SC:H") || strings.Contains(upper, "/SI:H") || strings.Contains(upper, "/SA:H") {
			return "HIGH"
		}
		if strings.Contains(upper, "/VC:L") || strings.Contains(upper, "/VI:L") || strings.Contains(upper, "/VA:L") ||
			strings.Contains(upper, "/SC:L") || strings.Contains(upper, "/SI:L") || strings.Contains(upper, "/SA:L") {
			return "MEDIUM"
		}
		return "LOW"
	}
	highImpact := strings.Contains(upper, "/C:H") && strings.Contains(upper, "/I:H") && strings.Contains(upper, "/A:H")
	networkHigh := strings.Contains(upper, "AV:N") && strings.Contains(upper, "/PR:N")
	if highImpact && networkHigh {
		return "CRITICAL"
	}
	if strings.Contains(upper, "/C:H") || strings.Contains(upper, "/I:H") || strings.Contains(upper, "/A:H") {
		return "HIGH"
	}
	return "MEDIUM"
}

// SeverityFromCVSSVector resolves a numeric score string or CVSS vector into normalized severity.
func SeverityFromCVSSVector(scoreOrVector string) string {
	trimmed := strings.TrimSpace(scoreOrVector)
	if trimmed == "" {
		return "UNKNOWN"
	}
	if sev := NormalizeSeverity(trimmed); sev != "UNKNOWN" {
		return sev
	}
	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "CVSS:3.") {
		if score, ok := CVSSV3BaseScore(trimmed); ok {
			return SeverityFromCVSSScore(score)
		}
	}
	if strings.HasPrefix(upper, "CVSS:4.") {
		if score, ok := CVSSV4Score(trimmed); ok {
			return SeverityFromCVSSScore(score)
		}
	}
	if strings.HasPrefix(upper, "CVSS:") {
		return ApproximateCVSSVectorSeverity(trimmed)
	}
	return "UNKNOWN"
}

// EvaluateMatch deterministically scores one finding under the active org SeverityPolicy.
// EffectiveSeverity increases monotonically per escalation floors and never downgrades scanner severity.
func EvaluateMatch(policy SeverityPolicy, input MatchEvaluationInput) MatchEvaluation {
	if normalized, err := policy.NormalizeAndValidate(); err == nil {
		policy = normalized
	} else {
		policy = DefaultSeverityPolicy()
	}

	baseSeverity := NormalizeSeverity(input.Severity)
	effectiveSeverity := baseSeverity
	var likelihood string
	var explanation []string

	if input.KEVExploited {
		likelihood = "observed_exploitation"
		explanation = append(explanation, "CISA KEV records observed exploitation for this CVE; scanner evidence ties the CVE to the latest scan of this repository.")
		effectiveSeverity = maxSeverity(effectiveSeverity, policy.KEVMinSeverity)
	} else if input.MaxEPSS != nil {
		epss := clampUnit(*input.MaxEPSS)
		switch {
		case epss >= policy.EPSSHighThreshold:
			likelihood = "high_probability"
			explanation = append(explanation, fmt.Sprintf("FIRST EPSS score %.3f meets or exceeds the configured high threshold %.3f.", epss, policy.EPSSHighThreshold))
			effectiveSeverity = maxSeverity(effectiveSeverity, policy.EPSSHighMinSeverity)
		case epss >= policy.EPSSElevatedThreshold:
			likelihood = "elevated_probability"
			explanation = append(explanation, fmt.Sprintf("FIRST EPSS score %.3f meets or exceeds the configured elevated threshold %.3f.", epss, policy.EPSSElevatedThreshold))
			effectiveSeverity = maxSeverity(effectiveSeverity, policy.EPSSElevatedMinSeverity)
		default:
			likelihood = "low_modeled_probability"
			explanation = append(explanation, fmt.Sprintf("FIRST EPSS score %.3f is below configured elevated threshold %.3f; EPSS is a probability signal, not proof of safety.", epss, policy.EPSSElevatedThreshold))
		}
	} else if len(input.SourceKeys) > 0 {
		likelihood = "advisory_corroborated"
		explanation = append(explanation, fmt.Sprintf("Corroborated by synchronized local advisory mirrors (%s); no KEV exploitation or EPSS probability signal is present yet.", strings.Join(input.SourceKeys, ", ")))
	} else {
		likelihood = "unscored"
		explanation = append(explanation, "No KEV or EPSS signal exists for this exact CVE in the synchronized local mirrors.")
	}

	if effectiveSeverity != baseSeverity {
		explanation = append(explanation, fmt.Sprintf("Effective severity escalated from scanner %s to %s per policy floor.", baseSeverity, effectiveSeverity))
	}

	breakdown := make([]ScoreFactor, 0, 4)
	total := 0

	basePoints := baseWeight(policy, baseSeverity)
	breakdown = append(breakdown, ScoreFactor{
		Factor: "base_severity",
		Points: basePoints,
		Detail: fmt.Sprintf("Scanner severity %s", baseSeverity),
	})
	total += basePoints

	if input.KEVExploited && policy.KEVBonus > 0 {
		breakdown = append(breakdown, ScoreFactor{
			Factor: "kev_exploited",
			Points: policy.KEVBonus,
			Detail: "Listed in CISA KEV catalog",
		})
		total += policy.KEVBonus
	}

	if input.MaxEPSS != nil && policy.EPSSMaxBonus > 0 {
		epss := clampUnit(*input.MaxEPSS)
		epssPoints := int(math.Round(epss * float64(policy.EPSSMaxBonus)))
		if epssPoints > policy.EPSSMaxBonus {
			epssPoints = policy.EPSSMaxBonus
		}
		if epssPoints > 0 {
			breakdown = append(breakdown, ScoreFactor{
				Factor: "epss_probability",
				Points: epssPoints,
				Detail: fmt.Sprintf("EPSS %.3f scaled by max bonus %d", epss, policy.EPSSMaxBonus),
			})
			total += epssPoints
		}
	}

	advisoryKeys := advisorySourceKeys(input.SourceKeys)
	if len(advisoryKeys) > 0 && policy.AdvisoryCorroborationBonus > 0 {
		breakdown = append(breakdown, ScoreFactor{
			Factor: "advisory_corroborated",
			Points: policy.AdvisoryCorroborationBonus,
			Detail: fmt.Sprintf("Corroborated by %s", strings.Join(advisoryKeys, ", ")),
		})
		total += policy.AdvisoryCorroborationBonus
	}

	if total > 100 {
		total = 100
	}
	if total < 0 {
		total = 0
	}

	return MatchEvaluation{
		ExploitationLikelihood: likelihood,
		EffectiveSeverity:      effectiveSeverity,
		PriorityScore:          total,
		ScoreBreakdown:         breakdown,
		PriorityExplanation:    explanation,
	}
}

func maxSeverity(current, floor string) string {
	if floor == "" {
		return current
	}
	if severityRanks[floor] > severityRanks[current] {
		return floor
	}
	return current
}

func baseWeight(policy SeverityPolicy, normalizedSeverity string) int {
	switch normalizedSeverity {
	case "CRITICAL":
		return policy.BaseWeightCritical
	case "HIGH":
		return policy.BaseWeightHigh
	case "MEDIUM":
		return policy.BaseWeightMedium
	case "LOW":
		return policy.BaseWeightLow
	default:
		return policy.BaseWeightUnknown
	}
}

func advisorySourceKeys(keys []string) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if k != "" && k != KEVKey && k != EPSSKey {
			out = append(out, k)
		}
	}
	return out
}

func clampUnit(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
