package policy

import (
	"testing"
	"time"
)

func TestEvaluateLicenseDeny(t *testing.T) {
	p := Default()
	p.DeniedLicenses = []string{"GPL-3.0"}
	now := time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC)
	res := Evaluate(p, []Package{{Name: "copyleft", PURL: "pkg:npm/copyleft@1.0.0", License: "GPLv3"}}, nil, now)
	if res.Verdict != "fail" || res.ViolationCount != 1 {
		t.Fatalf("verdict=%s violations=%+v", res.Verdict, res.Violations)
	}
	if res.Violations[0].Kind != "denied_license" {
		t.Fatalf("kind=%s", res.Violations[0].Kind)
	}
}

func TestEvaluateMaliciousHardBlock(t *testing.T) {
	p := Default() // BlockMalicious true
	now := time.Now().UTC()
	res := Evaluate(p, nil, []Finding{{VulnerabilityID: "MAL-2026-1", Severity: "CRITICAL", PackageName: "evil", PackagePURL: "pkg:npm/evil@1"}}, now)
	if res.Verdict != "fail" {
		t.Fatalf("verdict=%s %+v", res.Verdict, res.Violations)
	}
}

func TestEvaluateUnpinnedActionWarning(t *testing.T) {
	p := Default()
	p.WarnUnpinnedActions = true
	now := time.Now().UTC()
	res := Evaluate(p, []Package{{Name: "checkout", PURL: "pkg:githubactions/actions/checkout@v4"}}, nil, now)
	if res.Verdict != "warn" || res.WarningCount != 1 {
		t.Fatalf("verdict=%s %+v", res.Verdict, res.Violations)
	}
	// Pinned by SHA passes.
	res2 := Evaluate(p, []Package{{Name: "checkout", PURL: "pkg:githubactions/actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"}}, nil, now)
	if res2.Verdict != "pass" {
		t.Fatalf("pinned verdict=%s %+v", res2.Verdict, res2.Violations)
	}
}

func TestEvaluateSLAAndSeverityFail(t *testing.T) {
	p := Default()
	p.SLADays = map[string]int{"critical": 7}
	p.FailOnSeverity = "high"
	now := time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC)
	published := now.AddDate(0, 0, -10).Format(time.RFC3339)
	res := Evaluate(p, nil, []Finding{{VulnerabilityID: "GHSA-1", Severity: "CRITICAL", Published: published}}, now)
	if res.Verdict != "fail" {
		t.Fatalf("verdict=%s %+v", res.Verdict, res.Violations)
	}
	foundSLA := false
	for _, v := range res.Violations {
		if v.Kind == "sla_breach" {
			foundSLA = true
		}
	}
	if !foundSLA {
		t.Fatalf("expected sla_breach in %+v", res.Violations)
	}
}

func TestEvaluateFloatingImageAndUnknownLicense(t *testing.T) {
	p := Default()
	p.WarnFloatingImages = true
	p.WarnUnknownLicenses = true
	now := time.Now().UTC()
	res := Evaluate(p, []Package{{Name: "nginx", PURL: "pkg:docker/library/nginx@latest"}}, nil, now)
	if res.WarningCount < 1 {
		t.Fatalf("expected warnings %+v", res.Violations)
	}
}

func TestEvaluatePass(t *testing.T) {
	p := Default()
	p.AllowedLicenses = []string{"MIT"}
	res := Evaluate(p, []Package{{Name: "ok", PURL: "pkg:npm/ok@1", License: "MIT License"}}, nil, time.Now().UTC())
	if res.Verdict != "pass" {
		t.Fatalf("%+v", res)
	}
}

func TestEvaluateEOLRuntimeSignals(t *testing.T) {
	now := time.Now().UTC()
	sigs := []SignalRef{{Kind: "eol_runtime", Title: "nodejs 18 runtime is end-of-life (EOL 2025-04-30)", PackageName: "nodejs", Severity: "high", IsEOL: true}}
	// Opted out: no verdict.
	res := EvaluateWithSignals(Default(), nil, nil, sigs, now)
	if res.Verdict != "pass" {
		t.Fatalf("opt-out verdict=%s %+v", res.Verdict, res.Violations)
	}
	p := Default()
	p.WarnEOLRuntimes = true
	res = EvaluateWithSignals(p, nil, nil, sigs, now)
	if res.Verdict != "warn" || res.WarningCount != 1 || res.Violations[0].Kind != "eol.runtime" {
		t.Fatalf("warn verdict=%s %+v", res.Verdict, res.Violations)
	}
	p.BlockEOLRuntimes = true
	res = EvaluateWithSignals(p, nil, nil, sigs, now)
	if res.Verdict != "fail" || res.ViolationCount != 1 {
		t.Fatalf("block verdict=%s %+v", res.Verdict, res.Violations)
	}
	// Approaching-EOL (IsEOL false) must not emit.
	res = EvaluateWithSignals(p, nil, nil, []SignalRef{{Kind: "eol_runtime", PackageName: "nodejs", IsEOL: false}}, now)
	if res.Verdict != "pass" {
		t.Fatalf("approaching verdict=%s %+v", res.Verdict, res.Violations)
	}
}
