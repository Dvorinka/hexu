// Package policy evaluates persisted scan evidence against an organisation
// policy and returns a deterministic pass/warn/fail verdict.
package policy

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/deps"
)

// OrgPolicy is the central organisation policy (persisted in org_policies).
type OrgPolicy struct {
	OrgID               string         `json:"org_id,omitempty"`
	Revision            int            `json:"revision"`
	AllowedLicenses     []string       `json:"allowed_licenses"`
	DeniedLicenses      []string       `json:"denied_licenses"`
	WarnUnknownLicenses bool           `json:"warn_unknown_licenses"`
	BlockMalicious      bool           `json:"block_malicious"`
	WarnUnpinnedActions bool           `json:"warn_unpinned_actions"`
	WarnFloatingImages  bool           `json:"warn_floating_images"`
	WarnEOLRuntimes     bool           `json:"warn_eol_runtimes"`
	BlockEOLRuntimes    bool           `json:"block_eol_runtimes"`
	SLADays             map[string]int `json:"sla_days"`
	FailOnSeverity      string         `json:"fail_on_severity"`
	UpdatedBy           *string        `json:"updated_by,omitempty"`
	UpdatedAt           *time.Time     `json:"updated_at,omitempty"`
}

// Default returns the permissive default policy at revision 1.
func Default() OrgPolicy {
	return OrgPolicy{
		Revision: 1, AllowedLicenses: []string{}, DeniedLicenses: []string{},
		BlockMalicious: true, SLADays: map[string]int{}, FailOnSeverity: "",
	}
}

// Normalize cleans license lists and sla thresholds for storage.
func (p OrgPolicy) Normalize() OrgPolicy {
	p.AllowedLicenses = normalizeLicenses(p.AllowedLicenses)
	p.DeniedLicenses = normalizeLicenses(p.DeniedLicenses)
	if p.SLADays == nil {
		p.SLADays = map[string]int{}
	} else {
		clean := map[string]int{}
		for k, v := range p.SLADays {
			key := strings.ToLower(strings.TrimSpace(k))
			if key == "moderate" {
				key = "medium"
			}
			if v >= 0 && (key == "kev" || key == "critical" || key == "high" || key == "medium" || key == "low") {
				clean[key] = v
			}
		}
		p.SLADays = clean
	}
	p.FailOnSeverity = strings.ToLower(strings.TrimSpace(p.FailOnSeverity))
	if p.Revision < 1 {
		p.Revision = 1
	}
	return p
}

func normalizeLicenses(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, l := range in {
		n := deps.NormalizeSPDXLicense(strings.TrimSpace(l))
		if n == "" {
			n = strings.TrimSpace(l)
		}
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Package is evaluated evidence for one package. License may be the raw
// declared license; normalization happens inside Evaluate.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl"`
	License   string `json:"license,omitempty"`
}

// Finding is evaluated evidence for one persisted finding.
type Finding struct {
	VulnerabilityID string `json:"vulnerability_id"`
	Severity        string `json:"severity"`
	PackagePURL     string `json:"package_purl"`
	PackageName     string `json:"package_name"`
	KEVExploited    bool   `json:"kev_exploited"`
	Published       string `json:"published,omitempty"`
}

// Violation is one deterministic policy finding.
type Violation struct {
	Kind     string `json:"kind"`
	Level    string `json:"level"` // violation | warning
	Subject  string `json:"subject"`
	Detail   string `json:"detail"`
	Package  string `json:"package,omitempty"`
	PURL     string `json:"purl,omitempty"`
	Severity string `json:"severity,omitempty"`
	VulnID   string `json:"vulnerability_id,omitempty"`
}

// Result is the verdict plus violations/warnings.
type Result struct {
	Verdict        string      `json:"verdict"`
	PolicyRevision int         `json:"policy_revision"`
	Violations     []Violation `json:"violations"`
	ViolationCount int         `json:"violation_count"`
	WarningCount   int         `json:"warning_count"`
	EvaluatedAt    time.Time   `json:"evaluated_at"`
}

func severityRank(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM", "MODERATE":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func isPinnedAction(purl string) bool {
	p := strings.ToLower(purl)
	if !strings.HasPrefix(p, "pkg:githubactions/") {
		return true
	}
	// Pinned forms: @<40-hex-sha> or @v<semver-ish> tag. Floating: @main, @v4 (major only is still a moving tag?)
	// Policy here: a full SHA or a full semver tag (vX.Y.Z / X.Y.Z) counts as pinned.
	at := strings.LastIndex(p, "@")
	if at < 0 {
		return false
	}
	ref := p[at+1:]
	if len(ref) == 40 && isHex(ref) {
		return true
	}
	// strip leading v
	r := strings.TrimPrefix(ref, "v")
	parts := strings.Split(r, ".")
	if len(parts) >= 3 {
		allNum := true
		for _, part := range parts {
			// allow trailing suffixes like -alpine
			num := part
			if idx := strings.IndexAny(num, "-+"); idx >= 0 {
				num = num[:idx]
			}
			if num == "" {
				allNum = false
				break
			}
			for _, ch := range num {
				if ch < '0' || ch > '9' {
					allNum = false
				}
			}
		}
		if allNum {
			return true
		}
	}
	return false
}

func isHex(s string) bool {
	for _, r := range s {
		isDigit := r >= '0' && r <= '9'
		isLowerHex := r >= 'a' && r <= 'f'
		if !isDigit && !isLowerHex {
			return false
		}
	}
	return len(s) > 0
}

func isFloatingImage(purl string) bool {
	p := strings.ToLower(purl)
	if !strings.HasPrefix(p, "pkg:oci/") && !strings.HasPrefix(p, "pkg:docker/") {
		return false
	}
	// digest pinned: @sha256:...
	if strings.Contains(p, "@sha256:") {
		return false
	}
	// explicit non-latest tag: @1.27 or :1.27 (purl version syntax uses @)
	at := strings.LastIndex(p, "@")
	if at < 0 {
		return true // untagged
	}
	tag := p[at+1:]
	// strip qualifiers
	if idx := strings.Index(tag, "?"); idx >= 0 {
		tag = tag[:idx]
	}
	if tag == "" || tag == "latest" {
		return true
	}
	return false
}

// SignalRef is one supply-chain signal relevant to policy evaluation.
type SignalRef struct {
	Kind        string `json:"signal_kind"`
	Title       string `json:"title"`
	PackageName string `json:"package_name"`
	PURL        string `json:"package_purl"`
	Severity    string `json:"severity"`
	IsEOL       bool   `json:"is_eol"`
}

// Evaluate checks packages and findings against policy deterministically.
// now is used for SLA age computation; pass time.Now().UTC() in production.
func Evaluate(p OrgPolicy, pkgs []Package, findings []Finding, now time.Time) Result {
	return EvaluateWithSignals(p, pkgs, findings, nil, now)
}

// EvaluateWithSignals additionally emits eol.runtime verdicts for EOL runtime
// signals when the policy opts in (warn) or blocks (violation).
func EvaluateWithSignals(p OrgPolicy, pkgs []Package, findings []Finding, signals []SignalRef, now time.Time) Result {
	p = p.Normalize()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	allowed := map[string]bool{}
	for _, l := range p.AllowedLicenses {
		allowed[l] = true
	}
	denied := map[string]bool{}
	for _, l := range p.DeniedLicenses {
		denied[l] = true
	}
	var violations []Violation
	add := func(level, kind, subject, detail, pkg, purl, sev, vuln string) {
		violations = append(violations, Violation{Kind: kind, Level: level, Subject: subject, Detail: detail, Package: pkg, PURL: purl, Severity: sev, VulnID: vuln})
	}

	for _, pkg := range pkgs {
		subject := pkg.PURL
		if subject == "" {
			subject = pkg.Name
		}
		// Licenses
		lic := deps.NormalizeSPDXLicense(pkg.License)
		if pkg.License != "" && lic != "" {
			if denied[lic] {
				add("violation", "denied_license", lic, fmt.Sprintf("license %s is denied by organisation policy", lic), pkg.Name, pkg.PURL, "", "")
			} else if len(p.AllowedLicenses) > 0 && !allowed[lic] {
				add("violation", "license_not_allowed", lic, fmt.Sprintf("license %s is not in the allowed list", lic), pkg.Name, pkg.PURL, "", "")
			}
		} else if p.WarnUnknownLicenses {
			// Only warn when license is missing or unparseable. Packages in
			// scan evidence often have no license field; callers that supply
			// licenses (dependency graph) get the warning. To avoid noise for
			// packages with no declared license at all when the caller did
			// not intend it, still emit warning — policy opt-in.
			// But skip githubactions/oci synthetic packages.
			lower := strings.ToLower(pkg.PURL)
			if !strings.HasPrefix(lower, "pkg:githubactions/") {
				add("warning", "unknown_license", pkg.Name, "package license is unknown or unreported", pkg.Name, pkg.PURL, "", "")
			}
		}
		_ = subject
		// Unpinned actions
		if p.WarnUnpinnedActions && strings.HasPrefix(strings.ToLower(pkg.PURL), "pkg:githubactions/") && !isPinnedAction(pkg.PURL) {
			add("warning", "unpinned_action", pkg.Name, "GitHub Action is not pinned to a full commit SHA or semver tag", pkg.Name, pkg.PURL, "", "")
		}
		if p.WarnFloatingImages && isFloatingImage(pkg.PURL) {
			add("warning", "floating_image", pkg.Name, "container image uses a floating or missing tag/digest", pkg.Name, pkg.PURL, "", "")
		}
	}

	failRank := severityRank(p.FailOnSeverity)
	for _, f := range findings {
		sev := strings.ToUpper(strings.TrimSpace(f.Severity))
		if sev == "MODERATE" {
			sev = "MEDIUM"
		}
		isMalicious := strings.HasPrefix(strings.ToUpper(f.VulnerabilityID), "MAL-") || strings.EqualFold(f.Severity, "malicious_package")
		if isMalicious {
			level := "warning"
			kind := "malicious_package"
			if p.BlockMalicious {
				level = "violation"
			}
			add(level, kind, f.VulnerabilityID, "malicious package advisory", f.PackageName, f.PackagePURL, sev, f.VulnerabilityID)
			continue
		}
		// fail_on_severity
		if failRank > 0 && severityRank(sev) >= failRank && severityRank(sev) > 0 {
			add("violation", "severity_threshold", f.VulnerabilityID, fmt.Sprintf("finding severity %s meets fail_on_severity %s", sev, strings.ToLower(p.FailOnSeverity)), f.PackageName, f.PackagePURL, sev, f.VulnerabilityID)
		}
		// SLA age
		if f.Published != "" {
			pub, err := time.Parse(time.RFC3339, f.Published)
			if err != nil {
				pub, err = time.Parse("2006-01-02", strings.TrimSpace(f.Published))
			}
			if err == nil {
				ageDays := int(now.Sub(pub).Hours() / 24)
				key := ""
				if f.KEVExploited {
					key = "kev"
				} else {
					key = strings.ToLower(sev)
				}
				if sla, ok := p.SLADays[key]; ok && ageDays > sla {
					// KEV/over-SLA is a violation only if fail threshold also? Spec: SLA/severity fail verdicts.
					// Treat SLA breach as violation when sla configured for that bucket.
					add("violation", "sla_breach", f.VulnerabilityID, fmt.Sprintf("finding age %dd exceeds SLA %dd for %s", ageDays, sla, key), f.PackageName, f.PackagePURL, sev, f.VulnerabilityID)
				}
			}
		} else if f.KEVExploited {
			if sla, ok := p.SLADays["kev"]; ok && sla >= 0 {
				// Without a published date we cannot prove age; do not fabricate.
				_ = sla
			}
		}
	}

	for _, sig := range signals {
		if sig.Kind != "eol_runtime" || !sig.IsEOL {
			continue
		}
		level := ""
		switch {
		case p.BlockEOLRuntimes:
			level = "violation"
		case p.WarnEOLRuntimes:
			level = "warning"
		}
		if level == "" {
			continue
		}
		detail := sig.Title
		if detail == "" {
			detail = "runtime is past end-of-life"
		}
		add(level, "eol.runtime", sig.PackageName, detail, sig.PackageName, sig.PURL, strings.ToUpper(sig.Severity), "")
	}

	sort.SliceStable(violations, func(i, j int) bool {
		if violations[i].Level != violations[j].Level {
			return violations[i].Level == "violation"
		}
		if violations[i].Kind != violations[j].Kind {
			return violations[i].Kind < violations[j].Kind
		}
		if violations[i].Subject != violations[j].Subject {
			return violations[i].Subject < violations[j].Subject
		}
		return violations[i].PURL < violations[j].PURL
	})
	res := Result{PolicyRevision: p.Revision, Violations: violations, EvaluatedAt: now.UTC()}
	for _, v := range violations {
		if v.Level == "violation" {
			res.ViolationCount++
		} else {
			res.WarningCount++
		}
	}
	if res.Violations == nil {
		res.Violations = []Violation{}
	}
	switch {
	case res.ViolationCount > 0:
		res.Verdict = "fail"
	case res.WarningCount > 0:
		res.Verdict = "warn"
	default:
		res.Verdict = "pass"
	}
	return res
}
