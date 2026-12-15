package ciscan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/deps"
)

func deduplicateCIScanPackages(pkgs []Package) []Package {
	if len(pkgs) <= 1 {
		return pkgs
	}
	type pkgKey struct {
		purl, sourcePath string
	}
	index := make(map[pkgKey]int, len(pkgs))
	out := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		k := pkgKey{purl: p.PURL, sourcePath: p.SourcePath}
		if existingIdx, ok := index[k]; ok {
			out[existingIdx].DependencyGroups = mergeStringSet(out[existingIdx].DependencyGroups, p.DependencyGroups)
			continue
		}
		index[k] = len(out)
		p.DependencyGroups = mergeStringSet(nil, p.DependencyGroups)
		out = append(out, p)
	}
	return out
}

func deduplicateCIScanFindings(findings []Finding) []Finding {
	if len(findings) <= 1 {
		return findings
	}
	type findingKey struct {
		purl, vulnID, sourcePath string
	}
	seen := make(map[findingKey]bool, len(findings))
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		k := findingKey{purl: f.PackagePURL, vulnID: f.VulnerabilityID, sourcePath: f.SourcePath}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

func mergeStringSet(base, extra []string) []string {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(base)+len(extra))
	var merged []string
	for _, item := range base {
		if trimmed := strings.TrimSpace(item); trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			merged = append(merged, trimmed)
		}
	}
	for _, item := range extra {
		if trimmed := strings.TrimSpace(item); trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			merged = append(merged, trimmed)
		}
	}
	sort.Strings(merged)
	return merged
}

func deduplicateCIScanObservations(items []Observation) []Observation {
	if len(items) <= 1 {
		return items
	}
	type obsKey struct {
		id, sourcePath     string
		startLine, endLine int
		offset             int64
	}
	seen := make(map[obsKey]bool, len(items))
	out := make([]Observation, 0, len(items))
	for _, o := range items {
		k := obsKey{id: o.ObservationID, sourcePath: o.SourcePath, startLine: o.StartLine, endLine: o.EndLine, offset: o.MatchOffset}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, o)
	}
	return out
}

// Options configures a standalone or connected ciscan repository scan.
type Options struct {
	Root            string
	ConfigPath      string
	ConfigOverrides Config
	VEXPath         string
	BaselinePath    string
	OnlyNew         bool
	OSVURL          string
	Offline         bool
	FailOn          string
	ScanVulns       bool
	ScanSecrets     bool
	ScanMisconfig   bool
	HTTPClient      *http.Client
	Repo            string
	Provider        string
	Branch          string
	CommitSHA       string
	DashboardURL    string
	// GoVersion reports the Go toolchain a build of the module in moduleDir
	// uses, as `go env GOVERSION` prints it. Nil runs the go command.
	GoVersion func(ctx context.Context, moduleDir string, offline bool) (string, error)
	// Reachability enables static import/callgraph annotation of findings.
	// When enabled but no evidence is available findings stay "unknown".
	Reachability bool
	// GovulncheckPath optionally points at a captured `govulncheck -json`
	// artifact used for reachable/imported/unreachable classification.
	GovulncheckPath string
	// GovulncheckData optionally supplies govulncheck JSON in memory.
	GovulncheckData []byte
}

// SeveritySummary aggregates active severity counts across vulnerabilities,
// secrets, and misconfigurations.
type SeveritySummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

// ReportSummary holds deterministic counts computed from one scan execution.
type ReportSummary struct {
	ManifestsCount    int             `json:"manifests_count"`
	PackagesCount     int             `json:"packages_count"`
	VulnsTotal        int             `json:"vulns_total"`
	VulnsActive       int             `json:"vulns_active"`
	SuppressedByVEX   int             `json:"suppressed_by_vex"`
	BaselinedFindings int             `json:"baselined_findings"`
	SecretsCount      int             `json:"secrets_count"`
	MisconfigsCount   int             `json:"misconfigs_count"`
	ActiveTotal       int             `json:"active_total"`
	Severity          SeveritySummary `json:"severity"`
}

// GateResult summarizes policy pass/fail evaluation and CI process exit code.
type GateResult struct {
	FailOn        string `json:"fail_on,omitempty"`
	Passed        bool   `json:"passed"`
	BlockingCount int    `json:"blocking_count"`
	ExitCode      int    `json:"exit_code"`
}

// Report is HEXU's complete deterministic CI scan result payload.
type Report struct {
	Schema       string        `json:"schema"`
	GeneratedAt  string        `json:"generated_at"`
	Offline      bool          `json:"offline"`
	Repo         string        `json:"repo,omitempty"`
	Provider     string        `json:"provider,omitempty"`
	Branch       string        `json:"branch,omitempty"`
	CommitSHA    string        `json:"commit_sha,omitempty"`
	DashboardURL string        `json:"dashboard_url,omitempty"`
	Manifests    []string      `json:"manifests"`
	Packages     []Package     `json:"packages"`
	Findings     []Finding     `json:"findings"`
	Secrets      []Observation `json:"secrets"`
	Misconfigs   []Observation `json:"misconfigs"`
	Warnings     []string      `json:"warnings,omitempty"`
	Summary      ReportSummary `json:"summary"`
	Gate         GateResult    `json:"gate"`
}

var supportedDependencyFiles = map[string]string{
	"package.json":             "manifest",
	"package-lock.json":        "lockfile",
	"npm-shrinkwrap.json":      "lockfile",
	"pnpm-lock.yaml":           "lockfile",
	"yarn.lock":                "lockfile",
	"bun.lock":                 "lockfile",
	"gemfile.lock":             "lockfile",
	"composer.lock":            "lockfile",
	"pom.xml":                  "manifest",
	"libs.versions.toml":       "manifest",
	"build.gradle":             "manifest",
	"build.gradle.kts":         "manifest",
	"gradle.lockfile":          "lockfile",
	"go.mod":                   "manifest",
	"go.sum":                   "lockfile",
	"requirements.txt":         "manifest",
	"requirements.in":          "manifest",
	"pyproject.toml":           "manifest",
	"pipfile.lock":             "lockfile",
	"poetry.lock":              "lockfile",
	"pdm.lock":                 "lockfile",
	"uv.lock":                  "lockfile",
	"cargo.toml":               "manifest",
	"cargo.lock":               "lockfile",
	"gemfile":                  "manifest",
	"composer.json":            "manifest",
	"pubspec.yaml":             "manifest",
	"pubspec.lock":             "lockfile",
	"packages.lock.json":       "lockfile",
	"packages.config":          "manifest",
	"directory.packages.props": "manifest",
	".terraform.lock.hcl":      "terraform-lock",
}

func supportedDependencyFile(name string) (string, bool) {
	lower := strings.ToLower(name)
	if sourceType, ok := supportedDependencyFiles[lower]; ok {
		return sourceType, true
	}
	if strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt") {
		return "manifest", true
	}
	return "", false
}

// secretObservationsForFile applies the secret rules to one already-read
// file. It mirrors ScanSecrets' per-file logic so the single-pass walk in
// ScanDirectory produces identical observations; matched secret bytes never
// leave this function.
func secretObservationsForFile(rel string, raw []byte, cfg Config) []Observation {
	var obs []Observation
	rawLines := strings.Split(string(raw), "\n")
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}
	var lineOffset int64
	for i, rawLine := range rawLines {
		line := strings.TrimSuffix(rawLine, "\r")
		lineNo := i + 1
		currentOffset := lineOffset
		lineOffset += int64(len(rawLine)) + 1
		if strings.Contains(line, "hexu:ignore") {
			continue
		}
		for _, rule := range secretRules {
			if containsRule(cfg.IgnoreRules, rule.ID) {
				continue
			}
			loc := rule.Pattern.FindStringIndex(line)
			if loc == nil {
				continue
			}
			matched := line[loc[0]:loc[1]]
			if rule.MinEntropy > 0 && shannonEntropy(matched) < rule.MinEntropy {
				continue
			}
			if rule.ID == "secret-private-key" && !hasPrivateKeyMaterial(rawLines, i, loc[1]) {
				continue
			}
			if rule.ID == "secret-db-credentials" && isBenignDBExample(rel, matched) {
				continue
			}
			obs = append(obs, Observation{
				ObservationID: rule.ID,
				Kind:          "secret",
				Category:      rule.Category,
				Title:         rule.Title,
				Severity:      rule.Severity,
				SourcePath:    rel,
				StartLine:     lineNo,
				EndLine:       lineNo,
				MatchOffset:   currentOffset + int64(loc[0]),
				RedactedMatch: "[redacted]",
			})
			break
		}
	}
	return obs
}

// misconfigObservationsForFile dispatches one already-read file to the same
// misconfiguration scanners used by ScanMisconfigs.
func misconfigObservationsForFile(rel, base string, raw []byte, cfg Config) []Observation {
	lowerBase := strings.ToLower(base)
	content := string(raw)
	switch {
	case base == "Dockerfile" || strings.HasPrefix(lowerBase, "dockerfile.") || strings.HasSuffix(lowerBase, ".dockerfile"):
		return scanDockerfile(rel, content, cfg)
	case strings.HasPrefix(rel, ".github/workflows/") && (strings.HasSuffix(lowerBase, ".yml") || strings.HasSuffix(lowerBase, ".yaml")):
		return scanGitHubWorkflow(rel, content, cfg)
	case (strings.HasSuffix(lowerBase, ".yml") || strings.HasSuffix(lowerBase, ".yaml")) && isKubernetesYAML(content):
		return scanKubernetesYAML(rel, content, cfg)
	}
	return nil
}

// ScanDirectory executes HEXU's self-contained dependency, OSV vulnerability,
// redacted secret, misconfiguration, OpenVEX, and baseline analysis over opts.Root.
func ScanDirectory(ctx context.Context, opts Options) (Report, error) {
	root := strings.TrimSpace(opts.Root)
	if root == "" {
		root = "."
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return Report{}, err
	}
	info, err := os.Stat(absRoot)
	if err != nil || !info.IsDir() {
		return Report{}, fmt.Errorf("scan target %q must be an accessible directory", root)
	}

	cfg, err := LoadConfig(absRoot, opts.ConfigPath)
	if err != nil {
		return Report{}, err
	}
	if opts.FailOn != "" {
		cfg.FailOn = strings.ToLower(strings.TrimSpace(opts.FailOn))
	}
	if _, ok := ValidFailOn(cfg.FailOn); !ok {
		return Report{}, fmt.Errorf("invalid fail_on threshold %q (want critical, high, medium, or low)", cfg.FailOn)
	}
	if opts.OSVURL != "" {
		cfg.OSVURL = opts.OSVURL
	}
	if opts.Offline {
		cfg.Offline = true
	}
	if opts.VEXPath != "" {
		cfg.VEX = opts.VEXPath
	}
	if opts.BaselinePath != "" {
		cfg.Baseline = opts.BaselinePath
	}
	if opts.Repo != "" {
		cfg.Repo = opts.Repo
	}
	if len(opts.ConfigOverrides.IgnorePaths) > 0 {
		cfg.IgnorePaths = append(cfg.IgnorePaths, opts.ConfigOverrides.IgnorePaths...)
	}
	if len(opts.ConfigOverrides.IgnoreRules) > 0 {
		cfg.IgnoreRules = append(cfg.IgnoreRules, opts.ConfigOverrides.IgnoreRules...)
	}
	if len(opts.ConfigOverrides.IgnoreVulns) > 0 {
		cfg.IgnoreVulns = append(cfg.IgnoreVulns, opts.ConfigOverrides.IgnoreVulns...)
	}

	report := Report{
		Schema:       "hexu.ciscan.v1",
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339),
		Offline:      cfg.Offline,
		Repo:         cfg.Repo,
		Provider:     opts.Provider,
		Branch:       opts.Branch,
		CommitSHA:    opts.CommitSHA,
		DashboardURL: opts.DashboardURL,
		Manifests:    []string{},
		Packages:     []Package{},
		Findings:     []Finding{},
		Secrets:      []Observation{},
		Misconfigs:   []Observation{},
	}

	var manifests []string
	var warnings []string
	var pkgs []Package
	var goModules []goModule
	jsPreferredByDir := map[string]string{}
	// yarn.lock and Cargo.lock record no dependency scope; keep them and their
	// manifests so the lockfile graph can derive one after the walk.
	var depPaths []string
	graphFiles := map[string][]byte{}
	// Single-pass traversal: dependency discovery, secret scanning, and
	// misconfiguration scanning all consume the one walk below. Each file
	// is read at most once and processed by every enabled analyzer whose
	// eligibility rules it satisfies.
	var secretObs []Observation
	var misconfigObs []Observation

	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			warnings = append(warnings, walkErr.Error())
			return nil
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if isIgnoredPath(rel, cfg.IgnorePaths) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || isIgnoredPath(rel, cfg.IgnorePaths) {
			return nil
		}
		sourceType, recognized := classifyDependencyPath(rel)
		var fileSize int64 = -1
		if info, infoErr := d.Info(); infoErr == nil {
			fileSize = info.Size()
		}
		secretEligible := opts.ScanSecrets && fileSize > 0 && fileSize <= maxSecretFileBytes &&
			!skipBinaryExtensions[strings.ToLower(filepath.Ext(d.Name()))]
		misconfigEligible := opts.ScanMisconfig && fileSize > 0 && fileSize <= maxSecretFileBytes
		if !recognized && !secretEligible && !misconfigEligible {
			return nil
		}
		if recognized && strings.EqualFold(d.Name(), "go.sum") {
			if _, err := os.Stat(filepath.Join(filepath.Dir(path), "go.mod")); err == nil {
				// go.mod captures Go's authoritative MVS build selection; go.sum
				// contains unselected historical checksums that inflate OSV noise.
				// The file can still carry secrets/misconfigurations, so only
				// dependency parsing is skipped.
				recognized = false
			}
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			if recognized {
				warnings = append(warnings, fmt.Sprintf("read %s: %v", rel, err))
			}
			return nil
		}
		if secretEligible && bytes.IndexByte(raw, 0) < 0 {
			secretObs = append(secretObs, secretObservationsForFile(rel, raw, cfg)...)
		}
		if misconfigEligible && bytes.IndexByte(raw, 0) < 0 {
			misconfigObs = append(misconfigObs, misconfigObservationsForFile(rel, d.Name(), raw, cfg)...)
		}
		if !recognized {
			return nil
		}
		if strings.EqualFold(d.Name(), "package.json") {
			if pref := deps.PreferredLockfileFromPackageJSON(raw); pref != "" {
				jsPreferredByDir[deps.CleanSourceDir(rel)] = pref
			}
		}
		depPaths = append(depPaths, rel)
		if deps.IsGraphScopeInput(rel) {
			graphFiles[rel] = raw
		}
		parsed, err := deps.Parse(rel, raw)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("parse %s: %v", rel, err))
			return nil
		}
		if !parsed.Supported {
			return nil
		}
		manifests = append(manifests, rel)
		warnings = append(warnings, parsed.Warnings...)
		if strings.EqualFold(d.Name(), "go.mod") {
			goModules = append(goModules, goModule{
				rel: rel, dir: filepath.Dir(path), sourceType: sourceType, minimum: deps.GoModToolchainMinimum(raw),
			})
		}
		for _, dep := range parsed.Dependencies {
			fullName := dep.Name
			if dep.Namespace != "" {
				fullName = dep.Namespace + "/" + dep.Name
			}
			var groups []string
			if dep.Scope != "" {
				groups = []string{dep.Scope}
			}
			ecosystem := dep.Ecosystem
			if ecosystem == "" {
				ecosystem = EcosystemFromPURL(dep.PURL)
			}
			pkgs = append(pkgs, Package{
				Ecosystem:        NormalizeEcosystemName(ecosystem),
				Name:             fullName,
				Version:          dep.Version,
				PURL:             dep.PURL,
				SourcePath:       rel,
				SourceType:       sourceType,
				DependencyGroups: groups,
			})
		}
		return nil
	})
	if err != nil {
		return Report{}, err
	}
	if opts.ScanVulns && len(goModules) > 0 {
		lookup := opts.GoVersion
		if lookup == nil {
			lookup = goToolchainVersion
		}
		pkgs = append(pkgs, goStdlibPackages(ctx, lookup, cfg.Offline, goModules, &warnings)...)
	}

	if scopes := deps.GraphScopes(depPaths, graphFiles); len(scopes) > 0 {
		for i := range pkgs {
			if scope, ok := scopes[pkgs[i].SourcePath][pkgs[i].Name+"@"+pkgs[i].Version]; ok {
				pkgs[i].DependencyGroups = []string{scope}
			}
		}
	}

	sort.Strings(manifests)
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].SourcePath != pkgs[j].SourcePath {
			return pkgs[i].SourcePath < pkgs[j].SourcePath
		}
		if pkgs[i].PURL != pkgs[j].PURL {
			return pkgs[i].PURL < pkgs[j].PURL
		}
		return pkgs[i].Name < pkgs[j].Name
	})
	pkgs = deduplicateCIScanPackages(pkgs)
	pkgs = deps.FilterAuthoritativeBySourcePathWithPreferences(pkgs, func(p Package) string { return p.SourcePath }, jsPreferredByDir)
	report.Manifests = manifests
	report.Packages = pkgs

	if opts.ScanVulns {
		if cfg.Offline {
			warnings = append(warnings, "offline mode enabled: skipped live OSV vulnerability lookups")
		} else if len(pkgs) > 0 {
			vulns, err := QueryOSVBatch(ctx, opts.HTTPClient, cfg.OSVURL, pkgs, &warnings)
			if err != nil {
				return Report{}, err
			}
			report.Findings = deduplicateCIScanFindings(vulns)
		}
	}

	if opts.ScanSecrets {
		sortObservations(secretObs)
		report.Secrets = deduplicateCIScanObservations(secretObs)
	}

	if opts.ScanMisconfig {
		sortObservations(misconfigObs)
		report.Misconfigs = deduplicateCIScanObservations(misconfigObs)
	}

	// Apply ignore_vulns and OpenVEX suppressions.
	var vexRules []VEXRule
	if cfg.VEX != "" {
		vexPath := cfg.VEX
		if !filepath.IsAbs(vexPath) {
			vexPath = filepath.Join(absRoot, vexPath)
		}
		vexRules, err = LoadOpenVEX(vexPath)
		if err != nil {
			return Report{}, err
		}
	}

	var baseline BaselineSet
	if cfg.Baseline != "" {
		basePath := cfg.Baseline
		if !filepath.IsAbs(basePath) {
			basePath = filepath.Join(absRoot, basePath)
		}
		baseline, err = LoadBaseline(basePath)
		if err != nil {
			return Report{}, err
		}
	}

	if opts.Reachability || opts.GovulncheckPath != "" || len(opts.GovulncheckData) > 0 {
		govData := opts.GovulncheckData
		if opts.GovulncheckPath != "" && len(govData) == 0 {
			govPath := opts.GovulncheckPath
			if !filepath.IsAbs(govPath) {
				govPath = filepath.Join(absRoot, govPath)
			}
			loaded, loadErr := LoadGovulncheckData(govPath)
			if loadErr != nil {
				warnings = append(warnings, fmt.Sprintf("govulncheck reachability unavailable: %v", loadErr))
			} else {
				govData = loaded
			}
		}
		report.Findings = AnnotateReachability(absRoot, report.Findings, govData)
	}

	for i := range report.Findings {
		f := &report.Findings[i]
		if containsRule(cfg.IgnoreVulns, f.VulnerabilityID) {
			f.Suppressed = true
			f.SuppressedBy = "config:ignore_vulns"
			continue
		}
		for _, rule := range vexRules {
			if vexRuleMatchesFinding(rule, *f) {
				f.Suppressed = true
				f.SuppressedBy = "vex:" + rule.Status
				break
			}
		}
		if !f.Suppressed && baseline.hasFinding(*f) {
			f.Baselined = true
		}
	}

	for i := range report.Secrets {
		if report.Secrets[i].RedactedMatch != "[redacted]" {
			report.Secrets[i].RedactedMatch = "[redacted]"
		}
		if baseline.hasObservation(report.Secrets[i]) {
			report.Secrets[i].Baselined = true
		}
	}
	for i := range report.Misconfigs {
		if report.Misconfigs[i].RedactedMatch != "[redacted]" {
			report.Misconfigs[i].RedactedMatch = "[redacted]"
		}
		if baseline.hasObservation(report.Misconfigs[i]) {
			report.Misconfigs[i].Baselined = true
		}
	}

	// Filter outputs to only new items if requested via --only-new.
	if opts.OnlyNew && cfg.Baseline != "" {
		filteredFindings := report.Findings[:0]
		for _, f := range report.Findings {
			if !f.Baselined {
				filteredFindings = append(filteredFindings, f)
			}
		}
		report.Findings = filteredFindings

		filteredSecrets := report.Secrets[:0]
		for _, s := range report.Secrets {
			if !s.Baselined {
				filteredSecrets = append(filteredSecrets, s)
			}
		}
		report.Secrets = filteredSecrets

		filteredMis := report.Misconfigs[:0]
		for _, m := range report.Misconfigs {
			if !m.Baselined {
				filteredMis = append(filteredMis, m)
			}
		}
		report.Misconfigs = filteredMis
	}

	failRank, _ := ValidFailOn(cfg.FailOn)
	summary := ReportSummary{
		ManifestsCount: len(report.Manifests),
		PackagesCount:  len(report.Packages),
		VulnsTotal:     len(report.Findings),
	}
	blocking := 0
	recordBucket := func(sev string, baselined bool) {
		if baselined && opts.OnlyNew {
			return
		}
		switch NormalizeSeverity(sev) {
		case "CRITICAL":
			summary.Severity.Critical++
		case "HIGH":
			summary.Severity.High++
		case "MEDIUM":
			summary.Severity.Medium++
		case "LOW":
			summary.Severity.Low++
		default:
			summary.Severity.Unknown++
		}
		summary.ActiveTotal++
		if failRank > 0 && !baselined && SeverityRank(sev) >= failRank {
			blocking++
		}
	}

	for _, f := range report.Findings {
		if f.Suppressed {
			summary.SuppressedByVEX++
			continue
		}
		if f.Baselined {
			summary.BaselinedFindings++
			continue
		}
		summary.VulnsActive++
		recordBucket(f.Severity, false)
	}
	for _, s := range report.Secrets {
		if s.Baselined {
			summary.BaselinedFindings++
			continue
		}
		summary.SecretsCount++
		recordBucket(s.Severity, false)
	}
	for _, m := range report.Misconfigs {
		if m.Baselined {
			summary.BaselinedFindings++
			continue
		}
		summary.MisconfigsCount++
		recordBucket(m.Severity, false)
	}

	report.Warnings = dedupeSortedStrings(warnings)
	report.Summary = summary
	report.Gate = GateResult{
		FailOn:        cfg.FailOn,
		Passed:        failRank == 0 || blocking == 0,
		BlockingCount: blocking,
		ExitCode:      0,
	}
	if !report.Gate.Passed {
		report.Gate.ExitCode = 2
	}
	return report, nil
}

// RenderJSON renders the canonical HEXU CI report with indentation.
func RenderJSON(report Report) ([]byte, error) {
	return json.MarshalIndent(report, "", "  ")
}

// RenderSARIF renders a SARIF 2.1.0 report covering vulnerabilities, redacted
// secrets, and misconfigurations for GitHub Code Scanning & CI security tabs.
func RenderSARIF(report Report) ([]byte, error) {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string            `json:"id"`
		Name             string            `json:"name,omitempty"`
		ShortDescription sarifMsg          `json:"shortDescription"`
		Properties       map[string]string `json:"properties,omitempty"`
	}
	type sarifLoc struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine,omitempty"`
				EndLine   int `json:"endLine,omitempty"`
			} `json:"region,omitempty"`
		} `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID     string         `json:"ruleId"`
		Level      string         `json:"level"`
		Message    sarifMsg       `json:"message"`
		Locations  []sarifLoc     `json:"locations,omitempty"`
		Properties map[string]any `json:"properties,omitempty"`
	}

	ruleMap := map[string]sarifRule{}
	var results []sarifResult
	sarifLevel := func(sev string) string {
		switch SeverityRank(sev) {
		case 4, 3:
			return "error"
		case 2:
			return "warning"
		default:
			return "note"
		}
	}

	for _, f := range report.Findings {
		if f.Suppressed {
			continue
		}
		if _, exists := ruleMap[f.VulnerabilityID]; !exists {
			short := f.Summary
			if short == "" {
				short = f.VulnerabilityID + " in " + f.PackageName
			}
			ruleMap[f.VulnerabilityID] = sarifRule{
				ID:               f.VulnerabilityID,
				ShortDescription: sarifMsg{Text: short},
				Properties:       map[string]string{"severity": NormalizeSeverity(f.Severity), "kind": "vulnerability"},
			}
		}
		var loc sarifLoc
		loc.PhysicalLocation.ArtifactLocation.URI = f.SourcePath
		loc.PhysicalLocation.Region.StartLine = 1
		msg := fmt.Sprintf("%s %s@%s is affected by %s (%s)", f.Ecosystem, f.PackageName, f.PackageVersion, f.VulnerabilityID, NormalizeSeverity(f.Severity))
		if len(f.FixedVersions) > 0 {
			msg += "; fixed in " + strings.Join(f.FixedVersions, ", ")
		}
		props := map[string]any{"package_purl": f.PackagePURL, "severity": NormalizeSeverity(f.Severity)}
		if f.Reachability != "" {
			props["reachability"] = f.Reachability
		}
		if f.ReachabilitySource != "" {
			props["reachability_source"] = f.ReachabilitySource
		}
		results = append(results, sarifResult{
			RuleID:     f.VulnerabilityID,
			Level:      sarifLevel(f.Severity),
			Message:    sarifMsg{Text: msg},
			Locations:  []sarifLoc{loc},
			Properties: props,
		})
	}

	appendObs := func(rows []Observation) {
		for _, o := range rows {
			if _, exists := ruleMap[o.ObservationID]; !exists {
				ruleMap[o.ObservationID] = sarifRule{
					ID:               o.ObservationID,
					Name:             o.Title,
					ShortDescription: sarifMsg{Text: o.Title},
					Properties:       map[string]string{"severity": NormalizeSeverity(o.Severity), "kind": o.Kind, "category": o.Category},
				}
			}
			var loc sarifLoc
			loc.PhysicalLocation.ArtifactLocation.URI = o.SourcePath
			line := o.StartLine
			if line <= 0 {
				line = 1
			}
			endLine := o.EndLine
			if endLine < line {
				endLine = line
			}
			loc.PhysicalLocation.Region.StartLine = line
			loc.PhysicalLocation.Region.EndLine = endLine
			results = append(results, sarifResult{
				RuleID:     o.ObservationID,
				Level:      sarifLevel(o.Severity),
				Message:    sarifMsg{Text: fmt.Sprintf("%s (%s) [redacted]", o.Title, NormalizeSeverity(o.Severity))},
				Locations:  []sarifLoc{loc},
				Properties: map[string]any{"kind": o.Kind, "redacted_match": "[redacted]"},
			})
		}
	}
	appendObs(report.Secrets)
	appendObs(report.Misconfigs)

	rules := make([]sarifRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	if results == nil {
		results = []sarifResult{}
	}

	doc := map[string]any{
		"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "hexu",
						"informationUri": "https://github.com/Dvorinka/hexu",
						"version":        "0.1.0",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// RenderSBOM renders discovered repository dependencies as CycloneDX 1.5 JSON
// or SPDX 2.3 JSON without external binary requirements.
func RenderSBOM(report Report, format string) ([]byte, error) {
	seen := map[string]Package{}
	for _, p := range report.Packages {
		if p.PURL == "" {
			continue
		}
		if _, exists := seen[p.PURL]; !exists {
			seen[p.PURL] = p
		}
	}
	purls := make([]string, 0, len(seen))
	for k := range seen {
		purls = append(purls, k)
	}
	sort.Strings(purls)

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "cyclonedx", "cdx":
		components := make([]map[string]any, 0, len(purls))
		for _, k := range purls {
			p := seen[k]
			components = append(components, map[string]any{
				"type":    "library",
				"bom-ref": p.PURL,
				"name":    p.Name,
				"version": p.Version,
				"purl":    p.PURL,
				"properties": []map[string]string{
					{"name": "hexu:source_path", "value": p.SourcePath},
					{"name": "hexu:ecosystem", "value": p.Ecosystem},
				},
			})
		}
		doc := map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": "1.5",
			"version":     1,
			"metadata": map[string]any{
				"timestamp": report.GeneratedAt,
				"tools": []map[string]string{
					{"vendor": "HEXU", "name": "hexu-ci", "version": "0.1.0"},
				},
			},
			"components": components,
		}
		return json.MarshalIndent(doc, "", "  ")

	case "spdx":
		spdxPkgs := make([]map[string]any, 0, len(purls))
		for idx, k := range purls {
			p := seen[k]
			spdxPkgs = append(spdxPkgs, map[string]any{
				"name":             p.Name,
				"SPDXID":           fmt.Sprintf("SPDXRef-Package-%d", idx+1),
				"versionInfo":      p.Version,
				"downloadLocation": "NOASSERTION",
				"filesAnalyzed":    false,
				"externalRefs": []map[string]string{
					{
						"referenceCategory": "PACKAGE-MANAGER",
						"referenceType":     "purl",
						"referenceLocator":  p.PURL,
					},
				},
				"comment": "source_paths=" + p.SourcePath,
			})
		}
		doc := map[string]any{
			"spdxVersion":       "SPDX-2.3",
			"dataLicense":       "CC0-1.0",
			"SPDXID":            "SPDXRef-DOCUMENT",
			"name":              "hexu-ci-sbom",
			"documentNamespace": "https://hexu.invalid/spdx/ci",
			"creationInfo": map[string]any{
				"created":  report.GeneratedAt,
				"creators": []string{"Tool: hexu-ci-0.1.0"},
			},
			"packages": spdxPkgs,
		}
		return json.MarshalIndent(doc, "", "  ")

	default:
		return nil, fmt.Errorf("unsupported sbom format %q (want cyclonedx or spdx)", format)
	}
}

// RenderMarkdownSummary formats a clean CI pull-request or step summary report.
func RenderMarkdownSummary(report Report) string {
	var b strings.Builder
	gateLabel := "PASS"
	if !report.Gate.Passed {
		gateLabel = fmt.Sprintf("FAIL (%d blocking at %s+)", report.Gate.BlockingCount, strings.ToUpper(report.Gate.FailOn))
	}
	b.WriteString("## HEXU Security Scan — " + gateLabel + "\n\n")
	if report.Repo != "" || report.CommitSHA != "" {
		fmt.Fprintf(&b, "- **Target**: `%s`", report.Repo)
		if report.Branch != "" {
			fmt.Fprintf(&b, " (`%s`)", report.Branch)
		}
		if report.CommitSHA != "" {
			sha := report.CommitSHA
			if len(sha) > 12 {
				sha = sha[:12]
			}
			fmt.Fprintf(&b, " @ `%s`", sha)
		}
		b.WriteString("\n")
	}
	if report.DashboardURL != "" {
		fmt.Fprintf(&b, "- **Dashboard**: %s\n", report.DashboardURL)
	}
	fmt.Fprintf(&b, "- **Mode**: `%s`\n\n", map[bool]string{true: "offline", false: "osv-live"}[report.Offline])

	b.WriteString("| Metric | Count |\n|---|---:|\n")
	fmt.Fprintf(&b, "| Manifests / Lockfiles | %d |\n", report.Summary.ManifestsCount)
	fmt.Fprintf(&b, "| Discovered Packages | %d |\n", report.Summary.PackagesCount)
	fmt.Fprintf(&b, "| Active Vulnerabilities | %d |\n", report.Summary.VulnsActive)
	fmt.Fprintf(&b, "| Suppressed by VEX / Ignore | %d |\n", report.Summary.SuppressedByVEX)
	fmt.Fprintf(&b, "| Secrets (Redacted) | %d |\n", report.Summary.SecretsCount)
	fmt.Fprintf(&b, "| Misconfigurations | %d |\n", report.Summary.MisconfigsCount)
	fmt.Fprintf(&b, "| Critical / High / Medium / Low | %d / %d / %d / %d |\n\n",
		report.Summary.Severity.Critical, report.Summary.Severity.High, report.Summary.Severity.Medium, report.Summary.Severity.Low)

	if report.Summary.VulnsActive > 0 {
		b.WriteString("### Top Vulnerabilities\n\n")
		b.WriteString("| Severity | Advisory | Package | Fixed | File |\n|---|---|---|---|---|\n")
		shown := 0
		for _, f := range report.Findings {
			if f.Suppressed || f.Baselined {
				continue
			}
			fixed := "—"
			if len(f.FixedVersions) > 0 {
				fixed = strings.Join(f.FixedVersions, ", ")
			}
			fmt.Fprintf(&b, "| %s | `%s` | `%s@%s` | `%s` | `%s` |\n",
				NormalizeSeverity(f.Severity), f.VulnerabilityID, f.PackageName, f.PackageVersion, fixed, f.SourcePath)
			shown++
			if shown >= 15 {
				break
			}
		}
		b.WriteString("\n")
	}

	obsCount := len(report.Secrets) + len(report.Misconfigs)
	if obsCount > 0 {
		b.WriteString("### Observations\n\n")
		b.WriteString("| Kind | Severity | Rule | File:Line | Evidence |\n|---|---|---|---|---|\n")
		shown := 0
		for _, o := range append(append([]Observation(nil), report.Secrets...), report.Misconfigs...) {
			if o.Baselined {
				continue
			}
			fmt.Fprintf(&b, "| %s | %s | `%s` | `%s:%d` | `[redacted]` |\n",
				o.Kind, NormalizeSeverity(o.Severity), o.ObservationID, o.SourcePath, o.StartLine)
			shown++
			if shown >= 15 {
				break
			}
		}
		b.WriteString("\n")
	}

	return b.String()
}
