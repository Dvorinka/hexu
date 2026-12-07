package ciscan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// DefaultOSVBaseURL is the public Open Source Vulnerabilities API endpoint.
	DefaultOSVBaseURL     = "https://api.osv.dev"
	osvBatchSize          = 500
	maxOSVResponseBytes   = 16 << 20
	osvFetchWorkers       = 8
	osvDefaultHTTPTimeout = 20 * time.Second
)

type osvBatchRequest struct {
	Queries []osvBatchQuery `json:"queries"`
}

type osvBatchQuery struct {
	Package osvPackageRef `json:"package"`
}

type osvPackageRef struct {
	PURL string `json:"purl"`
}

type osvBatchResponse struct {
	Results []osvBatchResult `json:"results"`
}

type osvBatchResult struct {
	Vulns []osvVulnRecord `json:"vulns"`
}

type osvVulnRecord struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity      string `json:"severity"`
		Informational string `json:"informational"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
			PURL      string `json:"purl"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
		DatabaseSpecific struct {
			Severity      string `json:"severity"`
			Informational string `json:"informational"`
		} `json:"database_specific"`
		EcosystemSpecific struct {
			Severity string `json:"severity"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

// QueryOSVBatch queries an OSV-compatible `/v1/querybatch` endpoint for all
// resolved packages carrying valid PURLs and enriches returned vulnerability IDs.
func QueryOSVBatch(ctx context.Context, client *http.Client, baseURL string, pkgs []Package, warnings *[]string) ([]Finding, error) {
	if client == nil {
		client = &http.Client{Timeout: osvDefaultHTTPTimeout}
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultOSVBaseURL
	}

	queryPkgs := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		if strings.TrimSpace(p.PURL) == "" || strings.TrimSpace(p.Version) == "" {
			continue
		}
		queryPkgs = append(queryPkgs, p)
	}
	if len(queryPkgs) == 0 {
		return []Finding{}, nil
	}

	type pkgHit struct {
		pkg   Package
		vulns []osvVulnRecord
	}
	var hits []pkgHit
	vulnCache := map[string]osvVulnRecord{}
	missingIDs := map[string]bool{}

	for start := 0; start < len(queryPkgs); start += osvBatchSize {
		end := start + osvBatchSize
		if end > len(queryPkgs) {
			end = len(queryPkgs)
		}
		chunk := queryPkgs[start:end]
		queries := make([]osvBatchQuery, len(chunk))
		for i, p := range chunk {
			queries[i] = osvBatchQuery{Package: osvPackageRef{PURL: p.PURL}}
		}
		reqBytes, err := json.Marshal(osvBatchRequest{Queries: queries})
		if err != nil {
			return nil, fmt.Errorf("encode OSV querybatch: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/querybatch", bytes.NewReader(reqBytes))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("request OSV querybatch: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxOSVResponseBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read OSV querybatch response: %w", readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("OSV querybatch returned HTTP %d", resp.StatusCode)
		}

		var decoded osvBatchResponse
		if err := json.Unmarshal(body, &decoded); err != nil {
			return nil, fmt.Errorf("decode OSV querybatch: %w", err)
		}
		for i, res := range decoded.Results {
			if i >= len(chunk) || len(res.Vulns) == 0 {
				continue
			}
			hits = append(hits, pkgHit{pkg: chunk[i], vulns: res.Vulns})
			for _, v := range res.Vulns {
				if v.ID == "" {
					continue
				}
				if hasOSVDetails(v) {
					vulnCache[v.ID] = v
				} else if _, cached := vulnCache[v.ID]; !cached {
					missingIDs[v.ID] = true
				}
			}
		}
	}

	if len(missingIDs) > 0 {
		fetched := fetchMissingOSVVulns(ctx, client, base, missingIDs, warnings)
		for id, rec := range fetched {
			vulnCache[id] = rec
		}
	}

	// Enrich any vulnerability whose primary OSV record still lacks severity by
	// fetching its GHSA/PYSEC/BIT alias records (capped to keep fan-out bounded).
	aliasMissing := map[string]bool{}
	for _, rec := range vulnCache {
		if osvSeverity(rec) != "UNKNOWN" {
			continue
		}
		for _, al := range rec.Aliases {
			upper := strings.ToUpper(strings.TrimSpace(al))
			if strings.HasPrefix(upper, "GHSA-") || strings.HasPrefix(upper, "PYSEC-") || strings.HasPrefix(upper, "BIT-") {
				if _, ok := vulnCache[al]; !ok {
					aliasMissing[al] = true
					if len(aliasMissing) >= 60 {
						break
					}
				}
			}
		}
		if len(aliasMissing) >= 60 {
			break
		}
	}
	if len(aliasMissing) > 0 {
		fetched := fetchMissingOSVVulns(ctx, client, base, aliasMissing, warnings)
		for id, rec := range fetched {
			vulnCache[id] = rec
		}
	}

	seen := map[string]bool{}
	var findings []Finding
	for _, hit := range hits {
		for _, rawV := range hit.vulns {
			if rawV.ID == "" {
				continue
			}
			v := rawV
			if full, ok := vulnCache[rawV.ID]; ok {
				v = full
			}
			key := hit.pkg.PURL + "|" + v.ID + "|" + hit.pkg.SourcePath
			if seen[key] {
				continue
			}
			seen[key] = true

			summary := strings.TrimSpace(v.Summary)
			if summary == "" {
				summary = firstLineSummary(v.Details)
			}
			sev := osvSeverity(v)
			if sev == "UNKNOWN" {
				for _, al := range v.Aliases {
					if alRec, ok := vulnCache[al]; ok {
						if cand := osvSeverity(alRec); SeverityRank(cand) > SeverityRank(sev) {
							sev = cand
						}
					}
				}
			}
			findings = append(findings, Finding{
				VulnerabilityID: v.ID,
				Aliases:         dedupeSortedStrings(v.Aliases),
				Summary:         summary,
				Severity:        sev,
				FixedVersions:   extractOSVFixedVersions(v, hit.pkg.Name, hit.pkg.Ecosystem),
				RangeEvaluation: "confirmed-osv-batch",
				PackagePURL:     hit.pkg.PURL,
				PackageName:     hit.pkg.Name,
				PackageVersion:  hit.pkg.Version,
				Ecosystem:       hit.pkg.Ecosystem,
				SourcePath:      hit.pkg.SourcePath,
			})
		}
	}

	findings = DeduplicateFindingsByAlias(findings)
	sortFindings(findings)
	return findings, nil
}

func hasOSVDetails(v osvVulnRecord) bool {
	return v.Summary != "" || v.DatabaseSpecific.Severity != "" || len(v.Severity) > 0 || len(v.Affected) > 0
}

func fetchMissingOSVVulns(ctx context.Context, client *http.Client, base string, ids map[string]bool, warnings *[]string) map[string]osvVulnRecord {
	idList := make([]string, 0, len(ids))
	for id := range ids {
		idList = append(idList, id)
	}
	sort.Strings(idList)

	ch := make(chan string, len(idList))
	for _, id := range idList {
		ch <- id
	}
	close(ch)

	workers := osvFetchWorkers
	if len(idList) < workers {
		workers = len(idList)
	}
	var mu sync.Mutex
	out := make(map[string]osvVulnRecord, len(idList))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range ch {
				rec, err := fetchSingleOSVVuln(ctx, client, base, id)
				if err != nil {
					mu.Lock()
					if warnings != nil && len(*warnings) < 25 {
						*warnings = append(*warnings, fmt.Sprintf("could not enrich OSV record %s: %v", id, err))
					}
					mu.Unlock()
					continue
				}
				mu.Lock()
				out[id] = rec
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

func fetchSingleOSVVuln(ctx context.Context, client *http.Client, base, id string) (osvVulnRecord, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/vulns/"+id, nil)
	if err != nil {
		return osvVulnRecord{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return osvVulnRecord{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return osvVulnRecord{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return osvVulnRecord{}, err
	}
	var rec osvVulnRecord
	if err := json.Unmarshal(body, &rec); err != nil {
		return osvVulnRecord{}, err
	}
	return rec, nil
}

func severityFromCVSSScore(score float64) string {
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

func osvSeverity(v osvVulnRecord) string {
	if s := NormalizeSeverity(v.DatabaseSpecific.Severity); s != "UNKNOWN" {
		return s
	}
	best := "UNKNOWN"
	consider := func(cand string) {
		if SeverityRank(cand) > SeverityRank(best) {
			best = cand
		}
	}
	for _, sev := range v.Severity {
		rawScore := strings.TrimSpace(sev.Score)
		if score, err := strconv.ParseFloat(rawScore, 64); err == nil {
			consider(severityFromCVSSScore(score))
			continue
		}
		upper := strings.ToUpper(rawScore)
		if strings.HasPrefix(upper, "CVSS:3.") {
			if score, ok := cvssV3BaseScore(rawScore); ok {
				consider(severityFromCVSSScore(score))
				continue
			}
		}
		if strings.HasPrefix(upper, "CVSS:") {
			consider(approximateCVSSVectorSeverity(rawScore))
		}
	}
	if best != "UNKNOWN" {
		return best
	}
	for _, aff := range v.Affected {
		consider(NormalizeSeverity(aff.DatabaseSpecific.Severity))
		consider(NormalizeSeverity(aff.EcosystemSpecific.Severity))
	}
	if best != "UNKNOWN" {
		return best
	}
	if strings.TrimSpace(v.DatabaseSpecific.Informational) != "" {
		return "LOW"
	}
	for _, aff := range v.Affected {
		if strings.TrimSpace(aff.DatabaseSpecific.Informational) != "" {
			return "LOW"
		}
	}
	lowerSummary := strings.ToLower(v.Summary)
	if strings.Contains(lowerSummary, "is unmaintained") ||
		strings.Contains(lowerSummary, "no longer maintained") ||
		strings.Contains(lowerSummary, "has been discontinued") {
		return "LOW"
	}
	return "UNKNOWN"
}

func cvssV3BaseScore(vector string) (float64, bool) {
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
		pr, _ = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[metrics["PR"]]
	} else {
		pr, _ = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}[metrics["PR"]]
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
	return cvssRoundUp1Decimal(raw), true
}

func cvssRoundUp1Decimal(input float64) float64 {
	intInput := int(math.Round(input * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0
	}
	return float64(intInput/10000+1) / 10.0
}

func approximateCVSSVectorSeverity(vec string) string {
	upper := strings.ToUpper(vec)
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

func osvEcosystemMatches(affEco, pkgEco string) bool {
	normAff := canonicalOSVEcosystem(affEco)
	normPkg := canonicalOSVEcosystem(pkgEco)
	return normAff == normPkg
}

func canonicalOSVEcosystem(eco string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "go", "golang":
		return "golang"
	case "crates.io", "cargo":
		return "cargo"
	case "rubygems", "gem":
		return "gem"
	case "packagist", "composer":
		return "composer"
	default:
		return strings.ToLower(strings.TrimSpace(eco))
	}
}

func osvPackageNameMatches(affName, pkgName string) bool {
	a := strings.ToLower(strings.TrimSpace(affName))
	p := strings.ToLower(strings.TrimSpace(pkgName))
	if a == p {
		return true
	}
	return strings.ReplaceAll(a, ":", "/") == strings.ReplaceAll(p, ":", "/")
}

func extractOSVFixedVersions(v osvVulnRecord, pkgName, eco string) []string {
	fixedMap := map[string]bool{}
	for _, aff := range v.Affected {
		if aff.Package.Name != "" && !osvPackageNameMatches(aff.Package.Name, pkgName) {
			continue
		}
		if aff.Package.Ecosystem != "" && eco != "" && !osvEcosystemMatches(aff.Package.Ecosystem, eco) {
			continue
		}
		for _, r := range aff.Ranges {
			for _, ev := range r.Events {
				if fv := strings.TrimSpace(ev.Fixed); fv != "" {
					fixedMap[fv] = true
				}
			}
		}
	}
	out := make([]string, 0, len(fixedMap))
	for fv := range fixedMap {
		out = append(out, fv)
	}
	sort.Strings(out)
	return out
}

// DeduplicateFindingsByAlias collapses duplicate vulnerability advisories for the
// same (PackagePURL, SourcePath) whose ID or Aliases intersect, selecting one
// canonical primary ID (GHSA > CVE > GO > RUSTSEC > PYSEC > lexicographic) and
// merging aliases, highest severity, best summary, and unioned fixed versions.
func DeduplicateFindingsByAlias(findings []Finding) []Finding {
	if len(findings) <= 1 {
		return findings
	}
	type partitionKey struct {
		purl       string
		sourcePath string
	}
	partOrder := make([]partitionKey, 0)
	byPart := make(map[partitionKey][]Finding)
	for _, f := range findings {
		pk := partitionKey{purl: f.PackagePURL, sourcePath: f.SourcePath}
		if _, ok := byPart[pk]; !ok {
			partOrder = append(partOrder, pk)
		}
		byPart[pk] = append(byPart[pk], f)
	}

	out := make([]Finding, 0, len(findings))
	for _, pk := range partOrder {
		group := byPart[pk]
		if len(group) == 1 {
			out = append(out, group[0])
			continue
		}
		parent := make([]int, len(group))
		for i := range parent {
			parent[i] = i
		}
		find := func(x int) int {
			for parent[x] != x {
				parent[x] = parent[parent[x]]
				x = parent[x]
			}
			return x
		}
		unite := func(a, b int) {
			ra, rb := find(a), find(b)
			if ra != rb {
				if ra < rb {
					parent[rb] = ra
				} else {
					parent[ra] = rb
				}
			}
		}

		idOwner := map[string]int{}
		for idx, f := range group {
			for _, rawID := range append([]string{f.VulnerabilityID}, f.Aliases...) {
				norm := strings.ToUpper(strings.TrimSpace(rawID))
				if norm == "" {
					continue
				}
				if prev, ok := idOwner[norm]; ok {
					unite(prev, idx)
				} else {
					idOwner[norm] = idx
				}
			}
		}

		compOrder := make([]int, 0, len(group))
		comps := make(map[int][]Finding)
		for idx, f := range group {
			root := find(idx)
			if _, ok := comps[root]; !ok {
				compOrder = append(compOrder, root)
			}
			comps[root] = append(comps[root], f)
		}

		for _, root := range compOrder {
			items := comps[root]
			primaryID := items[0].VulnerabilityID
			for _, it := range items[1:] {
				if betterAdvisoryID(it.VulnerabilityID, primaryID) {
					primaryID = it.VulnerabilityID
				}
			}

			canonSummary := ""
			longestSummary := ""
			canonRange := ""
			fallbackRange := ""
			bestSeverity := "UNKNOWN"
			suppressed := false
			suppressedBy := ""
			baselined := false
			aliasSet := map[string]string{}
			fixedSet := map[string]bool{}

			addAlias := func(raw string) {
				trimmed := strings.TrimSpace(raw)
				if trimmed == "" || strings.EqualFold(trimmed, primaryID) {
					return
				}
				upper := strings.ToUpper(trimmed)
				if _, exists := aliasSet[upper]; !exists {
					aliasSet[upper] = trimmed
				}
			}

			for _, it := range items {
				if SeverityRank(it.Severity) > SeverityRank(bestSeverity) {
					bestSeverity = NormalizeSeverity(it.Severity)
				} else if bestSeverity == "UNKNOWN" && it.Severity != "" {
					bestSeverity = NormalizeSeverity(it.Severity)
				}
				s := strings.TrimSpace(it.Summary)
				if strings.EqualFold(it.VulnerabilityID, primaryID) {
					if s != "" && len(s) > len(canonSummary) {
						canonSummary = s
					}
					if it.RangeEvaluation != "" && canonRange == "" {
						canonRange = it.RangeEvaluation
					}
				}
				if len(s) > len(longestSummary) {
					longestSummary = s
				}
				if it.RangeEvaluation != "" && fallbackRange == "" {
					fallbackRange = it.RangeEvaluation
				}
				addAlias(it.VulnerabilityID)
				for _, al := range it.Aliases {
					addAlias(al)
				}
				for _, fv := range it.FixedVersions {
					if trimmed := strings.TrimSpace(fv); trimmed != "" {
						fixedSet[trimmed] = true
					}
				}
				if it.Suppressed {
					suppressed = true
					if suppressedBy == "" {
						suppressedBy = it.SuppressedBy
					}
				}
				if it.Baselined {
					baselined = true
				}
			}

			aliases := make([]string, 0, len(aliasSet))
			for _, v := range aliasSet {
				aliases = append(aliases, v)
			}
			sort.Strings(aliases)

			fixed := make([]string, 0, len(fixedSet))
			for v := range fixedSet {
				fixed = append(fixed, v)
			}
			sort.Strings(fixed)

			summary := canonSummary
			if summary == "" {
				summary = longestSummary
			}
			rangeEval := canonRange
			if rangeEval == "" {
				rangeEval = fallbackRange
			}

			base := items[0]
			base.VulnerabilityID = primaryID
			base.Aliases = aliases
			base.Summary = summary
			base.Severity = bestSeverity
			base.FixedVersions = fixed
			base.RangeEvaluation = rangeEval
			base.Suppressed = suppressed
			base.SuppressedBy = suppressedBy
			base.Baselined = baselined
			out = append(out, base)
		}
	}
	return out
}

func betterAdvisoryID(a, b string) bool {
	pa, pb := advisoryIDRank(a), advisoryIDRank(b)
	if pa != pb {
		return pa > pb
	}
	return strings.ToUpper(strings.TrimSpace(a)) < strings.ToUpper(strings.TrimSpace(b))
}

func advisoryIDRank(id string) int {
	upper := strings.ToUpper(strings.TrimSpace(id))
	switch {
	case strings.HasPrefix(upper, "GHSA-"):
		return 5
	case strings.HasPrefix(upper, "CVE-"):
		return 4
	case strings.HasPrefix(upper, "GO-"):
		return 3
	case strings.HasPrefix(upper, "RUSTSEC-"):
		return 2
	case strings.HasPrefix(upper, "PYSEC-"):
		return 1
	default:
		return 0
	}
}

func firstLineSummary(details string) string {
	for _, line := range strings.Split(strings.TrimSpace(details), "\n") {
		clean := strings.ToValidUTF8(strings.TrimSpace(strings.TrimLeft(line, "#*- ")), "")
		if clean != "" {
			if len(clean) > 160 {
				end := 160
				for end > 0 && !utf8.ValidString(clean[:end]) {
					end--
				}
				return strings.TrimSpace(clean[:end])
			}
			return clean
		}
	}
	return ""
}

func dedupeSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity); ri != rj {
			return ri > rj
		}
		if findings[i].VulnerabilityID != findings[j].VulnerabilityID {
			return findings[i].VulnerabilityID < findings[j].VulnerabilityID
		}
		if findings[i].PackagePURL != findings[j].PackagePURL {
			return findings[i].PackagePURL < findings[j].PackagePURL
		}
		return findings[i].SourcePath < findings[j].SourcePath
	})
}
