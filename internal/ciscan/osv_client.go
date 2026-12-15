package ciscan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dvorinka/hexu/internal/intel"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

const (
	// DefaultOSVBaseURL is the public Open Source Vulnerabilities API endpoint.
	DefaultOSVBaseURL     = "https://api.osv.dev"
	osvBatchSize          = 500
	maxOSVResponseBytes   = 16 << 20
	osvFetchWorkers       = 8
	osvDefaultHTTPTimeout = 20 * time.Second
	maxOSVPagesPerQuery   = 50
	maxOSVDetailBytes     = 4 << 20
	osvDetailCacheTTL     = time.Hour
	osvDetailCacheMax     = 512
)

// osvQueryKey identifies one upstream query: packages equal up to source path
// share a single OSV query.
func osvQueryKey(p Package) string {
	if purl := strings.TrimSpace(p.PURL); purl != "" {
		return purl + "|" + strings.TrimSpace(p.Version)
	}
	return strings.ToLower(strings.TrimSpace(p.Ecosystem)) + "|" + strings.TrimSpace(p.Name) + "|" + strings.TrimSpace(p.Version)
}

type osvBatchRequest struct {
	Queries []osvBatchQuery `json:"queries"`
}

type osvBatchQuery struct {
	Package   osvPackageRef `json:"package"`
	PageToken string        `json:"page_token,omitempty"`
}

type osvPackageRef struct {
	PURL string `json:"purl"`
}

type osvBatchResponse struct {
	Results []osvBatchResult `json:"results"`
}

type osvBatchResult struct {
	Vulns         []osvVulnRecord `json:"vulns"`
	NextPageToken string          `json:"next_page_token,omitempty"`
}

type osvVulnRecord struct {
	ID        string   `json:"id"`
	Withdrawn string   `json:"withdrawn,omitempty"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Aliases   []string `json:"aliases"`
	Severity  []struct {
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
		Versions []string `json:"versions"`
		Ranges   []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
				Limit        string `json:"limit"`
			} `json:"events"`
		} `json:"ranges"`
		DatabaseSpecific struct {
			Severity      string   `json:"severity"`
			Informational string   `json:"informational"`
			Categories    []string `json:"categories"`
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

	// Deduplicate identical upstream queries (a monorepo may carry the same
	// lodash@4.17.21 in twenty lockfiles) and fan the shared result back out
	// to every Package, so each source path still gets its own finding.
	uniquePkgs := make([]Package, 0, len(queryPkgs))
	uniqueIndex := map[string]int{}
	pkgsByUnique := make([][]Package, 0, len(queryPkgs))
	for _, p := range queryPkgs {
		key := osvQueryKey(p)
		if idx, ok := uniqueIndex[key]; ok {
			pkgsByUnique[idx] = append(pkgsByUnique[idx], p)
			continue
		}
		uniqueIndex[key] = len(uniquePkgs)
		uniquePkgs = append(uniquePkgs, p)
		pkgsByUnique = append(pkgsByUnique, []Package{p})
	}
	// Accumulated vulns per unique query, across continuation pages.
	vulnsByUnique := make([][]osvVulnRecord, len(uniquePkgs))

	for start := 0; start < len(uniquePkgs); start += osvBatchSize {
		end := start + osvBatchSize
		if end > len(uniquePkgs) {
			end = len(uniquePkgs)
		}
		// Pending continuation pages for this chunk: unique index + token.
		type pendingPage struct {
			idx   int
			token string
		}
		pending := make([]pendingPage, 0, end-start)
		for i := start; i < end; i++ {
			pending = append(pending, pendingPage{idx: i})
		}
		pageCounts := map[int]int{}
		for len(pending) > 0 {
			queries := make([]osvBatchQuery, len(pending))
			for i, pg := range pending {
				queries[i] = osvBatchQuery{Package: osvPackageRef{PURL: uniquePkgs[pg.idx].PURL}, PageToken: pg.token}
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
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxOSVResponseBytes+1))
			_ = resp.Body.Close()
			if readErr != nil {
				return nil, fmt.Errorf("read OSV querybatch response: %w", readErr)
			}
			if int64(len(body)) > maxOSVResponseBytes {
				return nil, fmt.Errorf("OSV querybatch response exceeds %d bytes", maxOSVResponseBytes)
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return nil, fmt.Errorf("OSV querybatch returned HTTP %d", resp.StatusCode)
			}

			var decoded osvBatchResponse
			if err := json.Unmarshal(body, &decoded); err != nil {
				return nil, fmt.Errorf("decode OSV querybatch: %w", err)
			}
			// Fail closed: a partial/truncated page must never read as a
			// clean (unaffected) answer for the missing queries.
			if len(decoded.Results) != len(queries) {
				return nil, fmt.Errorf("OSV querybatch returned %d results for %d queries", len(decoded.Results), len(queries))
			}
			nextPending := make([]pendingPage, 0)
			for i, res := range decoded.Results {
				idx := pending[i].idx
				vulnsByUnique[idx] = append(vulnsByUnique[idx], res.Vulns...)
				if res.NextPageToken != "" {
					pageCounts[idx]++
					if pageCounts[idx] > maxOSVPagesPerQuery {
						return nil, fmt.Errorf("OSV querybatch page token chain for %s exceeds %d pages", uniquePkgs[idx].PURL, maxOSVPagesPerQuery)
					}
					nextPending = append(nextPending, pendingPage{idx: idx, token: res.NextPageToken})
				}
			}
			pending = nextPending
		}
	}

	type pkgHit struct {
		pkg   Package
		vulns []osvVulnRecord
	}
	var hits []pkgHit
	vulnCache := map[string]osvVulnRecord{}
	missingIDs := map[string]bool{}
	for idx, vulns := range vulnsByUnique {
		if len(vulns) == 0 {
			continue
		}
		for _, p := range pkgsByUnique[idx] {
			hits = append(hits, pkgHit{pkg: p, vulns: vulns})
		}
		for _, v := range vulns {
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
		if sev, _ := osvSeverity(rec); sev != "UNKNOWN" {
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
			sev, source := osvSeverity(v)
			if sev == "UNKNOWN" {
				for _, al := range v.Aliases {
					if alRec, ok := vulnCache[al]; ok {
						if cand, _ := osvSeverity(alRec); SeverityRank(cand) > SeverityRank(sev) {
							sev, source = cand, evidence.SeverityAlias
						}
					}
				}
			}
			if sev == "UNKNOWN" {
				if est := osvCategorySeverity(v); est != "UNKNOWN" {
					sev, source = est, evidence.SeverityEstimatedCategory
				}
			}
			ranges, rangeEval := evaluateOSVAffected(v, hit.pkg)
			findings = append(findings, Finding{
				VulnerabilityID: v.ID,
				Aliases:         dedupeSortedStrings(v.Aliases),
				Summary:         summary,
				Severity:        sev,
				SeveritySource:  source,
				FixedVersions:   extractOSVFixedVersions(v, hit.pkg.Name, hit.pkg.Ecosystem),
				AffectedRanges:  ranges,
				RangeEvaluation: rangeEval,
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

// evaluateOSVAffected re-checks OSV's match independently: the record's
// affected entries for this package feed HEXU's own range evaluation, so the
// stored verdict says what HEXU verified, not what the service asserted.
func evaluateOSVAffected(v osvVulnRecord, pkg Package) ([]evidence.AffectedRange, string) {
	entries := []evidence.AffectedEntry{}
	for _, aff := range v.Affected {
		if aff.Package.Name != "" && !osvPackageNameMatches(aff.Package.Name, pkg.Name) {
			continue
		}
		if aff.Package.Ecosystem != "" && pkg.Ecosystem != "" && !osvEcosystemMatches(aff.Package.Ecosystem, pkg.Ecosystem) {
			continue
		}
		entry := evidence.AffectedEntry{Ecosystem: aff.Package.Ecosystem, Versions: aff.Versions}
		for _, r := range aff.Ranges {
			preserved := evidence.AffectedRange{Type: r.Type, Events: []evidence.RangeEvent{}}
			for _, e := range r.Events {
				preserved.Events = append(preserved.Events, evidence.RangeEvent{
					Introduced: e.Introduced, Fixed: e.Fixed, LastAffected: e.LastAffected, Limit: e.Limit,
				})
			}
			entry.Ranges = append(entry.Ranges, preserved)
		}
		entries = append(entries, entry)
	}
	return evidence.EvaluateAffected(entries, pkg.Version)
}

// FindingsFromOSVRecords converts full OSV records (raw JSON, as a local OSV
// mirror stores them) naming pkg's package into findings with the same
// severity and range evaluation the API path applies. Withdrawn records and
// records whose ranges HEXU cannot confirm against pkg.Version are skipped:
// name-only matches are not findings. Callers pass every record indexed
// under the package name so alias severity enrichment stays local.
func FindingsFromOSVRecords(rawRecords [][]byte, pkg Package) ([]Finding, error) {
	byID := make(map[string]osvVulnRecord, len(rawRecords))
	ordered := make([]osvVulnRecord, 0, len(rawRecords))
	for _, raw := range rawRecords {
		var rec osvVulnRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, fmt.Errorf("decode OSV record for %s: %w", pkg.Name, err)
		}
		if rec.ID == "" || strings.TrimSpace(rec.Withdrawn) != "" {
			continue
		}
		if _, dup := byID[rec.ID]; dup {
			continue
		}
		byID[rec.ID] = rec
		ordered = append(ordered, rec)
	}
	findings := make([]Finding, 0, len(ordered))
	for _, v := range ordered {
		ranges, rangeEval := evaluateOSVAffected(v, pkg)
		if !strings.HasPrefix(rangeEval, "confirmed_") {
			continue
		}
		summary := strings.TrimSpace(v.Summary)
		if summary == "" {
			summary = firstLineSummary(v.Details)
		}
		sev, source := osvSeverity(v)
		if sev == "UNKNOWN" {
			for _, al := range v.Aliases {
				if alRec, ok := byID[al]; ok {
					if cand, _ := osvSeverity(alRec); SeverityRank(cand) > SeverityRank(sev) {
						sev, source = cand, evidence.SeverityAlias
					}
				}
			}
		}
		if sev == "UNKNOWN" {
			if est := osvCategorySeverity(v); est != "UNKNOWN" {
				sev, source = est, evidence.SeverityEstimatedCategory
			}
		}
		findings = append(findings, Finding{
			VulnerabilityID: v.ID,
			Aliases:         dedupeSortedStrings(v.Aliases),
			Summary:         summary,
			Severity:        sev,
			SeveritySource:  source,
			FixedVersions:   extractOSVFixedVersions(v, pkg.Name, pkg.Ecosystem),
			AffectedRanges:  ranges,
			RangeEvaluation: rangeEval,
			PackagePURL:     pkg.PURL,
			PackageName:     pkg.Name,
			PackageVersion:  pkg.Version,
			Ecosystem:       pkg.Ecosystem,
			SourcePath:      pkg.SourcePath,
		})
	}
	return DeduplicateFindingsByAlias(findings), nil
}

func hasOSVDetails(v osvVulnRecord) bool {
	return v.Summary != "" || v.DatabaseSpecific.Severity != "" || len(v.Severity) > 0 || len(v.Affected) > 0
}

// osvDetailCache is a bounded endpoint-scoped cache of hydrated vulnerability
// records, so repeated lookups for the same advisory skip the detail fetch.
type osvDetailCacheEntry struct {
	rec       osvVulnRecord
	expiresAt time.Time
}

var osvDetailCache = struct {
	sync.Mutex
	entries map[string]osvDetailCacheEntry
}{entries: map[string]osvDetailCacheEntry{}}

func osvDetailCacheGet(base, id string) (osvVulnRecord, bool) {
	osvDetailCache.Lock()
	defer osvDetailCache.Unlock()
	entry, ok := osvDetailCache.entries[base+"\x00"+id]
	if !ok || time.Now().After(entry.expiresAt) {
		return osvVulnRecord{}, false
	}
	return entry.rec, true
}

func osvDetailCachePut(base, id string, rec osvVulnRecord) {
	osvDetailCache.Lock()
	defer osvDetailCache.Unlock()
	if len(osvDetailCache.entries) >= osvDetailCacheMax {
		now := time.Now()
		for k, e := range osvDetailCache.entries {
			if now.After(e.expiresAt) {
				delete(osvDetailCache.entries, k)
			}
		}
		if len(osvDetailCache.entries) >= osvDetailCacheMax {
			osvDetailCache.entries = map[string]osvDetailCacheEntry{}
		}
	}
	osvDetailCache.entries[base+"\x00"+id] = osvDetailCacheEntry{rec: rec, expiresAt: time.Now().Add(osvDetailCacheTTL)}
}

func fetchMissingOSVVulns(ctx context.Context, client *http.Client, base string, ids map[string]bool, warnings *[]string) map[string]osvVulnRecord {
	out := make(map[string]osvVulnRecord, len(ids))
	idList := make([]string, 0, len(ids))
	for id := range ids {
		if rec, ok := osvDetailCacheGet(base, id); ok {
			out[id] = rec
			continue
		}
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
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOSVDetailBytes+1))
	if err != nil {
		return osvVulnRecord{}, err
	}
	if int64(len(body)) > maxOSVDetailBytes {
		return osvVulnRecord{}, fmt.Errorf("OSV detail response exceeds %d bytes", maxOSVDetailBytes)
	}
	var rec osvVulnRecord
	if err := json.Unmarshal(body, &rec); err != nil {
		return osvVulnRecord{}, err
	}
	osvDetailCachePut(base, id, rec)
	return rec, nil
}

// osvSeverity returns the rating an OSV record publishes for itself and
// where it came from: the database's own severity, a CVSS vector, or a
// per-package rating. Informational notices rank LOW. A record with none of
// these is UNKNOWN with an empty source.
func osvSeverity(v osvVulnRecord) (string, string) {
	// OSV malicious-package reports carry no CVSS. Installing one is already a
	// compromise, so HEXU rates them critical rather than unknown.
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(v.ID)), "MAL-") {
		return "CRITICAL", evidence.SeverityMaliciousPackage
	}
	if s := NormalizeSeverity(v.DatabaseSpecific.Severity); s != "UNKNOWN" {
		return s, evidence.SeverityAdvisory
	}
	best := "UNKNOWN"
	consider := func(cand string) {
		if SeverityRank(cand) > SeverityRank(best) {
			best = cand
		}
	}
	for _, sev := range v.Severity {
		consider(intel.SeverityFromCVSSVector(sev.Score))
	}
	if best != "UNKNOWN" {
		return best, evidence.SeverityCVSS
	}
	for _, aff := range v.Affected {
		consider(NormalizeSeverity(aff.DatabaseSpecific.Severity))
		consider(NormalizeSeverity(aff.EcosystemSpecific.Severity))
	}
	if best != "UNKNOWN" {
		return best, evidence.SeverityAffected
	}
	if strings.TrimSpace(v.DatabaseSpecific.Informational) != "" {
		return "LOW", evidence.SeverityInformational
	}
	for _, aff := range v.Affected {
		if strings.TrimSpace(aff.DatabaseSpecific.Informational) != "" {
			return "LOW", evidence.SeverityInformational
		}
	}
	lowerSummary := strings.ToLower(v.Summary)
	if strings.Contains(lowerSummary, "is unmaintained") ||
		strings.Contains(lowerSummary, "no longer maintained") ||
		strings.Contains(lowerSummary, "has been discontinued") {
		return "LOW", evidence.SeverityInformational
	}
	return "UNKNOWN", ""
}

// rustsecCategorySeverity is HEXU's estimate for RustSec advisories that carry
// no CVSS score. RustSec maintainers classify every advisory into categories;
// the estimate takes the most severe class an advisory names. It never claims
// CRITICAL: that needs a scored vector.
var rustsecCategorySeverity = map[string]string{
	"code-execution":       "HIGH",
	"memory-corruption":    "HIGH",
	"privilege-escalation": "HIGH",
	"crypto-failure":       "MEDIUM",
	"denial-of-service":    "MEDIUM",
	"file-disclosure":      "MEDIUM",
	"format-injection":     "MEDIUM",
	"memory-exposure":      "MEDIUM",
	"thread-safety":        "MEDIUM",
}

// osvCategorySeverity estimates a severity from RustSec categories, or
// returns UNKNOWN when the record names none HEXU maps.
func osvCategorySeverity(v osvVulnRecord) string {
	best := "UNKNOWN"
	for _, aff := range v.Affected {
		for _, cat := range aff.DatabaseSpecific.Categories {
			if cand, ok := rustsecCategorySeverity[strings.ToLower(strings.TrimSpace(cat))]; ok && SeverityRank(cand) > SeverityRank(best) {
				best = cand
			}
		}
	}
	return best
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
			rangeEval := ""
			var rangeEvidence []evidence.AffectedRange
			bestSeverity := "UNKNOWN"
			bestSource := ""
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
				// An upstream rating beats a HEXU estimate whatever its rank.
				itEstimated := evidence.SeverityEstimated(it.SeveritySource)
				bestEstimated := evidence.SeverityEstimated(bestSource)
				switch {
				case NormalizeSeverity(it.Severity) == "UNKNOWN":
				case bestSeverity == "UNKNOWN",
					bestEstimated && !itEstimated,
					itEstimated == bestEstimated && SeverityRank(it.Severity) > SeverityRank(bestSeverity):
					bestSeverity = NormalizeSeverity(it.Severity)
					bestSource = it.SeveritySource
				}
				s := strings.TrimSpace(it.Summary)
				if strings.EqualFold(it.VulnerabilityID, primaryID) {
					if s != "" && len(s) > len(canonSummary) {
						canonSummary = s
					}
				}
				if len(s) > len(longestSummary) {
					longestSummary = s
				}
				// Alias records can disagree; keep the strongest verdict with its evidence.
				if merged := evidence.MergeRangeEvaluation(rangeEval, it.RangeEvaluation); merged != rangeEval {
					rangeEval, rangeEvidence = merged, it.AffectedRanges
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

			base := items[0]
			base.VulnerabilityID = primaryID
			base.Aliases = aliases
			base.Summary = summary
			base.Severity = bestSeverity
			base.SeveritySource = bestSource
			base.FixedVersions = fixed
			base.RangeEvaluation = rangeEval
			base.AffectedRanges = rangeEvidence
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
