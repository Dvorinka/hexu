package ciscan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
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
		Severity string `json:"severity"`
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
			findings = append(findings, Finding{
				VulnerabilityID: v.ID,
				Aliases:         dedupeSortedStrings(v.Aliases),
				Summary:         summary,
				Severity:        osvSeverity(v),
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

func osvSeverity(v osvVulnRecord) string {
	if s := NormalizeSeverity(v.DatabaseSpecific.Severity); s != "UNKNOWN" {
		return s
	}
	for _, sev := range v.Severity {
		if score, err := strconv.ParseFloat(strings.TrimSpace(sev.Score), 64); err == nil {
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
		if strings.HasPrefix(strings.ToUpper(sev.Score), "CVSS:") {
			return approximateCVSSVectorSeverity(sev.Score)
		}
	}
	return "UNKNOWN"
}

func approximateCVSSVectorSeverity(vec string) string {
	upper := strings.ToUpper(vec)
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

func extractOSVFixedVersions(v osvVulnRecord, pkgName, eco string) []string {
	fixedMap := map[string]bool{}
	for _, aff := range v.Affected {
		if aff.Package.Name != "" && !strings.EqualFold(aff.Package.Name, pkgName) {
			continue
		}
		if aff.Package.Ecosystem != "" && eco != "" && !strings.EqualFold(aff.Package.Ecosystem, eco) {
			// Accept OSV ecosystem aliases like npm vs NPM or Go vs golang.
			normAff := strings.ToLower(aff.Package.Ecosystem)
			normEco := strings.ToLower(eco)
			if (normAff != "go" || normEco != "golang") && normAff != normEco {
				continue
			}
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

func firstLineSummary(details string) string {
	for _, line := range strings.Split(strings.TrimSpace(details), "\n") {
		clean := strings.TrimSpace(strings.TrimLeft(line, "#*- "))
		if clean != "" {
			if len(clean) > 160 {
				return clean[:160]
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
