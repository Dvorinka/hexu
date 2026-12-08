// Package intel parses bounded vulnerability-intelligence feeds. Fetching and
// persistence are control-plane jobs; no intelligence data is fabricated.
package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	KEVKey               = "cisa-kev"
	EPSSKey              = "first-epss"
	OSVKey               = "osv"
	GHSAKey              = "ghsa"
	NVDKey               = "nvd"
	RustSecKey           = "rustsec"
	GoVulnDBKey          = "govulndb"
	OpenSSFMaliciousKey  = "openssf-malicious"
	PyPAKey              = "pypa"
	CommunityResearchKey = "community-research"
)

// SourceDefinition is license/provenance metadata required before a mirror exists.
type SourceDefinition struct {
	Key                  string
	Name                 string
	UpstreamURL          string
	License              string
	Attribution          string
	RedistributionClass  string
	Transformer          string
	NormalizationVersion int
}

func Definitions() []SourceDefinition {
	return []SourceDefinition{
		{
			Key: KEVKey, Name: "CISA Known Exploited Vulnerabilities",
			UpstreamURL: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
			License:     "CC0-1.0", Attribution: "Cybersecurity and Infrastructure Security Agency (CISA), Known Exploited Vulnerabilities Catalog",
			RedistributionClass: "green", Transformer: "hexu-intel-kev", NormalizationVersion: 1,
		},
		{
			Key: EPSSKey, Name: "FIRST Exploit Prediction Scoring System",
			UpstreamURL: "https://epss.cyentia.com/epss_scores-current.csv.gz",
			License:     "EPSS free access terms; attribution requested", Attribution: "FIRST.org Exploit Prediction Scoring System (EPSS)",
			RedistributionClass: "restricted_review", Transformer: "hexu-intel-epss", NormalizationVersion: 1,
		},
		{
			Key: OSVKey, Name: "OSV Vulnerability Database",
			UpstreamURL: "https://osv-vulnerabilities.storage.googleapis.com/all.zip",
			License:     "CC-BY-4.0 (per-ecosystem upstream licenses preserved per advisory)", Attribution: "Open Source Vulnerabilities (OSV.dev) contributors and upstream advisory databases",
			RedistributionClass: "attribution", Transformer: "hexu-intel-osv", NormalizationVersion: 1,
		},
		{
			Key: GHSAKey, Name: "GitHub Advisory Database (GHSA), newest 1,000 reviewed",
			UpstreamURL: "https://api.github.com/advisories?type=reviewed&per_page=100",
			License:     "CC-BY-4.0", Attribution: "GitHub Advisory Database (github.com/advisories)",
			RedistributionClass: "attribution", Transformer: "hexu-intel-ghsa", NormalizationVersion: 1,
		},
		{
			Key: NVDKey, Name: "NIST NVD, CVEs modified in the last 119 days",
			UpstreamURL: "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000",
			License:     "U.S. Government Public Domain (17 U.S.C. 105); NIST attribution notice required", Attribution: "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
			RedistributionClass: "green", Transformer: "hexu-intel-nvd", NormalizationVersion: 1,
		},
		{
			// The OSV per-ecosystem export aggregates several databases; the
			// stricter per-record license governs redistribution.
			Key: RustSecKey, Name: "OSV crates.io export (RustSec and aggregated sources)",
			UpstreamURL:         "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip",
			License:             "Per record: RustSec CC0-1.0, GHSA CC-BY-4.0, OpenSSF malicious-packages Apache-2.0",
			Attribution:         "OSV.dev crates.io export: RustSec Advisory Database (rustsec.org) and other OSV-aggregated databases",
			RedistributionClass: "attribution", Transformer: "hexu-intel-rustsec", NormalizationVersion: 1,
		},
		{
			Key: GoVulnDBKey, Name: "OSV Go export (Go vulnerability database and GHSA)",
			UpstreamURL:         "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip",
			License:             "Per record: Go vulnerability database CC-BY-4.0, GHSA CC-BY-4.0",
			Attribution:         "OSV.dev Go export: Go Vulnerability Database (pkg.go.dev/vuln, The Go Authors) and GitHub Advisory Database records",
			RedistributionClass: "attribution", Transformer: "hexu-intel-govulndb", NormalizationVersion: 1,
		},
		{
			// The default upstream is GitHub's malware advisories, not the
			// ossf/malicious-packages repository; the key stays for continuity.
			Key: OpenSSFMaliciousKey, Name: "GitHub malware advisories, newest 1,000",
			UpstreamURL: "https://api.github.com/advisories?type=malware&per_page=100",
			License:     "CC-BY-4.0", Attribution: "GitHub Advisory Database malware advisories (github.com/advisories?type=malware)",
			RedistributionClass: "attribution", Transformer: "hexu-intel-openssf-malicious", NormalizationVersion: 1,
		},
		{
			Key: PyPAKey, Name: "OSV PyPI export (PyPA, GHSA, OpenSSF malicious packages)",
			UpstreamURL:         "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
			License:             "Per record: PyPA CC-BY-4.0, GHSA CC-BY-4.0, OpenSSF malicious-packages Apache-2.0",
			Attribution:         "OSV.dev PyPI export: PyPA Advisory Database, GitHub Advisory Database, and OpenSSF Malicious Packages records",
			RedistributionClass: "attribution", Transformer: "hexu-intel-pypa", NormalizationVersion: 1,
		},
	}
}

// ResearchDefinition builds the source metadata for an opt-in customer-configured
// community or security-research feed (`HEXU_INTEL_RESEARCH_URL`).
func ResearchDefinition(upstreamURL string) SourceDefinition {
	return SourceDefinition{
		Key: CommunityResearchKey, Name: "Community & Research Evidence Feed",
		UpstreamURL:          upstreamURL,
		License:              "Customer-configured research/community feed; preserve original evidence attribution",
		Attribution:          "Original researchers and linked upstream evidence sources",
		RedistributionClass:  "restricted_review",
		Transformer:          "hexu-intel-research",
		NormalizationVersion: 1,
	}
}

func Definition(key string) (SourceDefinition, bool) {
	for _, def := range Definitions() {
		if def.Key == key {
			return def, true
		}
	}
	return SourceDefinition{}, false
}

// Item is normalized feed evidence. Raw remains per-item original evidence;
// the whole-feed digest is stored on the source row.
type Item struct {
	ExternalID         string
	Aliases            []string
	EPSSScore          *float64
	EPSSPercentile     *float64
	KEVExploited       bool
	VendorProject      string
	Product            string
	VulnerabilityName  string
	RequiredAction     string
	Notes              string
	EvidenceURL        string
	ReferenceURLs      []string
	DateAdded          *time.Time
	DueDate            *time.Time
	Raw                json.RawMessage
	RawSHA256          string
	UpstreamModifiedAt *time.Time
}

var cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

func validCVE(id string) bool { return cvePattern.MatchString(id) }

func digestJSON(value any) (json.RawMessage, string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

func parseDate(value string) *time.Time {
	if value == "" {
		return nil
	}
	parsed, err := time.Parse("2006-01-02", value)
	if err != nil {
		return nil
	}
	return &parsed
}

type kevDocument struct {
	Title           string `json:"title"`
	CatalogVersion  string `json:"catalogVersion"`
	DateReleased    string `json:"dateReleased"`
	Count           int    `json:"count"`
	Vulnerabilities []struct {
		CVEID             string   `json:"cveID"`
		VendorProject     string   `json:"vendorProject"`
		Product           string   `json:"product"`
		VulnerabilityName string   `json:"vulnerabilityName"`
		ShortDescription  string   `json:"shortDescription"`
		DateAdded         string   `json:"dateAdded"`
		DueDate           string   `json:"dueDate"`
		RequiredAction    string   `json:"requiredAction"`
		RansomwareUse     string   `json:"knownRansomwareCampaignUse"`
		Notes             string   `json:"notes"`
		CWEs              []string `json:"cwes"`
	} `json:"vulnerabilities"`
}

// ParseKEV validates and normalizes the CISA KEV catalog.
func ParseKEV(data []byte) ([]Item, string, error) {
	var doc kevDocument
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&doc); err != nil {
		return nil, "", fmt.Errorf("decode KEV catalog: %w", err)
	}
	if doc.Count != len(doc.Vulnerabilities) {
		return nil, "", fmt.Errorf("KEV count %d does not match %d entries", doc.Count, len(doc.Vulnerabilities))
	}
	items := make([]Item, 0, len(doc.Vulnerabilities))
	seen := map[string]bool{}
	for _, row := range doc.Vulnerabilities {
		if !validCVE(row.CVEID) {
			return nil, "", fmt.Errorf("KEV entry has invalid cveID %q", row.CVEID)
		}
		if seen[row.CVEID] {
			return nil, "", fmt.Errorf("KEV entry %s is duplicated", row.CVEID)
		}
		seen[row.CVEID] = true
		raw, sum, err := digestJSON(row)
		if err != nil {
			return nil, "", err
		}
		evidenceURL := "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
		refs := SanitizeReferenceURLs(evidenceURL, extractHTTPURLs(row.Notes), 8)
		items = append(items, Item{
			ExternalID: row.CVEID, KEVExploited: true,
			VendorProject: row.VendorProject, Product: row.Product, VulnerabilityName: row.VulnerabilityName,
			RequiredAction: row.RequiredAction, Notes: strings.TrimSpace(row.ShortDescription + " " + row.Notes + " " + ransomwareNote(row.RansomwareUse)),
			EvidenceURL: evidenceURL, ReferenceURLs: refs,
			DateAdded: parseDate(row.DateAdded), DueDate: parseDate(row.DueDate), Raw: raw, RawSHA256: sum,
		})
	}
	return items, doc.CatalogVersion, nil
}

func ransomwareNote(value string) string {
	if value == "" {
		return ""
	}
	return " Known ransomware campaign use: " + value + "."
}

// ParseEPSS validates and normalizes the current EPSS gzip CSV. Rows are
// streamed; malformed identity or probability values fail the whole sync rather
// than silently corrupting exploit-likelihood evidence.
func ParseEPSS(data []byte, maxRows int) ([]Item, string, error) {
	if maxRows <= 0 {
		maxRows = 1000000
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, "", fmt.Errorf("open EPSS gzip: %w", err)
	}
	defer func() { _ = zr.Close() }()
	reader := csv.NewReader(zr)
	reader.FieldsPerRecord = -1
	revision := ""
	seenHeader := false
	items := []Item{}
	seen := map[string]bool{}
	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("read EPSS csv: %w", err)
		}
		if len(record) == 0 {
			continue
		}
		if strings.HasPrefix(record[0], "#") {
			revision += strings.TrimPrefix(strings.Join(record, ","), "#") + ";"
			continue
		}
		if !seenHeader {
			if len(record) != 3 || record[0] != "cve" || record[1] != "epss" || record[2] != "percentile" {
				return nil, "", fmt.Errorf("EPSS header is %q, want cve,epss,percentile", strings.Join(record, ","))
			}
			seenHeader = true
			continue
		}
		if len(record) != 3 || len(strings.Join(record, "")) > 128 || !validCVE(record[0]) {
			return nil, "", fmt.Errorf("EPSS row %d has invalid shape or CVE", len(items)+1)
		}
		if seen[record[0]] {
			return nil, "", fmt.Errorf("EPSS row %s is duplicated", record[0])
		}
		score, err := probability(record[1])
		if err != nil {
			return nil, "", fmt.Errorf("EPSS score for %s: %w", record[0], err)
		}
		percentile, err := probability(record[2])
		if err != nil {
			return nil, "", fmt.Errorf("EPSS percentile for %s: %w", record[0], err)
		}
		seen[record[0]] = true
		raw, sum, err := digestJSON(map[string]string{"cve": record[0], "epss": record[1], "percentile": record[2]})
		if err != nil {
			return nil, "", err
		}
		items = append(items, Item{
			ExternalID: record[0], EPSSScore: &score, EPSSPercentile: &percentile,
			EvidenceURL: "https://www.first.org/epss/", ReferenceURLs: []string{},
			Raw: raw, RawSHA256: sum,
		})
		if len(items) > maxRows {
			return nil, "", fmt.Errorf("EPSS row count exceeds bound %d", maxRows)
		}
	}
	if !seenHeader || len(items) == 0 {
		return nil, "", fmt.Errorf("EPSS feed has no scored rows")
	}
	return items, strings.TrimSuffix(revision, ";"), nil
}

func probability(value string) (float64, error) {
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil || parsed < 0 || parsed > 1 {
		return 0, fmt.Errorf("invalid probability %q", value)
	}
	return parsed, nil
}

// Fetch downloads one bounded feed over HTTP(S) with an explicit timeout.
func Fetch(ctx context.Context, url string, maxBytes int64) ([]byte, string, error) {
	return FetchWithHeaders(ctx, url, maxBytes, nil)
}

var (
	intelAWSIMDSv6   = netip.MustParseAddr("fd00:ec2::254")
	intelAlibabaIMDS = netip.MustParseAddr("100.100.100.200")
)

func isBlockedIntelHost(host string) bool {
	host = strings.Trim(strings.TrimSuffix(strings.ToLower(host), "."), "[]")
	if host == "" ||
		host == "169.254.169.254" ||
		host == "fd00:ec2::254" ||
		host == "100.100.100.200" ||
		host == "metadata.google.internal" ||
		strings.HasSuffix(host, ".metadata.google.internal") ||
		host == "metadata.goog" ||
		host == "metadata" ||
		host == "instance-data" {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr == intelAWSIMDSv6 || addr == intelAlibabaIMDS {
			return true
		}
	}
	return false
}

func validateIntelRedirect(initial *url.URL) func(nextReq *http.Request, via []*http.Request) error {
	return func(nextReq *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("too many redirects fetching intelligence feed")
		}
		scheme := strings.ToLower(nextReq.URL.Scheme)
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("refusing non-http(s) redirect to %q", nextReq.URL.Redacted())
		}
		if strings.EqualFold(initial.Scheme, "https") && scheme != "https" {
			return fmt.Errorf("refusing https-to-http redirect downgrade")
		}
		if isBlockedIntelHost(nextReq.URL.Hostname()) {
			return fmt.Errorf("refusing redirect to blocked host %q", nextReq.URL.Hostname())
		}
		if !strings.EqualFold(nextReq.URL.Host, initial.Host) {
			nextReq.Header.Del("Authorization")
			nextReq.Header.Del("apiKey")
			nextReq.Header.Del("Cookie")
		}
		return nil
	}
}

// FetchWithHeaders downloads one bounded feed over HTTP(S), applying optional
// upstream request headers without exposing header values in errors.
func FetchWithHeaders(ctx context.Context, rawURL string, maxBytes int64, headers map[string]string) ([]byte, string, error) {
	if maxBytes <= 0 {
		maxBytes = 96 << 20
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Hostname() == "" || parsed.User != nil {
		return nil, "", fmt.Errorf("intelligence URL must be valid HTTP(S) without embedded credentials")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, "", fmt.Errorf("intelligence URL must use HTTP(S)")
	}
	if isBlockedIntelHost(parsed.Hostname()) {
		return nil, "", fmt.Errorf("intelligence URL host is blocked")
	}
	client := &http.Client{
		Timeout:       90 * time.Second,
		CheckRedirect: validateIntelRedirect(parsed),
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "HEXU/0.1 vulnerability-intelligence-sync")
	for k, v := range headers {
		if strings.TrimSpace(k) != "" && v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("upstream returned %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, "", err
	}
	if int64(len(data)) > maxBytes {
		return nil, "", fmt.Errorf("upstream feed exceeds %d bytes", maxBytes)
	}
	return data, resp.Header.Get("Last-Modified"), nil
}

// NVDWindow is an NVD CVE API 2.0 query paged with startIndex and normalized
// page by page.
type NVDWindow struct {
	Items        []Item
	Revision     string
	RawSHA256    string // SHA-256 over the concatenated raw page bodies
	Fetched      int    // vulnerabilities returned across pages, rejected included
	TotalResults int
	Complete     bool
}

// FetchNVDWindow pages through an NVD CVE API 2.0 query until totalResults is
// reached or maxPages is exhausted, waiting pause between requests to respect
// the NVD rate limit. Complete reports whether the whole window was mirrored.
func FetchNVDWindow(ctx context.Context, rawURL string, pageMaxBytes int64, headers map[string]string, maxPages int, pause time.Duration, maxRows int) (NVDWindow, error) {
	base, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return NVDWindow{}, fmt.Errorf("intelligence URL must be valid HTTP(S) without embedded credentials")
	}
	if maxPages <= 0 {
		maxPages = 1
	}
	start := 0
	if v := base.Query().Get("startIndex"); v != "" {
		if start, err = strconv.Atoi(v); err != nil || start < 0 {
			return NVDWindow{}, fmt.Errorf("NVD startIndex must be a non-negative integer")
		}
	}
	parser := newNVDParser(maxRows)
	digest := sha256.New()
	var out NVDWindow
	var timestamp string
	for page := 0; page < maxPages; page++ {
		if page > 0 && pause > 0 {
			timer := time.NewTimer(pause)
			select {
			case <-ctx.Done():
				timer.Stop()
				return NVDWindow{}, ctx.Err()
			case <-timer.C:
			}
		}
		pageURL := *base
		if page > 0 {
			q := pageURL.Query()
			q.Set("startIndex", strconv.Itoa(start))
			pageURL.RawQuery = q.Encode()
		}
		data, _, err := FetchWithHeaders(ctx, pageURL.String(), pageMaxBytes, headers)
		if err != nil {
			return NVDWindow{}, err
		}
		_, _ = digest.Write(data)
		doc, err := decodeNVDPage(data)
		if err != nil {
			return NVDWindow{}, err
		}
		if page == 0 {
			timestamp = doc.Timestamp
		}
		if err := parser.addPage(doc); err != nil {
			return NVDWindow{}, err
		}
		out.TotalResults = doc.TotalResults
		out.Fetched += len(doc.Vulnerabilities)
		start += len(doc.Vulnerabilities)
		if len(doc.Vulnerabilities) == 0 || start >= doc.TotalResults {
			break
		}
	}
	out.Complete = start >= out.TotalResults
	out.Items, out.Revision, err = parser.finish(timestamp)
	if err != nil {
		return NVDWindow{}, err
	}
	out.RawSHA256 = hex.EncodeToString(digest.Sum(nil))
	return out, nil
}

// FetchPaginatedGitHubAdvisories downloads up to maxPages pages from a GitHub
// REST advisories endpoint following RFC 5988 rel="next" Link headers while
// enforcing same-host SSRF guards, cumulative byte caps, and rate-limit safety.
func FetchPaginatedGitHubAdvisories(ctx context.Context, rawURL string, maxBytes int64, headers map[string]string, maxPages int) ([]byte, string, error) {
	if maxBytes <= 0 {
		maxBytes = 96 << 20
	}
	if maxPages <= 0 {
		maxPages = 10
	} else if maxPages > 20 {
		maxPages = 20
	}
	initial, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || initial.Hostname() == "" || initial.User != nil {
		return nil, "", fmt.Errorf("intelligence URL must be valid HTTP(S) without embedded credentials")
	}
	scheme := strings.ToLower(initial.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, "", fmt.Errorf("intelligence URL must use HTTP(S)")
	}
	if isBlockedIntelHost(initial.Hostname()) {
		return nil, "", fmt.Errorf("intelligence URL host is blocked")
	}

	client := &http.Client{
		Timeout:       90 * time.Second,
		CheckRedirect: validateIntelRedirect(initial),
	}

	allItems := make([]json.RawMessage, 0, 128)
	var firstLastModified string
	var totalBytes int64
	currentURL := initial.String()

	for page := 0; page < maxPages && currentURL != ""; page++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, currentURL, nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("User-Agent", "HEXU/0.1 vulnerability-intelligence-sync")
		for k, v := range headers {
			if strings.TrimSpace(k) != "" && v != "" {
				req.Header.Set(k, v)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, "", err
		}

		pageRes, readErr := readPaginatedResponse(resp, maxBytes-totalBytes)
		if (pageRes.statusCode == http.StatusForbidden || pageRes.statusCode == http.StatusTooManyRequests) && page > 0 && pageRes.rateLimitRemaining == "0" {
			break
		}
		if pageRes.statusCode != http.StatusOK {
			return nil, "", fmt.Errorf("upstream returned %d", pageRes.statusCode)
		}
		if readErr != nil {
			return nil, "", readErr
		}
		totalBytes += int64(len(pageRes.body))
		if totalBytes > maxBytes {
			return nil, "", fmt.Errorf("upstream feed exceeds %d bytes", maxBytes)
		}
		if page == 0 {
			firstLastModified = pageRes.lastModified
		}

		var pageItems []json.RawMessage
		if err := json.Unmarshal(pageRes.body, &pageItems); err != nil {
			return nil, "", fmt.Errorf("decode paginated advisory array: %w", err)
		}
		allItems = append(allItems, pageItems...)

		if pageRes.rateLimitRemaining == "0" || len(pageItems) == 0 {
			break
		}
		nextRaw, hasNext := parseLinkNext(pageRes.links)
		if !hasNext {
			break
		}
		nextParsed, err := initial.Parse(strings.TrimSpace(nextRaw))
		if err != nil || nextParsed.Hostname() == "" || nextParsed.User != nil {
			return nil, "", fmt.Errorf("invalid pagination Link target")
		}
		nextScheme := strings.ToLower(nextParsed.Scheme)
		if nextScheme != "https" && nextScheme != "http" {
			return nil, "", fmt.Errorf("pagination Link must use HTTP(S)")
		}
		if strings.EqualFold(initial.Scheme, "https") && nextScheme != "https" {
			return nil, "", fmt.Errorf("refusing https-to-http pagination downgrade")
		}
		if !strings.EqualFold(nextParsed.Host, initial.Host) {
			return nil, "", fmt.Errorf("refusing cross-host pagination Link to %q", nextParsed.Host)
		}
		if isBlockedIntelHost(nextParsed.Hostname()) {
			return nil, "", fmt.Errorf("refusing pagination Link to blocked host %q", nextParsed.Hostname())
		}
		currentURL = nextParsed.String()
	}

	merged, err := json.Marshal(allItems)
	if err != nil {
		return nil, "", fmt.Errorf("encode merged advisories: %w", err)
	}
	return merged, firstLastModified, nil
}

type paginatedPageMeta struct {
	body               []byte
	statusCode         int
	lastModified       string
	rateLimitRemaining string
	links              []string
}

func readPaginatedResponse(resp *http.Response, remainingBytes int64) (paginatedPageMeta, error) {
	defer func() { _ = resp.Body.Close() }()
	meta := paginatedPageMeta{
		statusCode:         resp.StatusCode,
		lastModified:       resp.Header.Get("Last-Modified"),
		rateLimitRemaining: strings.TrimSpace(resp.Header.Get("X-RateLimit-Remaining")),
		links:              append([]string(nil), resp.Header.Values("Link")...),
	}
	if meta.statusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return meta, nil
	}
	if remainingBytes < 0 {
		remainingBytes = 0
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, remainingBytes+1))
	if err != nil {
		return meta, err
	}
	if int64(len(data)) > remainingBytes {
		return meta, fmt.Errorf("upstream paginated feed exceeds max byte limit")
	}
	meta.body = data
	return meta, nil
}

func parseLinkNext(headerValues []string) (string, bool) {
	for _, raw := range headerValues {
		for _, segment := range strings.Split(raw, ",") {
			part := strings.TrimSpace(segment)
			if !strings.HasPrefix(part, "<") {
				continue
			}
			end := strings.IndexByte(part, '>')
			if end <= 1 {
				continue
			}
			href := strings.TrimSpace(part[1:end])
			params := part[end+1:]
			for _, p := range strings.Split(params, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(k), "rel") {
					continue
				}
				val := strings.Trim(strings.TrimSpace(v), `"'`)
				for _, token := range strings.Fields(val) {
					if strings.EqualFold(token, "next") {
						return href, true
					}
				}
			}
		}
	}
	return "", false
}
