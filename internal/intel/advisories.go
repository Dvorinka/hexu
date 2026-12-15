package intel

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	osvEntryMaxBytes = 2 << 20
	osvTotalMaxBytes = 256 << 20
)

var (
	advisoryIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$`)
	ghsaIDPattern     = regexp.MustCompile(`^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$`)
)

func normalizeAliases(self string, raw []string) ([]string, error) {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, candidate := range raw {
		alias := strings.TrimSpace(candidate)
		if alias == "" || alias == self {
			continue
		}
		if !advisoryIDPattern.MatchString(alias) {
			return nil, fmt.Errorf("advisory alias %q has invalid identifier", alias)
		}
		if !seen[alias] {
			seen[alias] = true
			out = append(out, alias)
		}
	}
	sort.Strings(out)
	return out, nil
}

func parseFlexibleTime(value string) *time.Time {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05.999",
		"2006-01-02T15:04:05",
		"2006-01-02",
	} {
		parsed, err := time.Parse(layout, trimmed)
		if err == nil {
			utc := parsed.UTC()
			return &utc
		}
	}
	return nil
}

func truncateText(value string, max int) string {
	clean := strings.ReplaceAll(strings.ToValidUTF8(value, ""), "\x00", "")
	clean = strings.Join(strings.Fields(clean), " ")
	if max <= 0 || len(clean) <= max {
		return clean
	}
	end := max
	for end > 0 && !utf8.ValidString(clean[:end]) {
		end--
	}
	return strings.TrimSpace(clean[:end])
}

func firstLine(value string) string {
	for _, line := range strings.Split(value, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func updateMaxTime(current *time.Time, candidates ...*time.Time) *time.Time {
	best := current
	for _, candidate := range candidates {
		if candidate == nil {
			continue
		}
		if best == nil || candidate.After(*best) {
			t := *candidate
			best = &t
		}
	}
	return best
}

func validZipEntryPath(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00") {
		return false
	}
	for _, seg := range strings.Split(filepath.ToSlash(name), "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

type osvAdvisory struct {
	ID        string   `json:"id"`
	Modified  string   `json:"modified"`
	Published string   `json:"published"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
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
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		DatabaseSpecific struct {
			Severity      string `json:"severity"`
			Informational string `json:"informational"`
		} `json:"database_specific"`
		EcosystemSpecific struct {
			Severity string `json:"severity"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

func extractOSVArchiveSeverity(adv osvAdvisory) string {
	best := "UNKNOWN"
	consider := func(cand string) {
		if SeverityRank(cand) > SeverityRank(best) {
			best = NormalizeSeverity(cand)
		}
	}
	consider(adv.DatabaseSpecific.Severity)
	for _, s := range adv.Severity {
		consider(SeverityFromCVSSVector(s.Score))
	}
	for _, aff := range adv.Affected {
		consider(aff.DatabaseSpecific.Severity)
		consider(aff.EcosystemSpecific.Severity)
	}
	if best != "UNKNOWN" {
		return best
	}
	if strings.TrimSpace(adv.DatabaseSpecific.Informational) != "" {
		return "LOW"
	}
	for _, aff := range adv.Affected {
		if strings.TrimSpace(aff.DatabaseSpecific.Informational) != "" {
			return "LOW"
		}
	}
	return ""
}

// NewArchiveParserForSource builds the entry-by-entry ZIP parser for a
// ZIP-backed mirror key, with the same canonical evidence URL Parse* uses.
func NewArchiveParserForSource(key string, ra io.ReaderAt, size int64, maxRows int) (*OSVArchiveParser, bool, error) {
	var label string
	var canonical func(id string) string
	switch key {
	case OSVKey:
		label, canonical = "OSV", func(id string) string {
			return "https://osv.dev/vulnerability/" + url.PathEscape(id)
		}
	case RustSecKey:
		label, canonical = "RustSec", func(id string) string {
			if strings.HasPrefix(id, "RUSTSEC-") {
				return "https://rustsec.org/advisories/" + url.PathEscape(id)
			}
			return "https://osv.dev/vulnerability/" + url.PathEscape(id)
		}
	case GoVulnDBKey:
		label, canonical = "GoVulnDB", func(id string) string {
			if strings.HasPrefix(id, "GO-") {
				return "https://pkg.go.dev/vuln/" + url.PathEscape(id)
			}
			return "https://osv.dev/vulnerability/" + url.PathEscape(id)
		}
	case PyPAKey:
		label, canonical = "PyPA", func(id string) string {
			return "https://osv.dev/vulnerability/" + url.PathEscape(id)
		}
	case OpenSSFMaliciousKey:
		label, canonical = "OpenSSF Malicious Packages", func(id string) string {
			return "https://osv.dev/vulnerability/" + url.PathEscape(id)
		}
	default:
		return nil, false, nil
	}
	parser, err := NewOSVArchiveParser(ra, size, maxRows, label, canonical)
	return parser, true, err
}

// ParseOSV validates and normalizes an OSV 1.x ZIP archive into Items.
func ParseOSV(data []byte, maxRows int) ([]Item, string, error) {
	return parseOSVArchive(data, maxRows, "OSV", func(id string) string {
		return "https://osv.dev/vulnerability/" + url.PathEscape(id)
	})
}

// OSVArchiveParser normalizes one OSV-formatted ZIP archive entry by entry
// from an io.ReaderAt (in-memory bytes or an on-disk spool), so a large
// archive is never held alongside its parsed copy.
type OSVArchiveParser struct {
	label             string
	canonicalURL      func(id string) string
	maxRows           int
	zr                *zip.Reader
	idx               int
	seen              map[string]bool
	totalUncompressed int64
	maxModified       *time.Time
	count             int
}

func NewOSVArchiveParser(ra io.ReaderAt, size int64, maxRows int, label string, canonicalURL func(id string) string) (*OSVArchiveParser, error) {
	if maxRows <= 0 {
		maxRows = 500000
	}
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return nil, fmt.Errorf("open %s zip archive: %w", label, err)
	}
	return &OSVArchiveParser{label: label, canonicalURL: canonicalURL, maxRows: maxRows, zr: zr, seen: map[string]bool{}}, nil
}

func (p *OSVArchiveParser) Revision() string {
	if p.maxModified != nil {
		return p.maxModified.Format(time.RFC3339)
	}
	return ""
}

// Next returns the next active advisory, skipping directory/non-JSON entries
// and withdrawn records. ok=false at end of archive.
func (p *OSVArchiveParser) Next() (Item, bool, error) {
	for p.idx < len(p.zr.File) {
		f := p.zr.File[p.idx]
		p.idx++
		if !validZipEntryPath(f.Name) {
			return Item{}, false, fmt.Errorf("%s archive entry %q has unsafe path", p.label, f.Name)
		}
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return Item{}, false, fmt.Errorf("open %s entry %s: %w", p.label, f.Name, err)
		}
		entryBytes, readErr := io.ReadAll(io.LimitReader(rc, osvEntryMaxBytes+1))
		closeErr := rc.Close()
		if readErr != nil {
			return Item{}, false, fmt.Errorf("read %s entry %s: %w", p.label, f.Name, readErr)
		}
		if closeErr != nil {
			return Item{}, false, fmt.Errorf("close %s entry %s: %w", p.label, f.Name, closeErr)
		}
		if int64(len(entryBytes)) > osvEntryMaxBytes {
			return Item{}, false, fmt.Errorf("%s entry %s exceeds per-entry size cap", p.label, f.Name)
		}
		p.totalUncompressed += int64(len(entryBytes))
		if p.totalUncompressed > osvTotalMaxBytes {
			return Item{}, false, fmt.Errorf("%s archive uncompressed bytes exceed cap %d", p.label, osvTotalMaxBytes)
		}
		var adv osvAdvisory
		if err := json.Unmarshal(entryBytes, &adv); err != nil {
			return Item{}, false, fmt.Errorf("decode %s advisory %s: %w", p.label, f.Name, err)
		}
		adv.ID = strings.TrimSpace(adv.ID)
		if !advisoryIDPattern.MatchString(adv.ID) {
			return Item{}, false, fmt.Errorf("%s entry %s has invalid id %q", p.label, f.Name, adv.ID)
		}
		if p.seen[adv.ID] {
			return Item{}, false, fmt.Errorf("%s advisory %s is duplicated", p.label, adv.ID)
		}
		p.seen[adv.ID] = true
		if strings.TrimSpace(adv.Withdrawn) != "" {
			continue
		}
		aliases, err := normalizeAliases(adv.ID, adv.Aliases)
		if err != nil {
			return Item{}, false, fmt.Errorf("%s advisory %s: %w", p.label, adv.ID, err)
		}
		var vendor, product string
		if len(adv.Affected) > 0 {
			vendor = truncateText(adv.Affected[0].Package.Ecosystem, 128)
			product = truncateText(adv.Affected[0].Package.Name, 256)
		}
		vulnName := truncateText(adv.Summary, 240)
		if vulnName == "" {
			vulnName = truncateText(firstLine(adv.Details), 240)
		}
		evidenceURL := ""
		if p.canonicalURL != nil {
			evidenceURL, _ = SanitizeEvidenceURL(p.canonicalURL(adv.ID))
		}
		rawRefs := make([]string, 0, len(adv.References))
		for _, ref := range adv.References {
			u := strings.TrimSpace(ref.URL)
			if u != "" {
				rawRefs = append(rawRefs, u)
			}
		}
		refs := SanitizeReferenceURLs(evidenceURL, rawRefs, 8)
		var refURL string
		if len(refs) > 0 {
			refURL = refs[0]
		} else if len(rawRefs) > 0 {
			if cleanFirst, ok := SanitizeEvidenceURL(rawRefs[0]); ok {
				refURL = cleanFirst
			}
		}
		published := parseFlexibleTime(adv.Published)
		modified := parseFlexibleTime(adv.Modified)
		p.maxModified = updateMaxTime(p.maxModified, modified)

		sev := extractOSVArchiveSeverity(adv)
		notesParts := []string{}
		if sev != "" {
			notesParts = append(notesParts, "Severity: "+strings.ToLower(sev)+".")
		}
		if adv.Summary != "" {
			notesParts = append(notesParts, adv.Summary)
		}
		if adv.Details != "" && adv.Details != adv.Summary {
			notesParts = append(notesParts, adv.Details)
		}
		if refURL != "" {
			notesParts = append(notesParts, "Reference: "+refURL)
		}
		rawCompact, rawSHA, err := digestJSON(struct {
			ID         string   `json:"id"`
			Aliases    []string `json:"aliases,omitempty"`
			Severity   string   `json:"severity,omitempty"`
			Published  string   `json:"published,omitempty"`
			Modified   string   `json:"modified,omitempty"`
			Summary    string   `json:"summary,omitempty"`
			References []string `json:"references,omitempty"`
		}{
			ID: adv.ID, Aliases: aliases, Severity: sev, Published: adv.Published, Modified: adv.Modified,
			Summary: vulnName, References: refs,
		})
		if err != nil {
			return Item{}, false, err
		}
		p.count++
		if p.count > p.maxRows {
			return Item{}, false, fmt.Errorf("%s row count exceeds bound %d", p.label, p.maxRows)
		}
		return Item{
			ExternalID:         adv.ID,
			Aliases:            aliases,
			VendorProject:      vendor,
			Product:            product,
			VulnerabilityName:  vulnName,
			Notes:              truncateText(strings.Join(notesParts, " "), 1500),
			EvidenceURL:        evidenceURL,
			ReferenceURLs:      refs,
			DateAdded:          published,
			Raw:                rawCompact,
			RawSHA256:          rawSHA,
			UpstreamModifiedAt: modified,
		}, true, nil
	}
	return Item{}, false, nil
}

func parseOSVArchive(data []byte, maxRows int, sourceLabel string, canonicalURL func(id string) string) ([]Item, string, error) {
	parser, err := NewOSVArchiveParser(bytes.NewReader(data), int64(len(data)), maxRows, sourceLabel, canonicalURL)
	if err != nil {
		return nil, "", err
	}
	items := []Item{}
	for {
		item, ok, err := parser.Next()
		if err != nil {
			return nil, "", err
		}
		if !ok {
			break
		}
		items = append(items, item)
	}
	if len(items) == 0 {
		return nil, "", fmt.Errorf("%s archive contains no active advisories", sourceLabel)
	}
	return items, parser.Revision(), nil
}

type ghsaAdvisory struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	PublishedAt string `json:"published_at"`
	UpdatedAt   string `json:"updated_at"`
	WithdrawnAt string `json:"withdrawn_at"`
	HTMLURL     string `json:"html_url"`
	Identifiers []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifiers"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
	} `json:"vulnerabilities"`
}

// ParseGHSA validates and normalizes a GitHub Advisory Database JSON array.
func ParseGHSA(data []byte, maxRows int) ([]Item, string, error) {
	if maxRows <= 0 {
		maxRows = 500000
	}
	var docs []ghsaAdvisory
	if err := json.Unmarshal(data, &docs); err != nil {
		return nil, "", fmt.Errorf("decode GHSA advisories: %w", err)
	}
	items := make([]Item, 0, len(docs))
	seen := make(map[string]bool, len(docs))
	var maxUpdated *time.Time

	for _, row := range docs {
		row.GHSAID = strings.TrimSpace(row.GHSAID)
		if !ghsaIDPattern.MatchString(row.GHSAID) {
			return nil, "", fmt.Errorf("GHSA entry has invalid ghsa_id %q", row.GHSAID)
		}
		if seen[row.GHSAID] {
			return nil, "", fmt.Errorf("GHSA advisory %s is duplicated", row.GHSAID)
		}
		seen[row.GHSAID] = true
		row.CVEID = strings.TrimSpace(row.CVEID)
		if row.CVEID != "" && !validCVE(row.CVEID) {
			return nil, "", fmt.Errorf("GHSA advisory %s has invalid cve_id %q", row.GHSAID, row.CVEID)
		}
		if strings.TrimSpace(row.WithdrawnAt) != "" {
			continue
		}
		rawAliases := make([]string, 0, len(row.Identifiers)+1)
		if row.CVEID != "" {
			rawAliases = append(rawAliases, row.CVEID)
		}
		for _, id := range row.Identifiers {
			rawAliases = append(rawAliases, id.Value)
		}
		aliases, err := normalizeAliases(row.GHSAID, rawAliases)
		if err != nil {
			return nil, "", fmt.Errorf("GHSA advisory %s: %w", row.GHSAID, err)
		}
		var vendor, product string
		if len(row.Vulnerabilities) > 0 {
			vendor = truncateText(row.Vulnerabilities[0].Package.Ecosystem, 128)
			product = truncateText(row.Vulnerabilities[0].Package.Name, 256)
		}
		published := parseFlexibleTime(row.PublishedAt)
		updated := parseFlexibleTime(row.UpdatedAt)
		maxUpdated = updateMaxTime(maxUpdated, updated, published)
		vulnName := truncateText(row.Summary, 240)
		notesParts := []string{}
		if row.Severity != "" {
			notesParts = append(notesParts, "Severity: "+strings.ToLower(strings.TrimSpace(row.Severity))+".")
		}
		if row.Summary != "" {
			notesParts = append(notesParts, row.Summary)
		}
		if row.Description != "" && row.Description != row.Summary {
			notesParts = append(notesParts, row.Description)
		}
		if row.HTMLURL != "" {
			notesParts = append(notesParts, "Reference: "+strings.TrimSpace(row.HTMLURL))
		}
		rawCompact, rawSHA, err := digestJSON(struct {
			GHSAID    string   `json:"ghsa_id"`
			Aliases   []string `json:"aliases,omitempty"`
			Severity  string   `json:"severity,omitempty"`
			Summary   string   `json:"summary,omitempty"`
			UpdatedAt string   `json:"updated_at,omitempty"`
			HTMLURL   string   `json:"html_url,omitempty"`
		}{
			GHSAID: row.GHSAID, Aliases: aliases, Severity: row.Severity,
			Summary: vulnName, UpdatedAt: row.UpdatedAt, HTMLURL: row.HTMLURL,
		})
		if err != nil {
			return nil, "", err
		}
		evidenceURL, ok := SanitizeEvidenceURL(row.HTMLURL)
		if !ok {
			evidenceURL = "https://github.com/advisories/" + url.PathEscape(row.GHSAID)
		}
		items = append(items, Item{
			ExternalID:         row.GHSAID,
			Aliases:            aliases,
			VendorProject:      vendor,
			Product:            product,
			VulnerabilityName:  vulnName,
			Notes:              truncateText(strings.Join(notesParts, " "), 1500),
			EvidenceURL:        evidenceURL,
			ReferenceURLs:      []string{},
			DateAdded:          published,
			Raw:                rawCompact,
			RawSHA256:          rawSHA,
			UpstreamModifiedAt: updated,
		})
		if len(items) > maxRows {
			return nil, "", fmt.Errorf("GHSA row count exceeds bound %d", maxRows)
		}
	}
	if len(items) == 0 {
		return nil, "", fmt.Errorf("GHSA feed contains no active advisories")
	}
	revision := ""
	if maxUpdated != nil {
		revision = maxUpdated.Format(time.RFC3339)
	}
	return items, revision, nil
}

type nvdMetricEntry struct {
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

type nvdDocument struct {
	Format          string `json:"format"`
	Version         string `json:"version"`
	Timestamp       string `json:"timestamp"`
	StartIndex      int    `json:"startIndex"`
	TotalResults    int    `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			VulnStatus   string `json:"vulnStatus"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				CVSSMetricV40 []nvdMetricEntry `json:"cvssMetricV40"`
				CVSSMetricV31 []nvdMetricEntry `json:"cvssMetricV31"`
				CVSSMetricV30 []nvdMetricEntry `json:"cvssMetricV30"`
			} `json:"metrics"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func nvdCVSSSummary(m struct {
	CVSSMetricV40 []nvdMetricEntry `json:"cvssMetricV40"`
	CVSSMetricV31 []nvdMetricEntry `json:"cvssMetricV31"`
	CVSSMetricV30 []nvdMetricEntry `json:"cvssMetricV30"`
}) string {
	for _, list := range [][]nvdMetricEntry{m.CVSSMetricV40, m.CVSSMetricV31, m.CVSSMetricV30} {
		if len(list) == 0 {
			continue
		}
		d := list[0].CVSSData
		if d.BaseScore > 0 || d.VectorString != "" {
			return fmt.Sprintf("CVSS %.1f %s (%s)", d.BaseScore, d.BaseSeverity, d.VectorString)
		}
	}
	return ""
}

// ParseNVD validates and normalizes an NVD CVE API 2.0 response payload.
func ParseNVD(data []byte, maxRows int) ([]Item, string, error) {
	doc, err := decodeNVDPage(data)
	if err != nil {
		return nil, "", err
	}
	p := newNVDParser(maxRows)
	if err := p.addPage(doc); err != nil {
		return nil, "", err
	}
	return p.finish(doc.Timestamp)
}

func decodeNVDPage(data []byte) (nvdDocument, error) {
	var doc nvdDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return doc, fmt.Errorf("decode NVD CVE 2.0 feed: %w", err)
	}
	if doc.Format != "NVD_CVE" || !strings.HasPrefix(doc.Version, "2.") {
		return doc, fmt.Errorf("unexpected NVD feed format %q version %q", doc.Format, doc.Version)
	}
	return doc, nil
}

// nvdParser normalizes NVD CVE API pages incrementally, so a paginated window
// holds at most one raw page in memory.
type nvdParser struct {
	maxRows     int
	items       []Item
	index       map[string]int
	active      int
	maxModified *time.Time
}

func newNVDParser(maxRows int) *nvdParser {
	if maxRows <= 0 {
		maxRows = 500000
	}
	return &nvdParser{maxRows: maxRows, index: make(map[string]int)}
}

func (p *nvdParser) addPage(doc nvdDocument) error {
	pageSeen := make(map[string]bool, len(doc.Vulnerabilities))
	for _, entry := range doc.Vulnerabilities {
		cve := entry.CVE
		cve.ID = strings.TrimSpace(cve.ID)
		if !validCVE(cve.ID) {
			return fmt.Errorf("NVD entry has invalid CVE id %q", cve.ID)
		}
		if pageSeen[cve.ID] {
			return fmt.Errorf("NVD entry %s is duplicated", cve.ID)
		}
		pageSeen[cve.ID] = true
		// A CVE modified while a window is being paged can reappear on a later
		// page; the later copy reflects the newer upstream state.
		prev, hadPrev := p.index[cve.ID]
		if strings.EqualFold(strings.TrimSpace(cve.VulnStatus), "Rejected") {
			if hadPrev {
				p.items[prev].ExternalID = ""
				delete(p.index, cve.ID)
				p.active--
			}
			continue
		}
		var desc, fallbackDesc string
		for _, d := range cve.Descriptions {
			v := strings.TrimSpace(d.Value)
			if v == "" {
				continue
			}
			if fallbackDesc == "" {
				fallbackDesc = v
			}
			if strings.EqualFold(d.Lang, "en") {
				desc = v
				break
			}
		}
		if desc == "" {
			desc = fallbackDesc
		}
		evidenceURL := "https://nvd.nist.gov/vuln/detail/" + url.PathEscape(cve.ID)
		rawRefs := make([]string, 0, len(cve.References))
		for _, ref := range cve.References {
			rawRefs = append(rawRefs, ref.URL)
		}
		refs := SanitizeReferenceURLs(evidenceURL, rawRefs, 8)
		var primaryRef string
		if len(cve.References) > 0 {
			primaryRef = strings.TrimSpace(cve.References[0].URL)
		}
		cvssSummary := nvdCVSSSummary(cve.Metrics)
		notesParts := []string{}
		if cvssSummary != "" {
			notesParts = append(notesParts, cvssSummary)
		}
		if desc != "" {
			notesParts = append(notesParts, desc)
		}
		if primaryRef != "" {
			notesParts = append(notesParts, "Reference: "+primaryRef)
		}
		published := parseFlexibleTime(cve.Published)
		modified := parseFlexibleTime(cve.LastModified)
		p.maxModified = updateMaxTime(p.maxModified, modified)

		rawCompact, rawSHA, err := digestJSON(struct {
			ID           string `json:"id"`
			VulnStatus   string `json:"vulnStatus,omitempty"`
			LastModified string `json:"lastModified,omitempty"`
			CVSS         string `json:"cvss,omitempty"`
			Description  string `json:"description,omitempty"`
			Reference    string `json:"reference,omitempty"`
		}{
			ID: cve.ID, VulnStatus: cve.VulnStatus, LastModified: cve.LastModified,
			CVSS: cvssSummary, Description: truncateText(desc, 500), Reference: primaryRef,
		})
		if err != nil {
			return err
		}
		item := Item{
			ExternalID:         cve.ID,
			VulnerabilityName:  truncateText(desc, 240),
			Notes:              truncateText(strings.Join(notesParts, " "), 1500),
			EvidenceURL:        evidenceURL,
			ReferenceURLs:      refs,
			DateAdded:          published,
			Raw:                rawCompact,
			RawSHA256:          rawSHA,
			UpstreamModifiedAt: modified,
		}
		if hadPrev {
			p.items[prev] = item
			continue
		}
		p.index[cve.ID] = len(p.items)
		p.items = append(p.items, item)
		p.active++
		if p.active > p.maxRows {
			return fmt.Errorf("NVD row count exceeds bound %d", p.maxRows)
		}
	}
	return nil
}

func (p *nvdParser) finish(timestamp string) ([]Item, string, error) {
	items := make([]Item, 0, p.active)
	for _, item := range p.items {
		if item.ExternalID != "" {
			items = append(items, item)
		}
	}
	if len(items) == 0 {
		return nil, "", fmt.Errorf("NVD feed contains no active CVEs")
	}
	revision := strings.TrimSpace(timestamp)
	if revision == "" && p.maxModified != nil {
		revision = p.maxModified.Format(time.RFC3339)
	}
	return items, revision, nil
}
