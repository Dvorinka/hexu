package intel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// SanitizeEvidenceURL validates an upstream advisory/research link, rejecting
// non-HTTP(S) schemes, missing hosts, whitespace/control characters, or
// overlong strings before persistence or UI rendering.
func SanitizeEvidenceURL(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 2048 || strings.ContainsAny(trimmed, " \t\r\n\x00") {
		return "", false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", false
	}
	return parsed.String(), true
}

// SanitizeReferenceURLs filters, deduplicates, and bounds supplementary HTTP(S)
// reference links while excluding an exact duplicate of the primary evidence URL.
func SanitizeReferenceURLs(primary string, candidates []string, max int) []string {
	if max <= 0 {
		max = 8
	}
	out := make([]string, 0, min(len(candidates), max))
	seen := make(map[string]bool, len(candidates)+1)
	if normPrimary, ok := SanitizeEvidenceURL(primary); ok {
		seen[normPrimary] = true
	}
	for _, candidate := range candidates {
		clean, ok := SanitizeEvidenceURL(candidate)
		if !ok || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
		if len(out) >= max {
			break
		}
	}
	return out
}

func extractHTTPURLs(text string) []string {
	fields := strings.Fields(text)
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		candidate := strings.TrimRight(field, ".,;)")
		if strings.HasPrefix(candidate, "https://") || strings.HasPrefix(candidate, "http://") {
			out = append(out, candidate)
		}
	}
	return out
}

// ParseRustSec validates and normalizes the OSV-formatted RustSec ZIP feed,
// linking RUSTSEC-* records directly to their canonical rustsec.org advisory URL.
func ParseRustSec(data []byte, maxRows int) ([]Item, string, error) {
	return parseOSVArchive(data, maxRows, "RustSec", func(id string) string {
		if strings.HasPrefix(id, "RUSTSEC-") {
			return "https://rustsec.org/advisories/" + url.PathEscape(id)
		}
		return "https://osv.dev/vulnerability/" + url.PathEscape(id)
	})
}

// ParseGoVulnDB validates and normalizes the OSV-formatted Go Vulnerability
// Database ZIP feed, linking GO-* records directly to pkg.go.dev/vuln.
func ParseGoVulnDB(data []byte, maxRows int) ([]Item, string, error) {
	return parseOSVArchive(data, maxRows, "GoVulnDB", func(id string) string {
		if strings.HasPrefix(id, "GO-") {
			return "https://pkg.go.dev/vuln/" + url.PathEscape(id)
		}
		return "https://osv.dev/vulnerability/" + url.PathEscape(id)
	})
}

// ParseOpenSSFMalicious validates and normalizes either the GitHub malware
// advisories JSON feed or an OSV-formatted OpenSSF Malicious Packages ZIP feed.
func ParseOpenSSFMalicious(data []byte, maxRows int) ([]Item, string, error) {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
		return ParseGHSA(data, maxRows)
	}
	return parseOSVArchive(data, maxRows, "OpenSSF Malicious Packages", func(id string) string {
		return "https://osv.dev/vulnerability/" + url.PathEscape(id)
	})
}

// ParsePyPA validates and normalizes the OSV-formatted PyPA Advisory Database
// ZIP feed, linking PYSEC-* records cleanly to osv.dev vulnerability evidence.
func ParsePyPA(data []byte, maxRows int) ([]Item, string, error) {
	return parseOSVArchive(data, maxRows, "PyPA Advisory Database", func(id string) string {
		return "https://osv.dev/vulnerability/" + url.PathEscape(id)
	})
}

type researchFeedDocument struct {
	Schema   string             `json:"schema"`
	Revision string             `json:"revision"`
	Items    []researchFeedItem `json:"items"`
}

type researchFeedItem struct {
	ID          string   `json:"id"`
	Aliases     []string `json:"aliases"`
	Title       string   `json:"title"`
	Summary     string   `json:"summary"`
	Researcher  string   `json:"researcher"`
	Product     string   `json:"product"`
	EvidenceURL string   `json:"evidence_url"`
	References  []string `json:"references"`
	PublishedAt string   `json:"published_at"`
	ModifiedAt  string   `json:"modified_at"`
}

// ParseResearchFeed strictly validates a customer-configured research/community
// feed (`hexu.intel.research.v1`) and requires valid HTTP(S) evidence links.
func ParseResearchFeed(data []byte, maxRows int) ([]Item, string, error) {
	if maxRows <= 0 {
		maxRows = 500000
	}
	var doc researchFeedDocument
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, "", fmt.Errorf("decode research feed: %w", err)
	}
	if doc.Schema != "hexu.intel.research.v1" {
		return nil, "", fmt.Errorf("unexpected research feed schema %q", doc.Schema)
	}
	if len(doc.Items) == 0 {
		return nil, "", fmt.Errorf("research feed contains no items")
	}
	if len(doc.Items) > maxRows {
		return nil, "", fmt.Errorf("research feed row count exceeds bound %d", maxRows)
	}

	items := make([]Item, 0, len(doc.Items))
	seen := make(map[string]bool, len(doc.Items))
	var maxModified *time.Time

	for _, raw := range doc.Items {
		id := strings.TrimSpace(raw.ID)
		if !advisoryIDPattern.MatchString(id) {
			return nil, "", fmt.Errorf("research item has invalid id %q", raw.ID)
		}
		if seen[id] {
			return nil, "", fmt.Errorf("research item %s is duplicated", id)
		}
		seen[id] = true

		title := truncateText(raw.Title, 240)
		if title == "" {
			return nil, "", fmt.Errorf("research item %s is missing title", id)
		}
		evidenceURL, ok := SanitizeEvidenceURL(raw.EvidenceURL)
		if !ok {
			return nil, "", fmt.Errorf("research item %s requires a valid HTTP(S) evidence_url", id)
		}

		validRefs := make([]string, 0, len(raw.References))
		for _, ref := range raw.References {
			cleanRef, refOK := SanitizeEvidenceURL(ref)
			if !refOK {
				return nil, "", fmt.Errorf("research item %s contains invalid reference URL %q", id, ref)
			}
			validRefs = append(validRefs, cleanRef)
		}
		refs := SanitizeReferenceURLs(evidenceURL, validRefs, 8)

		aliases, err := normalizeAliases(id, raw.Aliases)
		if err != nil {
			return nil, "", fmt.Errorf("research item %s: %w", id, err)
		}

		published := parseFlexibleTime(raw.PublishedAt)
		modified := parseFlexibleTime(raw.ModifiedAt)
		maxModified = updateMaxTime(maxModified, modified, published)

		rawCompact, rawSHA, err := digestJSON(struct {
			ID          string   `json:"id"`
			Aliases     []string `json:"aliases,omitempty"`
			Title       string   `json:"title"`
			EvidenceURL string   `json:"evidence_url"`
			References  []string `json:"references,omitempty"`
			ModifiedAt  string   `json:"modified_at,omitempty"`
		}{
			ID: id, Aliases: aliases, Title: title,
			EvidenceURL: evidenceURL, References: refs, ModifiedAt: raw.ModifiedAt,
		})
		if err != nil {
			return nil, "", err
		}

		items = append(items, Item{
			ExternalID:         id,
			Aliases:            aliases,
			VendorProject:      truncateText(raw.Researcher, 128),
			Product:            truncateText(raw.Product, 256),
			VulnerabilityName:  title,
			Notes:              truncateText(raw.Summary, 1500),
			EvidenceURL:        evidenceURL,
			ReferenceURLs:      refs,
			DateAdded:          published,
			Raw:                rawCompact,
			RawSHA256:          rawSHA,
			UpstreamModifiedAt: modified,
		})
	}

	revision := strings.TrimSpace(doc.Revision)
	if revision == "" && maxModified != nil {
		revision = maxModified.Format(time.RFC3339)
	}
	return items, revision, nil
}
