package intel

import (
	"slices"
	"strings"
	"testing"
)

func TestSanitizeEvidenceURLAndReferences(t *testing.T) {
	if got, ok := SanitizeEvidenceURL(" https://rustsec.org/advisories/RUSTSEC-2026-0001 "); !ok || got != "https://rustsec.org/advisories/RUSTSEC-2026-0001" {
		t.Fatalf("SanitizeEvidenceURL valid = (%q, %v)", got, ok)
	}
	for _, bad := range []string{
		"",
		"javascript:alert(1)",
		"file:///etc/passwd",
		"data:text/html,hi",
		"ftp://example.invalid/a",
		"https:///missing-host",
		"https://example.invalid/with space",
		"https://example.invalid/" + strings.Repeat("a", 2050),
	} {
		if got, ok := SanitizeEvidenceURL(bad); ok {
			t.Fatalf("SanitizeEvidenceURL(%q) accepted as %q", bad, got)
		}
	}

	refs := SanitizeReferenceURLs("https://rustsec.org/advisories/RUSTSEC-2026-0001", []string{
		"https://rustsec.org/advisories/RUSTSEC-2026-0001",
		"javascript:alert(1)",
		"https://github.com/rustsec/advisory-db/pull/1",
		"https://github.com/rustsec/advisory-db/pull/1",
		"http://research.example.invalid/writeup",
	}, 8)
	want := []string{
		"https://github.com/rustsec/advisory-db/pull/1",
		"http://research.example.invalid/writeup",
	}
	if !slices.Equal(refs, want) {
		t.Fatalf("SanitizeReferenceURLs = %v, want %v", refs, want)
	}
}

func TestParseResearchAndCommunityArchives(t *testing.T) {
	rustsecZip := buildZipArchive(t, map[string]string{
		"crates/RUSTSEC-2026-0001.json": `{
			"id": "RUSTSEC-2026-0001",
			"modified": "2026-12-05T10:00:00Z",
			"aliases": ["CVE-2026-12345"],
			"summary": "Unsound transmute in fixture crate",
			"affected": [{"package":{"ecosystem":"crates.io","name":"fixture-crate"}}],
			"references": [{"type":"ADVISORY","url":"https://github.com/rustsec/advisory-db/blob/main/crates/fixture/RUSTSEC-2026-0001.md"}]
		}`,
	})
	rustItems, _, err := ParseRustSec(rustsecZip, 100)
	if err != nil || len(rustItems) != 1 {
		t.Fatalf("ParseRustSec = (%+v, %v)", rustItems, err)
	}
	if rustItems[0].EvidenceURL != "https://rustsec.org/advisories/RUSTSEC-2026-0001" {
		t.Fatalf("RustSec EvidenceURL = %q", rustItems[0].EvidenceURL)
	}
	if !slices.Equal(rustItems[0].ReferenceURLs, []string{"https://github.com/rustsec/advisory-db/blob/main/crates/fixture/RUSTSEC-2026-0001.md"}) {
		t.Fatalf("RustSec ReferenceURLs = %v", rustItems[0].ReferenceURLs)
	}

	govulnZip := buildZipArchive(t, map[string]string{
		"GO-2026-12345.json": `{
			"id": "GO-2026-12345",
			"modified": "2026-12-05T11:00:00Z",
			"aliases": ["CVE-2026-12345"],
			"summary": "Go stdlib parser flaw",
			"references": [{"type":"FIX","url":"https://go.dev/cl/123456"}]
		}`,
	})
	goItems, _, err := ParseGoVulnDB(govulnZip, 100)
	if err != nil || len(goItems) != 1 || goItems[0].EvidenceURL != "https://pkg.go.dev/vuln/GO-2026-12345" {
		t.Fatalf("ParseGoVulnDB = (%+v, %v)", goItems, err)
	}

	malZip := buildZipArchive(t, map[string]string{
		"MAL-2026-9999.json": `{
			"id": "MAL-2026-9999",
			"modified": "2026-12-05T12:00:00Z",
			"aliases": ["GHSA-5555-6666-7777"],
			"summary": "Malicious install hook in fixture package",
			"references": [{"type":"ARTICLE","url":"https://openssf.org/blog/fixture-malicious-report"}]
		}`,
	})
	malItems, _, err := ParseOpenSSFMalicious(malZip, 100)
	if err != nil || len(malItems) != 1 || malItems[0].EvidenceURL != "https://osv.dev/vulnerability/MAL-2026-9999" {
		t.Fatalf("ParseOpenSSFMalicious = (%+v, %v)", malItems, err)
	}

	pypaZip := buildZipArchive(t, map[string]string{
		"PYSEC-2026-0042.json": `{
			"id": "PYSEC-2026-0042",
			"modified": "2026-12-05T13:00:00Z",
			"aliases": ["CVE-2026-12345"],
			"summary": "Fixture PyPI advisory",
			"references": [{"type":"ADVISORY","url":"https://github.com/pypa/advisory-database/blob/main/vulns/fixture/PYSEC-2026-0042.yaml"}]
		}`,
	})
	pypaItems, _, err := ParsePyPA(pypaZip, 100)
	if !slices.Equal(pypaItems[0].ReferenceURLs, []string{"https://github.com/pypa/advisory-database/blob/main/vulns/fixture/PYSEC-2026-0042.yaml"}) {
		t.Fatalf("ParsePyPA = (%+v, %v)", pypaItems, err)
	}

	malJSON := `[{
		"ghsa_id": "GHSA-g47f-qxgw-58j8",
		"cve_id": null,
		"identifiers": [{"type":"GHSA","value":"GHSA-g47f-qxgw-58j8"}],
		"summary": "Malicious code in fixture-evil (npm)",
		"severity": "critical",
		"published_at": "2026-12-07T00:30:25Z",
		"updated_at": "2026-12-07T00:30:27Z",
		"html_url": "https://github.com/advisories/GHSA-g47f-qxgw-58j8",
		"vulnerabilities": [{"package":{"ecosystem":"npm","name":"fixture-evil"}}]
	}]`
	malJSONItems, malRev, err := ParseOpenSSFMalicious([]byte(malJSON), 100)
	if err != nil || len(malJSONItems) != 1 || malRev != "2026-12-07T00:30:27Z" || malJSONItems[0].Product != "fixture-evil" {
		t.Fatalf("ParseOpenSSFMalicious JSON array = (%+v, rev=%q, err=%v)", malJSONItems, malRev, err)
	}
}

func TestParseResearchFeedAndFailClosedRejections(t *testing.T) {
	valid := `{
		"schema": "hexu.intel.research.v1",
		"revision": "2026-12-06T01",
		"items": [
			{
				"id": "RES-2026-0001",
				"aliases": ["CVE-2026-12345", "GHSA-5555-6666-7777"],
				"title": "Independent PoC confirms remote exploit path",
				"summary": "Verified reproducer against unpatched release.",
				"researcher": "Acme Security Lab",
				"product": "intel-fixture",
				"evidence_url": "https://research.example.invalid/advisories/RES-2026-0001",
				"references": [
					"https://research.example.invalid/advisories/RES-2026-0001",
					"https://github.com/example/fixture-poc"
				],
				"published_at": "2026-12-05T09:00:00Z",
				"modified_at": "2026-12-06T00:00:00Z"
			}
		]
	}`
	items, revision, err := ParseResearchFeed([]byte(valid), 100)
	if err != nil {
		t.Fatalf("ParseResearchFeed: %v", err)
	}
	if revision != "2026-12-06T01" || len(items) != 1 {
		t.Fatalf("unexpected ParseResearchFeed output: rev=%q items=%+v", revision, items)
	}
	if items[0].EvidenceURL != "https://research.example.invalid/advisories/RES-2026-0001" ||
		!slices.Equal(items[0].ReferenceURLs, []string{"https://github.com/example/fixture-poc"}) ||
		items[0].VendorProject != "Acme Security Lab" {
		t.Fatalf("unexpected research item metadata: %+v", items[0])
	}

	for name, body := range map[string]string{
		"wrong schema":    `{"schema":"other.v1","items":[{"id":"RES-1","title":"t","evidence_url":"https://a.invalid/1"}]}`,
		"unknown field":   `{"schema":"hexu.intel.research.v1","extra":1,"items":[{"id":"RES-1","title":"t","evidence_url":"https://a.invalid/1"}]}`,
		"empty items":     `{"schema":"hexu.intel.research.v1","items":[]}`,
		"missing link":    `{"schema":"hexu.intel.research.v1","items":[{"id":"RES-2026-1","title":"t","evidence_url":""}]}`,
		"javascript link": `{"schema":"hexu.intel.research.v1","items":[{"id":"RES-2026-1","title":"t","evidence_url":"javascript:alert(1)"}]}`,
		"bad ref link":    `{"schema":"hexu.intel.research.v1","items":[{"id":"RES-2026-1","title":"t","evidence_url":"https://a.invalid/1","references":["ftp://bad"]}]}`,
		"duplicate id":    `{"schema":"hexu.intel.research.v1","items":[{"id":"RES-2026-1","title":"t1","evidence_url":"https://a.invalid/1"},{"id":"RES-2026-1","title":"t2","evidence_url":"https://a.invalid/2"}]}`,
		"missing title":   `{"schema":"hexu.intel.research.v1","items":[{"id":"RES-2026-1","title":"   ","evidence_url":"https://a.invalid/1"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseResearchFeed([]byte(body), 100); err == nil {
				t.Fatalf("%s accepted unexpectedly", name)
			}
		})
	}
}
