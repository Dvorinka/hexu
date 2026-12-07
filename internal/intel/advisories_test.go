package intel

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func buildZipArchive(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip archive: %v", err)
	}
	return buf.Bytes()
}

func TestParseOSV(t *testing.T) {
	zipBytes := buildZipArchive(t, map[string]string{
		"README.txt": "ignored non-json entry",
		"Go/GO-2026-12345.json": `{
			"schema_version": "1.6.0",
			"id": "GO-2026-12345",
			"modified": "2026-12-05T10:00:00Z",
			"published": "2026-12-01T00:00:00Z",
			"aliases": ["CVE-2026-12345", "GHSA-2222-3333-4444", "CVE-2026-12345"],
			"summary": "Integer overflow in parser",
			"details": "Detailed advisory explanation.",
			"affected": [{"package":{"ecosystem":"Go","name":"example.com/pkg"}}],
			"references": [{"type":"ADVISORY","url":"https://pkg.go.dev/vuln/GO-2026-12345"}]
		}`,
		"Go/GO-2026-00001.json": `{
			"id": "GO-2026-00001",
			"modified": "2026-12-02T00:00:00Z",
			"withdrawn": "2026-12-03T00:00:00Z",
			"summary": "Withdrawn entry must be skipped"
		}`,
	})

	items, revision, err := ParseOSV(zipBytes, 100)
	if err != nil {
		t.Fatalf("ParseOSV: %v", err)
	}
	if revision != "2026-12-05T10:00:00Z" {
		t.Fatalf("revision = %q, want 2026-12-05T10:00:00Z", revision)
	}
	if len(items) != 1 || items[0].ExternalID != "GO-2026-12345" {
		t.Fatalf("unexpected OSV items: %+v", items)
	}
	wantAliases := []string{"CVE-2026-12345", "GHSA-2222-3333-4444"}
	if !slices.Equal(items[0].Aliases, wantAliases) {
		t.Fatalf("aliases = %v, want %v", items[0].Aliases, wantAliases)
	}
	if items[0].VendorProject != "Go" || items[0].Product != "example.com/pkg" || items[0].RawSHA256 == "" {
		t.Fatalf("OSV provenance mismatch: %+v", items[0])
	}
	if items[0].EvidenceURL != "https://osv.dev/vulnerability/GO-2026-12345" || !slices.Equal(items[0].ReferenceURLs, []string{"https://pkg.go.dev/vuln/GO-2026-12345"}) {
		t.Fatalf("OSV evidence links mismatch: %+v", items[0])
	}
}

func TestParseOSVRejectsInvalidArchives(t *testing.T) {
	if _, _, err := ParseOSV([]byte("not a zip"), 10); err == nil {
		t.Fatal("corrupt zip accepted")
	}
	emptyZip := buildZipArchive(t, map[string]string{
		"README.txt": "no json files",
	})
	if _, _, err := ParseOSV(emptyZip, 10); err == nil {
		t.Fatal("empty archive accepted")
	}
	traversalZip := buildZipArchive(t, map[string]string{
		"../escape.json": `{"id":"GO-2026-1"}`,
	})
	if _, _, err := ParseOSV(traversalZip, 10); err == nil {
		t.Fatal("path traversal entry accepted")
	}
	dupZip := buildZipArchive(t, map[string]string{
		"a.json": `{"id":"GO-2026-11111","summary":"a"}`,
		"b.json": `{"id":"GO-2026-11111","summary":"b"}`,
	})
	if _, _, err := ParseOSV(dupZip, 10); err == nil {
		t.Fatal("duplicate OSV ID accepted")
	}
	badIDZip := buildZipArchive(t, map[string]string{
		"bad.json": `{"id":"not valid id!"}`,
	})
	if _, _, err := ParseOSV(badIDZip, 10); err == nil {
		t.Fatal("invalid OSV ID accepted")
	}
}

func TestParseGHSA(t *testing.T) {
	payload := `[
		{
			"ghsa_id": "GHSA-2222-3333-4444",
			"cve_id": "CVE-2026-12345",
			"identifiers": [{"type":"GHSA","value":"GHSA-2222-3333-4444"},{"type":"CVE","value":"CVE-2026-12345"}],
			"summary": "Remote code execution in fixture",
			"description": "Full details here.",
			"severity": "critical",
			"published_at": "2026-12-01T12:00:00Z",
			"updated_at": "2026-12-05T15:30:00Z",
			"html_url": "https://github.com/advisories/GHSA-2222-3333-4444",
			"vulnerabilities": [{"package":{"ecosystem":"npm","name":"lodash"}}]
		},
		{
			"ghsa_id": "GHSA-9999-8888-7777",
			"withdrawn_at": "2026-12-04T00:00:00Z",
			"summary": "Withdrawn advisory"
		}
	]`
	items, revision, err := ParseGHSA([]byte(payload), 100)
	if err != nil {
		t.Fatalf("ParseGHSA: %v", err)
	}
	if revision != "2026-12-05T15:30:00Z" || len(items) != 1 {
		t.Fatalf("unexpected GHSA output: rev=%q items=%+v", revision, items)
	}
	if items[0].ExternalID != "GHSA-2222-3333-4444" || !slices.Equal(items[0].Aliases, []string{"CVE-2026-12345"}) {
		t.Fatalf("GHSA ids mismatch: %+v", items[0])
	}
	if items[0].VendorProject != "npm" || items[0].Product != "lodash" || items[0].EvidenceURL != "https://github.com/advisories/GHSA-2222-3333-4444" {
		t.Fatalf("GHSA metadata mismatch: %+v", items[0])
	}
}

func TestParseGHSARejectsInvalidInput(t *testing.T) {
	for name, body := range map[string]string{
		"empty array": `[]`,
		"bad ghsa id": `[{"ghsa_id":"CVE-2026-1234"}]`,
		"bad cve id":  `[{"ghsa_id":"GHSA-2222-3333-4444","cve_id":"BAD"}]`,
		"duplicate":   `[{"ghsa_id":"GHSA-2222-3333-4444"},{"ghsa_id":"GHSA-2222-3333-4444"}]`,
		"non array":   `{"message":"rate limit"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseGHSA([]byte(body), 100); err == nil {
				t.Fatalf("%s accepted unexpectedly", name)
			}
		})
	}
}

func TestParseNVD(t *testing.T) {
	payload := `{
		"format": "NVD_CVE",
		"version": "2.0",
		"timestamp": "2026-12-05T18:00:00.000",
		"vulnerabilities": [
			{
				"cve": {
					"id": "CVE-2026-12345",
					"vulnStatus": "Analyzed",
					"published": "2026-12-01T00:00:00.000",
					"lastModified": "2026-12-05T12:00:00.000",
					"descriptions": [{"lang":"en","value":"Buffer overflow in fixture library."}],
					"metrics": {
						"cvssMetricV31": [{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]
					},
					"references": [{"url":"https://nvd.nist.gov/vuln/detail/CVE-2026-12345"}]
				}
			},
			{
				"cve": {
					"id": "CVE-2026-99999",
					"vulnStatus": "Rejected",
					"descriptions": [{"lang":"en","value":"Rejected CVE must be skipped."}]
				}
			}
		]
	}`
	items, revision, err := ParseNVD([]byte(payload), 100)
	if err != nil {
		t.Fatalf("ParseNVD: %v", err)
	}
	if revision != "2026-12-05T18:00:00.000" || len(items) != 1 {
		t.Fatalf("unexpected NVD output: rev=%q items=%+v", revision, items)
	}
	if items[0].ExternalID != "CVE-2026-12345" || items[0].UpstreamModifiedAt == nil || items[0].RawSHA256 == "" || items[0].EvidenceURL != "https://nvd.nist.gov/vuln/detail/CVE-2026-12345" {
		t.Fatalf("NVD item mismatch: %+v", items[0])
	}
}

func TestParseNVDRejectsInvalidInput(t *testing.T) {
	for name, body := range map[string]string{
		"wrong format":  `{"format":"OTHER","version":"2.0","vulnerabilities":[]}`,
		"wrong version": `{"format":"NVD_CVE","version":"1.0","vulnerabilities":[]}`,
		"empty active":  `{"format":"NVD_CVE","version":"2.0","vulnerabilities":[{"cve":{"id":"CVE-2026-1","vulnStatus":"Rejected"}}]}`,
		"bad cve id":    `{"format":"NVD_CVE","version":"2.0","vulnerabilities":[{"cve":{"id":"GHSA-1"}}]}`,
		"duplicate cve": `{"format":"NVD_CVE","version":"2.0","vulnerabilities":[{"cve":{"id":"CVE-2026-1111"}},{"cve":{"id":"CVE-2026-1111"}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseNVD([]byte(body), 100); err == nil {
				t.Fatalf("%s accepted unexpectedly", name)
			}
		})
	}
}

func TestTruncateTextUTF8Safe(t *testing.T) {
	// Place multi-byte UTF-8 sequences ('—' 0xe2 0x80 0x94 and 'あ' 0xe3 0x81 0x82) right on cut boundaries.
	emDashText := strings.Repeat("a", 239) + "—suffix"
	got1 := truncateText(emDashText, 240)
	if !utf8.ValidString(got1) || len(got1) > 240 {
		t.Fatalf("em-dash truncation produced invalid UTF-8: valid=%t len=%d %q", utf8.ValidString(got1), len(got1), got1)
	}
	cjkText := strings.Repeat("b", 238) + "あいう"
	got2 := truncateText(cjkText, 240)
	if !utf8.ValidString(got2) || len(got2) > 240 {
		t.Fatalf("CJK truncation produced invalid UTF-8: valid=%t len=%d %q", utf8.ValidString(got2), len(got2), got2)
	}
	invalidInput := "ok\xe2\x80bad\xe3text"
	got3 := truncateText(invalidInput, 100)
	if !utf8.ValidString(got3) {
		t.Fatalf("expected invalid UTF-8 bytes stripped, got %q", got3)
	}
}

func TestParseOSVSeverityExtraction(t *testing.T) {
	zipBytes := buildZipArchive(t, map[string]string{
		"crates/RUSTSEC-2026-0001.json": `{
			"id": "RUSTSEC-2026-0001",
			"summary": "Heap overflow in crate",
			"severity": [{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected": [{"package":{"ecosystem":"crates.io","name":"demo"}}]
		}`,
		"crates/RUSTSEC-2026-0002.json": `{
			"id": "RUSTSEC-2026-0002",
			"summary": "Crate is unmaintained",
			"database_specific": {"informational":"unmaintained"},
			"affected": [{"package":{"ecosystem":"crates.io","name":"old"}}]
		}`,
	})
	items, _, err := ParseRustSec(zipBytes, 100)
	if err != nil {
		t.Fatalf("ParseRustSec: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 items, got %d", len(items))
	}
	byID := map[string]Item{}
	for _, it := range items {
		byID[it.ExternalID] = it
	}
	if !strings.Contains(string(byID["RUSTSEC-2026-0001"].Raw), `"severity":"CRITICAL"`) {
		t.Fatalf("expected CRITICAL severity in raw compact, got %s", string(byID["RUSTSEC-2026-0001"].Raw))
	}
	if !strings.Contains(byID["RUSTSEC-2026-0002"].Notes, "Severity: low.") {
		t.Fatalf("expected LOW informational severity in notes, got %q", byID["RUSTSEC-2026-0002"].Notes)
	}
}

func TestFetchNVDWindowPagesWholeWindow(t *testing.T) {
	cve := func(id, status, desc string) string {
		return `{"cve":{"id":"` + id + `","vulnStatus":"` + status + `","descriptions":[{"lang":"en","value":"` + desc + `"}]}}`
	}
	pages := map[string]string{
		"":  cve("CVE-2026-0001", "Analyzed", "first copy") + "," + cve("CVE-2026-0002", "Rejected", "rejected"),
		"2": cve("CVE-2026-0003", "Analyzed", "third") + "," + cve("CVE-2026-0001", "Modified", "newer copy"),
		"4": cve("CVE-2026-0005", "Analyzed", "fifth"),
	}
	var requested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := r.URL.Query().Get("startIndex")
		requested = append(requested, start)
		if r.URL.Query().Get("lastModStartDate") != "2026-08-10T00:00:00.000Z" {
			t.Errorf("window parameter dropped: %s", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-07T10:00:00.000","totalResults":5,"vulnerabilities":[` + pages[start] + `]}`))
	}))
	defer srv.Close()
	windowURL := srv.URL + "/cves/2.0?resultsPerPage=2&lastModStartDate=2026-08-10T00:00:00.000Z"

	window, err := FetchNVDWindow(context.Background(), windowURL, 1<<20, nil, 10, 0, 100)
	if err != nil {
		t.Fatalf("FetchNVDWindow: %v", err)
	}
	if !window.Complete || window.Fetched != 5 || window.TotalResults != 5 || strings.Join(requested, ",") != ",2,4" {
		t.Fatalf("window = complete:%v fetched:%d total:%d requested:%q", window.Complete, window.Fetched, window.TotalResults, requested)
	}
	var got []string
	for _, item := range window.Items {
		got = append(got, item.ExternalID+"="+item.VulnerabilityName)
	}
	if strings.Join(got, ";") != "CVE-2026-0001=newer copy;CVE-2026-0003=third;CVE-2026-0005=fifth" {
		t.Fatalf("items = %v", got)
	}
	if window.Revision != "2026-12-07T10:00:00.000" || len(window.RawSHA256) != 64 {
		t.Fatalf("revision %q sha %q", window.Revision, window.RawSHA256)
	}

	requested = nil
	partial, err := FetchNVDWindow(context.Background(), windowURL, 1<<20, nil, 1, 0, 100)
	if err != nil {
		t.Fatalf("FetchNVDWindow partial: %v", err)
	}
	if partial.Complete || partial.Fetched != 2 || partial.TotalResults != 5 || len(partial.Items) != 1 {
		t.Fatalf("partial window = complete:%v fetched:%d total:%d items:%d", partial.Complete, partial.Fetched, partial.TotalResults, len(partial.Items))
	}
}
