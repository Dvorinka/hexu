package intel

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func gzipBytes(t *testing.T, value string) []byte {
	t.Helper()
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	if _, err := writer.Write([]byte(value)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestParseKEV(t *testing.T) {
	doc := `{"title":"CISA Catalog","catalogVersion":"2026.12.04","dateReleased":"2026-12-04T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-12345","vendorProject":"Vendor","product":"Product","vulnerabilityName":"Test vuln","shortDescription":"Short","dateAdded":"2026-12-01","dueDate":"2026-12-20","requiredAction":"Patch","knownRansomwareCampaignUse":"Known","notes":"Note https://vendor.example/advisories/12345.","cwes":["CWE-79"]}]}`
	items, revision, err := ParseKEV([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if revision != "2026.12.04" || len(items) != 1 || !items[0].KEVExploited || items[0].RawSHA256 == "" {
		t.Fatalf("unexpected KEV parse: revision=%q items=%+v", revision, items)
	}
	if items[0].EvidenceURL != "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" || len(items[0].ReferenceURLs) != 1 || items[0].ReferenceURLs[0] != "https://vendor.example/advisories/12345" {
		t.Fatalf("unexpected KEV evidence links: %+v", items[0])
	}
	if !strings.Contains(items[0].Notes, "Short") || !strings.Contains(items[0].Notes, "ransomware") {
		t.Fatalf("KEV notes lost evidence: %q", items[0].Notes)
	}
}

func TestParseKEVRejectsCountMismatchAndBadCVE(t *testing.T) {
	if _, _, err := ParseKEV([]byte(`{"catalogVersion":"x","dateReleased":"","count":2,"vulnerabilities":[]}`)); err == nil {
		t.Fatal("count mismatch accepted")
	}
	bad := `{"catalogVersion":"x","dateReleased":"","count":1,"vulnerabilities":[{"cveID":"GHSA-x"}]}`
	if _, _, err := ParseKEV([]byte(bad)); err == nil {
		t.Fatal("invalid CVE accepted")
	}
}

func TestParseEPSS(t *testing.T) {
	csv := "#model_version:v2026.1,score_date:2026-12-04\ncve,epss,percentile\nCVE-2026-12345,0.91,0.99\n"
	items, revision, err := ParseEPSS(gzipBytes(t, csv), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || *items[0].EPSSScore != 0.91 || *items[0].EPSSPercentile != 0.99 || !strings.Contains(revision, "model_version") {
		t.Fatalf("unexpected EPSS parse: revision=%q items=%+v", revision, items)
	}
	if items[0].EvidenceURL != "https://www.first.org/epss/" {
		t.Fatalf("EPSS EvidenceURL = %q", items[0].EvidenceURL)
	}
}

func TestParseEPSSRejectsBadInput(t *testing.T) {
	for name, csv := range map[string]string{
		"bad header":      "cve,epss,x\nCVE-2026-12345,0.1,0.1\n",
		"bad probability": "cve,epss,percentile\nCVE-2026-12345,2,0.1\n",
		"duplicate":       "cve,epss,percentile\nCVE-2026-12345,0.1,0.1\nCVE-2026-12345,0.2,0.2\n",
		"empty":           "cve,epss,percentile\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseEPSS(gzipBytes(t, csv), 10); err == nil {
				t.Fatal("invalid EPSS input accepted")
			}
		})
	}
}
