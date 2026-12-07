package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	doc := `{"title":"CISA Catalog","catalogVersion":"2026.12.04","dateReleased":"2026-12-04T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-12345","vendorProject":"Vendor","product":"Product","vulnerabilityName":"Test vuln","shortDescription":"Short","dateAdded":"2026-12-01","dueDate":"2026-12-20","requiredAction":"Patch","knownRansomwareCampaignUse":"Known","forensicTriage":"Unknown","notes":"Note https://vendor.example/advisories/12345.","cwes":["CWE-79"]}]}`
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

func TestFetchWithHeadersRedirectAndSSRFGuard(t *testing.T) {
	ctx := context.Background()

	// 1. Metadata & link-local URLs fail closed before dialing.
	for _, blocked := range []string{
		"http://169.254.169.254/latest/meta-data",
		"http://[::ffff:169.254.169.254]/latest",
		"http://[fd00:ec2::254]/latest",
		"http://100.100.100.200/latest",
		"https://metadata.google.internal/computeMetadata/v1/",
		"http://user:pass@127.0.0.1/feed.json",
	} {
		if _, _, err := FetchWithHeaders(ctx, blocked, 1024, nil); err == nil {
			t.Fatalf("blocked URL %q unexpectedly succeeded", blocked)
		}
	}

	// 2. Cross-host redirect strips sensitive auth headers.
	var gotAuth, gotAPIKey string
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAPIKey = r.Header.Get("apiKey")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/feed", http.StatusFound)
	}))
	defer redirectSrv.Close()

	body, _, err := FetchWithHeaders(ctx, redirectSrv.URL, 4096, map[string]string{
		"Authorization": "Bearer super-secret-token",
		"apiKey":        "nvd-secret-key",
	})
	if err != nil {
		t.Fatalf("FetchWithHeaders cross-host redirect: %v", err)
	}
	if string(body) != `{"ok":true}` {
		t.Fatalf("unexpected body %q", string(body))
	}
	if gotAuth != "" || gotAPIKey != "" {
		t.Fatalf("cross-host redirect leaked credentials: auth=%q apiKey=%q", gotAuth, gotAPIKey)
	}

	// 3. Redirect loop (>5 hops) fails closed.
	var loopURL string
	loopSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, loopURL, http.StatusFound)
	}))
	defer loopSrv.Close()
	loopURL = loopSrv.URL
	if _, _, err := FetchWithHeaders(ctx, loopSrv.URL, 4096, nil); err == nil {
		t.Fatal("expected redirect loop to fail closed")
	}

	// 4. Redirect to metadata host or HTTPS->HTTP downgrade fails closed.
	httpsInit, _ := url.Parse("https://feeds.example.test/data.json")
	check := validateIntelRedirect(httpsInit)
	downgradeReq, _ := http.NewRequest(http.MethodGet, "http://feeds.example.test/data.json", nil)
	if err := check(downgradeReq, []*http.Request{{}}); err == nil {
		t.Fatal("expected https-to-http redirect downgrade to fail closed")
	}
	metaReq, _ := http.NewRequest(http.MethodGet, "https://169.254.169.254/latest", nil)
	if err := check(metaReq, []*http.Request{{}}); err == nil {
		t.Fatal("expected redirect to metadata IP to fail closed")
	}
}
