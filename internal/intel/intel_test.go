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

func TestFetchPaginatedGitHubAdvisories(t *testing.T) {
	ctx := context.Background()

	// 1. Merges multiple pages across RFC 5988 rel="next" headers and validates via ParseGHSA.
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("page") {
		case "", "1":
			w.Header().Set("Last-Modified", "Mon, 07 Dec 2026 00:00:00 GMT")
			w.Header().Set("X-RateLimit-Remaining", "58")
			w.Header().Set("Link", `<`+srvURL+`/advisories?page=2>; rel="next"`)
			_, _ = w.Write([]byte(`[{"ghsa_id":"GHSA-1111-1111-1111","cve_id":"CVE-2026-1001","summary":"p1","severity":"high","html_url":"https://github.com/advisories/GHSA-1111-1111-1111","updated_at":"2026-12-01T00:00:00Z"}]`))
		case "2":
			w.Header().Set("X-RateLimit-Remaining", "57")
			w.Header().Set("Link", `<`+srvURL+`/advisories?page=1>; rel="prev", <`+srvURL+`/advisories?page=3>; rel="next"`)
			_, _ = w.Write([]byte(`[{"ghsa_id":"GHSA-2222-2222-2222","cve_id":"CVE-2026-1002","summary":"p2","severity":"medium","html_url":"https://github.com/advisories/GHSA-2222-2222-2222","updated_at":"2026-12-02T00:00:00Z"}]`))
		case "3":
			w.Header().Set("X-RateLimit-Remaining", "56")
			_, _ = w.Write([]byte(`[{"ghsa_id":"GHSA-3333-3333-3333","cve_id":"CVE-2026-1003","summary":"p3","severity":"low","html_url":"https://github.com/advisories/GHSA-3333-3333-3333","updated_at":"2026-12-03T00:00:00Z"}]`))
		default:
			t.Fatalf("unexpected page %q", r.URL.RawQuery)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	merged, lastMod, err := FetchPaginatedGitHubAdvisories(ctx, srv.URL+"/advisories?page=1", 1<<20, nil, 10)
	if err != nil {
		t.Fatalf("FetchPaginatedGitHubAdvisories: %v", err)
	}
	if lastMod == "" {
		t.Fatal("expected Last-Modified from first page")
	}
	items, _, err := ParseGHSA(merged, 100)
	if err != nil {
		t.Fatalf("ParseGHSA merged: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 merged GHSA items, got %d", len(items))
	}

	// 2. Stops gracefully when X-RateLimit-Remaining hits 0 even if rel="next" is present.
	var hitPage2 bool
	var rateSrvURL string
	rateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "2" {
			hitPage2 = true
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("Link", `<`+rateSrvURL+`/advisories?page=2>; rel="next"`)
		_, _ = w.Write([]byte(`[{"ghsa_id":"GHSA-4444-4444-4444","summary":"p1","severity":"high"}]`))
	}))
	defer rateSrv.Close()
	rateSrvURL = rateSrv.URL

	rateMerged, _, err := FetchPaginatedGitHubAdvisories(ctx, rateSrv.URL+"/advisories?page=1", 1<<20, nil, 10)
	if err != nil {
		t.Fatalf("expected graceful stop on X-RateLimit-Remaining=0, got %v", err)
	}
	if hitPage2 {
		t.Fatal("expected fetcher not to request page 2 after X-RateLimit-Remaining=0")
	}
	rateItems, _, err := ParseGHSA(rateMerged, 100)
	if err != nil || len(rateItems) != 1 {
		t.Fatalf("expected 1 partial item, got len=%d err=%v", len(rateItems), err)
	}

	// 3. Rejects cross-host rel="next" pagination links.
	crossSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "50")
		w.Header().Set("Link", `<https://evil.example.test/advisories?page=2>; rel="next"`)
		_, _ = w.Write([]byte(`[{"ghsa_id":"GHSA-5555-5555-5555","summary":"p1","severity":"high"}]`))
	}))
	defer crossSrv.Close()

	if _, _, err := FetchPaginatedGitHubAdvisories(ctx, crossSrv.URL+"/advisories", 1<<20, nil, 10); err == nil {
		t.Fatal("expected cross-host pagination Link to be rejected")
	}
}
