package intel

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func gzipEPSS(t *testing.T, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestEPSSParserPull(t *testing.T) {
	data := gzipEPSS(t, "#model_version:1.0\ncve,epss,percentile\nCVE-2026-0001,0.5,0.9\nCVE-2026-0002,0.1,0.2\n")
	parser, err := NewEPSSParser(bytes.NewReader(data), 100)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for {
		item, ok, err := parser.Next()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		ids = append(ids, item.ExternalID)
	}
	if strings.Join(ids, ",") != "CVE-2026-0001,CVE-2026-0002" {
		t.Fatalf("ids=%v", ids)
	}
	if parser.Revision() != "model_version:1.0" {
		t.Fatalf("revision=%q", parser.Revision())
	}
	// The batch wrapper still agrees with the pull parser.
	items, _, err := ParseEPSS(data, 100)
	if err != nil || len(items) != 2 {
		t.Fatalf("ParseEPSS len=%d err=%v", len(items), err)
	}
}

func TestOSVArchiveParserPullFromReaderAt(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for id, body := range map[string]string{
		"GHSA-a.json":    `{"id":"GHSA-aaaa-bbbb-cccc","summary":"one"}`,
		"GO-b.json":      `{"id":"GO-2026-0001","summary":"two","aliases":["CVE-2026-0001"]}`,
		"withdrawn.json": `{"id":"GHSA-dddd-eeee-ffff","withdrawn":"2026-01-01T00:00:00Z"}`,
		"skip.txt":       `not json`,
	} {
		w, err := zw.Create(id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	parser, ok, err := NewArchiveParserForSource(OSVKey, bytes.NewReader(buf.Bytes()), int64(buf.Len()), 100)
	if err != nil || !ok {
		t.Fatalf("NewArchiveParserForSource ok=%v err=%v", ok, err)
	}
	var ids []string
	for {
		item, has, err := parser.Next()
		if err != nil {
			t.Fatal(err)
		}
		if !has {
			break
		}
		ids = append(ids, item.ExternalID)
	}
	if len(ids) != 2 {
		t.Fatalf("expected 2 active entries (withdrawn skipped), got %v", ids)
	}
}

func TestFetchToSpoolHashAndEtag(t *testing.T) {
	body := []byte("feed-body")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	spool, notModified, err := FetchToSpool(context.Background(), srv.URL, 1<<20, nil)
	if err != nil || notModified || spool == nil {
		t.Fatalf("spool=%v notModified=%v err=%v", spool, notModified, err)
	}
	defer func() { _ = spool.Remove() }()
	sum := sha256.Sum256(body)
	if spool.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha=%q want %q", spool.SHA256, hex.EncodeToString(sum[:]))
	}
	if spool.ETag != `"v1"` || spool.Size != int64(len(body)) {
		t.Fatalf("etag=%q size=%d", spool.ETag, spool.Size)
	}

	_, notModified, err = FetchToSpool(context.Background(), srv.URL, 1<<20, map[string]string{"If-None-Match": `"v1"`})
	if err != nil || !notModified {
		t.Fatalf("expected 304 notModified, got %v %v", notModified, err)
	}
}

func TestFetchToSpoolRejectsOversize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0123456789abcdef"))
	}))
	defer srv.Close()
	spool, _, err := FetchToSpool(context.Background(), srv.URL, 4, nil)
	if err == nil || spool != nil {
		t.Fatalf("expected oversize error, spool=%v err=%v", spool, err)
	}
}
