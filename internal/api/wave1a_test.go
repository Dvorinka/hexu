package api

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestGzipMiddlewareCompressesLargeJSONOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{}
	r := gin.New()
	r.Use(s.gzipMiddleware(), s.staticCacheHeaders())
	r.GET("/big", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"payload": strings.Repeat("x", 4096)})
	})
	r.GET("/small", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	r.GET("/assets/app.js", func(c *gin.Context) {
		c.Data(http.StatusOK, "application/javascript", []byte(strings.Repeat("y", 2048)))
	})

	big := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/big", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	r.ServeHTTP(big, req)
	if big.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("big json Content-Encoding=%q, want gzip", big.Header().Get("Content-Encoding"))
	}
	if !strings.Contains(big.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("Vary=%q, want Accept-Encoding", big.Header().Get("Vary"))
	}
	gr, err := gzip.NewReader(bytes.NewReader(big.Body.Bytes()))
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	plain, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(plain), strings.Repeat("x", 4096)) {
		t.Fatalf("decompressed body mismatch (len=%d)", len(plain))
	}

	small := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/small", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	r.ServeHTTP(small, req)
	if small.Header().Get("Content-Encoding") != "" {
		t.Fatalf("small json must pass through uncompressed, got %q", small.Header().Get("Content-Encoding"))
	}

	noAccept := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/big", nil)
	r.ServeHTTP(noAccept, req)
	if noAccept.Header().Get("Content-Encoding") != "" {
		t.Fatalf("response without Accept-Encoding gzip must stay plain, got %q", noAccept.Header().Get("Content-Encoding"))
	}

	asset := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	r.ServeHTTP(asset, req)
	if got := asset.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("asset Cache-Control=%q", got)
	}
}

func TestWebhookSecretCacheInvalidation(t *testing.T) {
	s := &Server{}
	s.webhookSecretCache = []webhookSecret{{value: "secret", slug: "app"}}
	s.invalidateWebhookSecretCache()
	if s.webhookSecretCache != nil {
		t.Fatalf("expected cache cleared, got %+v", s.webhookSecretCache)
	}
}
