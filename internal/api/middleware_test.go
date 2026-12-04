package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestTokenScopeParsing(t *testing.T) {
	c := &gin.Context{}
	raw := json.RawMessage(`["read","write"]`)
	c.Set(ctxAPIScopes, raw)
	if !hasTokenScope(c, "read") || !hasTokenScope(c, "write") || hasTokenScope(c, "admin") {
		t.Fatal("token scopes were not enforced exactly")
	}
	c.Set(ctxAPIScopes, json.RawMessage(`not-json`))
	if hasTokenScope(c, "read") {
		t.Fatal("malformed scopes granted access")
	}
}

func TestRequireScopeOnlyConstrainsAPITokens(t *testing.T) {
	gin.SetMode(gin.TestMode)
	server := &Server{}
	router := gin.New()
	router.GET("/", func(c *gin.Context) {
		c.Set(ctxAuthKind, "session")
	}, server.requireScope("read"), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("session was incorrectly constrained: %d", recorder.Code)
	}
}
