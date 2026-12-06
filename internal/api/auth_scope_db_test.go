//go:build dbtest

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/store"
)

func seedAuthOrgUser(t *testing.T, st *store.Store, ctx context.Context, password string) store.User {
	t.Helper()
	suffix := uuid.NewString()[:8]
	pwHash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user, err := st.Bootstrap(ctx, "api-org-"+suffix, "API Org "+suffix, "api-"+suffix+"@example.invalid", "API User", pwHash)
	if err != nil {
		t.Fatalf("Bootstrap auth user: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, `DELETE FROM orgs WHERE id=$1`, user.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM users WHERE id=$1`, user.ID)
	})
	return user
}

func doJSONRequest(srv *Server, method, path string, body any, headers map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(rec, req)
	return rec
}

func sessionCookieFromLogin(t *testing.T, srv *Server, email, password string) *http.Cookie {
	t.Helper()
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":    email,
		"password": password,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/auth/login status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookie {
			return c
		}
	}
	t.Fatal("login response missing session cookie")
	return nil
}

func apiErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode error payload (%s): %v", rec.Body.String(), err)
	}
	return payload.Error.Code
}

func TestAPIAuthSessionTokenScopesIsolationAndCSRF(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	userA := seedAuthOrgUser(t, st, ctx, password)
	userB := seedAuthOrgUser(t, st, ctx, password)

	devSrv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, nil, zap.NewNop(), nil)

	// 1. Unauthenticated access must fail with 401.
	if rec := doJSONRequest(devSrv, http.MethodGet, "/api/v1/projects", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /projects status = %d, want 401", rec.Code)
	}

	// 2. Session login -> /auth/me 200 -> logout 204 -> /auth/me 401.
	sessCookie := sessionCookieFromLogin(t, devSrv, userA.Email, password)
	if rec := doJSONRequest(devSrv, http.MethodGet, "/api/v1/auth/me", nil, nil, sessCookie); rec.Code != http.StatusOK {
		t.Fatalf("authenticated GET /auth/me status = %d, want 200", rec.Code)
	}
	if rec := doJSONRequest(devSrv, http.MethodPost, "/api/v1/auth/logout", nil, nil, sessCookie); rec.Code != http.StatusNoContent {
		t.Fatalf("POST /auth/logout status = %d, want 204", rec.Code)
	}
	if rec := doJSONRequest(devSrv, http.MethodGet, "/api/v1/auth/me", nil, nil, sessCookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("logged-out GET /auth/me status = %d, want 401", rec.Code)
	}

	// 3. Read-only API token enforcement & revocation.
	sessCookie = sessionCookieFromLogin(t, devSrv, userA.Email, password)
	mintRead := doJSONRequest(devSrv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name":   "readonly-dbtest",
		"scopes": []string{"read"},
	}, nil, sessCookie)
	if mintRead.Code != http.StatusCreated {
		t.Fatalf("mint read token status = %d, want 201; body=%s", mintRead.Code, mintRead.Body.String())
	}
	var readTokenResp struct {
		Token  string `json:"token"`
		Record struct {
			ID uuid.UUID `json:"id"`
		} `json:"record"`
	}
	if err := json.Unmarshal(mintRead.Body.Bytes(), &readTokenResp); err != nil {
		t.Fatalf("decode read token response: %v", err)
	}
	readAuth := map[string]string{"Authorization": "Bearer " + readTokenResp.Token}

	if rec := doJSONRequest(devSrv, http.MethodGet, "/api/v1/projects", nil, readAuth); rec.Code != http.StatusOK {
		t.Fatalf("read token GET /projects status = %d, want 200", rec.Code)
	}
	if rec := doJSONRequest(devSrv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{"name": "blocked"}, readAuth); rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "insufficient_scope" {
		t.Fatalf("read token POST /auth/tokens status=%d body=%s, want 403 insufficient_scope", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(devSrv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name":         "blocked-worker",
		"capabilities": map[string]any{"scan_types": []string{"dependency-vulnerabilities"}},
	}, readAuth); rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "insufficient_scope" {
		t.Fatalf("read token POST /scan-workers status=%d body=%s, want 403 insufficient_scope", rec.Code, rec.Body.String())
	}

	// 4. Write-scoped API token must be blocked from minting admin scopes.
	mintWrite := doJSONRequest(devSrv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name":   "rw-dbtest",
		"scopes": []string{"read", "write"},
	}, nil, sessCookie)
	if mintWrite.Code != http.StatusCreated {
		t.Fatalf("mint rw token status = %d, want 201", mintWrite.Code)
	}
	var rwTokenResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(mintWrite.Body.Bytes(), &rwTokenResp); err != nil {
		t.Fatalf("decode rw token: %v", err)
	}
	if rec := doJSONRequest(devSrv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name":   "escalate",
		"scopes": []string{"admin"},
	}, map[string]string{"Authorization": "Bearer " + rwTokenResp.Token}); rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "scope_escalation" {
		t.Fatalf("scope escalation status=%d body=%s, want 403 scope_escalation", rec.Code, rec.Body.String())
	}

	// Revoke read token and assert subsequent bearer auth fails with 401.
	if rec := doJSONRequest(devSrv, http.MethodDelete, "/api/v1/auth/tokens/"+readTokenResp.Record.ID.String(), nil, nil, sessCookie); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /auth/tokens/:id status = %d, want 204", rec.Code)
	}
	if rec := doJSONRequest(devSrv, http.MethodGet, "/api/v1/projects", nil, readAuth); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token GET /projects status = %d, want 401", rec.Code)
	}

	// 5. Cross-org job isolation: org A cannot inspect org B's job.
	jobB, err := st.EnqueueJob(ctx, userB.OrgID, nil, "dbtest.isolation", json.RawMessage(`{}`), 100)
	if err != nil {
		t.Fatalf("enqueue org B job: %v", err)
	}
	if rec := doJSONRequest(devSrv, http.MethodGet, "/api/v1/jobs/"+jobB.ID.String(), nil, nil, sessCookie); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-org GET /jobs/:id status = %d, want 404", rec.Code)
	}

	// 6. Production Origin/CSRF enforcement on session-authenticated mutations.
	prodSrv := New(&config.Config{
		Env:            "production",
		SessionTTL:     time.Hour,
		AllowedOrigins: []string{"https://hexu.example"},
	}, st, nil, zap.NewNop(), nil)
	if rec := doJSONRequest(prodSrv, http.MethodPost, "/api/v1/auth/logout", nil, map[string]string{
		"Origin": "https://evil.example",
	}, sessCookie); rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "csrf" {
		t.Fatalf("production disallowed Origin status=%d body=%s, want 403 csrf", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(prodSrv, http.MethodPost, "/api/v1/auth/logout", nil, nil, sessCookie); rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "csrf" {
		t.Fatalf("production missing Origin status=%d body=%s, want 403 csrf", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(prodSrv, http.MethodPost, "/api/v1/auth/logout", nil, map[string]string{
		"Origin": "https://hexu.example",
	}, sessCookie); rec.Code != http.StatusNoContent {
		t.Fatalf("production allowed Origin logout status = %d, want 204; body=%s", rec.Code, rec.Body.String())
	}
}
