//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
)

func TestAuthHardeningTokenScopesDaysAndPasswordCapsDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-hardprotect-pass-123"
	admin := seedAuthOrgUser(t, st, ctx, password)
	memberHash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	member, err := st.CreateOrgMember(ctx, admin.OrgID, "member-"+admin.OrgID.String()[:8]+"@example.invalid", "Org Member", memberHash, "member")
	if err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}

	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	srv := New(&config.Config{
		Env:           "development",
		SessionTTL:    time.Hour,
		PublicBaseURL: "http://localhost:18080",
	}, st, cipher, zap.NewNop(), nil)

	// 1. Member session cannot mint an admin-scoped token via POST /api/v1/auth/tokens.
	memberCookie := sessionCookieFromLogin(t, srv, member.Email, password)
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name":   "blocked-admin-scope",
		"scopes": []string{"read", "admin"},
	}, nil, memberCookie); rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "forbidden" {
		t.Fatalf("member minting admin scope status=%d body=%s, want 403 forbidden", rec.Code, rec.Body.String())
	}

	// 2. Days bounds check on both /auth/tokens and /auth/token.
	for _, badDays := range []int{-1, 366} {
		if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
			"name": "bad-days",
			"days": badDays,
		}, nil, memberCookie); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_body" {
			t.Fatalf("/auth/tokens days=%d status=%d body=%s, want 400 invalid_body", badDays, rec.Code, rec.Body.String())
		}
		if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/token", map[string]any{
			"email":    admin.Email,
			"password": password,
			"days":     badDays,
		}, nil); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_body" {
			t.Fatalf("/auth/token days=%d status=%d body=%s, want 400 invalid_body", badDays, rec.Code, rec.Body.String())
		}
	}

	// 3. cliToken enforces least-privilege scopes per role (member -> read/write only, admin -> includes admin).
	memberCLI := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/token", map[string]any{
		"email":    member.Email,
		"password": password,
		"name":     "member-cli",
	}, nil)
	if memberCLI.Code != http.StatusCreated {
		t.Fatalf("member /auth/token status = %d, want 201; body=%s", memberCLI.Code, memberCLI.Body.String())
	}
	var cliResp struct {
		Record struct {
			Scopes []string `json:"scopes"`
		} `json:"record"`
	}
	if err := json.Unmarshal(memberCLI.Body.Bytes(), &cliResp); err != nil {
		t.Fatalf("decode member cliToken: %v", err)
	}
	if slices.Contains(cliResp.Record.Scopes, "admin") || !slices.Contains(cliResp.Record.Scopes, "write") {
		t.Fatalf("unexpected member CLI scopes: %v", cliResp.Record.Scopes)
	}

	adminCLI := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/token", map[string]any{
		"email":    admin.Email,
		"password": password,
		"name":     "admin-cli",
	}, nil)
	if adminCLI.Code != http.StatusCreated {
		t.Fatalf("admin /auth/token status = %d, want 201", adminCLI.Code)
	}
	cliResp.Record.Scopes = nil
	if err := json.Unmarshal(adminCLI.Body.Bytes(), &cliResp); err != nil {
		t.Fatalf("decode admin cliToken: %v", err)
	}
	if !slices.Contains(cliResp.Record.Scopes, "admin") {
		t.Fatalf("expected admin CLI scopes to include admin, got %v", cliResp.Record.Scopes)
	}

	// 4. Unknown email and oversized password logins fail uniformly without error leak or crash.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email":    "nonexistent-" + admin.OrgID.String()[:8] + "@example.invalid",
		"password": "wrong-password-123",
	}, nil); rec.Code != http.StatusUnauthorized || apiErrorCode(t, rec) != "invalid_credentials" {
		t.Fatalf("unknown user login status=%d body=%s, want 401 invalid_credentials", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email":    admin.Email,
		"password": strings.Repeat("Z", auth.MaxPasswordBytes+10),
	}, nil); rec.Code != http.StatusUnauthorized || apiErrorCode(t, rec) != "invalid_credentials" {
		t.Fatalf("oversized password login status=%d body=%s, want 401 invalid_credentials", rec.Code, rec.Body.String())
	}

	// 5. Real /auth/device rate limit enforces 20 calls per IP and returns 429 on #21.
	for i := 0; i < 20; i++ {
		if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device", map[string]any{"client_name": "rate-test"}, nil); rec.Code != http.StatusCreated {
			t.Fatalf("device start #%d status=%d body=%s, want 201", i+1, rec.Code, rec.Body.String())
		}
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/device", map[string]any{"client_name": "rate-test"}, nil); rec.Code != http.StatusTooManyRequests || apiErrorCode(t, rec) != "rate_limited" {
		t.Fatalf("device start #21 status=%d body=%s, want 429 rate_limited", rec.Code, rec.Body.String())
	}
}
