//go:build dbtest

package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
)

func TestGitHubAppRegisterReconcileAndStatusDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))

	var installCount atomic.Int32
	var renamed atomic.Bool
	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			http.Error(w, "missing bearer", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/app":
			slug := "hexu-initial"
			name := "hexu-initial"
			if renamed.Load() {
				slug = "hexu-polished"
				name = "HEXU — TDvorak"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       6077904,
				"slug":     slug,
				"name":     name,
				"html_url": "https://github.com/apps/" + slug,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/app/installations":
			if installCount.Load() == 0 {
				_ = json.NewEncoder(w).Encode([]any{})
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id":                   424242,
				"repository_selection": "selected",
				"permissions":          map[string]string{"contents": "read", "metadata": "read"},
				"events":               []string{"push", "repository"},
				"account":              map[string]string{"login": "Dvorinka", "type": "User"},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghMock.Close()

	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	srv := New(&config.Config{
		Env:           "development",
		SessionTTL:    time.Hour,
		PublicBaseURL: "https://hexu.example.invalid",
		GitHubAPIURL:  ghMock.URL,
	}, st, cipher, zap.NewNop(), nil)

	sess := sessionCookieFromLogin(t, srv, owner.Email, password)

	// Mint read+write token (without admin scope) and read-only token for RBAC tests.
	mintRW := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "rw-tok", "scopes": []string{"read", "write"},
	}, nil, sess)
	if mintRW.Code != http.StatusCreated {
		t.Fatalf("mint rw token status=%d body=%s", mintRW.Code, mintRW.Body.String())
	}
	var rwResp, roResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(mintRW.Body.Bytes(), &rwResp)
	rwAuth := map[string]string{"Authorization": "Bearer " + rwResp.Token}

	mintRO := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "ro-tok", "scopes": []string{"read"},
	}, nil, sess)
	if mintRO.Code != http.StatusCreated {
		t.Fatalf("mint ro token status=%d body=%s", mintRO.Code, mintRO.Body.String())
	}
	_ = json.Unmarshal(mintRO.Body.Bytes(), &roResp)
	roAuth := map[string]string{"Authorization": "Bearer " + roResp.Token}

	// Non-admin-scoped token must be rejected from POST /github-app/register.
	deniedReg := doJSONRequest(srv, http.MethodPost, "/api/v1/github-app/register", map[string]any{
		"app_id": 6077904, "private_key_pem": pemText,
	}, rwAuth)
	if deniedReg.Code != http.StatusForbidden || apiErrorCode(t, deniedReg) != "insufficient_scope" {
		t.Fatalf("rw token register status=%d body=%s, want 403 insufficient_scope", deniedReg.Code, deniedReg.Body.String())
	}

	// Invalid PEM fails closed with 400.
	badPEM := doJSONRequest(srv, http.MethodPost, "/api/v1/github-app/register", map[string]any{
		"app_id": 6077904, "private_key_pem": "not-a-pem",
	}, nil, sess)
	if badPEM.Code != http.StatusBadRequest || apiErrorCode(t, badPEM) != "invalid_private_key" {
		t.Fatalf("invalid PEM register status=%d body=%s, want 400 invalid_private_key", badPEM.Code, badPEM.Body.String())
	}

	// Register app with zero live installations -> setup_pending connection created.
	regRec := doJSONRequest(srv, http.MethodPost, "/api/v1/github-app/register", map[string]any{
		"app_id": 6077904, "private_key_pem": pemText, "webhook_secret": "whsec_test_123",
	}, nil, sess)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s, want 201", regRec.Code, regRec.Body.String())
	}
	var regPayload struct {
		App struct {
			ID               string `json:"id"`
			Slug             string `json:"slug"`
			InstallURL       string `json:"install_url"`
			SettingsURL      string `json:"settings_url"`
			WebhookURL       string `json:"webhook_url"`
			HasWebhookSecret bool   `json:"has_webhook_secret"`
		} `json:"app"`
		Connections []struct {
			Status string `json:"status"`
		} `json:"connections"`
	}
	if err := json.Unmarshal(regRec.Body.Bytes(), &regPayload); err != nil {
		t.Fatalf("decode register payload: %v", err)
	}
	if regPayload.App.Slug != "hexu-initial" || !regPayload.App.HasWebhookSecret ||
		regPayload.App.WebhookURL != "https://hexu.example.invalid/api/v1/webhooks/github" ||
		regPayload.App.InstallURL != "https://github.com/apps/hexu-initial/installations/new" ||
		len(regPayload.Connections) != 1 || regPayload.Connections[0].Status != "setup_pending" {
		t.Fatalf("unexpected register payload: %+v", regPayload)
	}

	// Read-only token cannot reconcile; write-scoped admin token CAN reconcile.
	roRec := doJSONRequest(srv, http.MethodPost, "/api/v1/github-app/reconcile", map[string]any{}, roAuth)
	if roRec.Code != http.StatusForbidden {
		t.Fatalf("ro reconcile status=%d, want 403", roRec.Code)
	}

	// Simulate app rename/polish + installation on GitHub, then reconcile with read+write token.
	renamed.Store(true)
	installCount.Store(1)
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/github-app/reconcile", nil, rwAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("reconcile status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var recPayload struct {
		InstallationsDiscovered int `json:"installations_discovered"`
		Apps                    []struct {
			Slug       string `json:"slug"`
			Name       string `json:"name"`
			InstallURL string `json:"install_url"`
		} `json:"apps"`
		Connections []struct {
			Status         string `json:"status"`
			InstallationID *int64 `json:"installation_id"`
			AccountLogin   string `json:"account_login"`
		} `json:"connections"`
		Jobs []struct {
			Type string `json:"type"`
		} `json:"jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &recPayload); err != nil {
		t.Fatalf("decode reconcile response: %v", err)
	}
	if recPayload.InstallationsDiscovered != 1 || len(recPayload.Apps) != 1 ||
		recPayload.Apps[0].Slug != "hexu-polished" || recPayload.Apps[0].Name != "HEXU — TDvorak" ||
		len(recPayload.Connections) != 1 || recPayload.Connections[0].Status != "installed" ||
		recPayload.Connections[0].InstallationID == nil || *recPayload.Connections[0].InstallationID != 424242 ||
		recPayload.Connections[0].AccountLogin != "Dvorinka" ||
		len(recPayload.Jobs) != 1 || recPayload.Jobs[0].Type != "connection.sync" {
		t.Fatalf("unexpected reconcile response: %+v", recPayload)
	}

	// Status reflects updated slug, install URL, and connected installation.
	stRec := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/status", nil, roAuth)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /github-app/status code=%d body=%s", stRec.Code, stRec.Body.String())
	}
	if !strings.Contains(stRec.Body.String(), `"hexu-polished"`) || !strings.Contains(stRec.Body.String(), `"Dvorinka"`) {
		t.Fatalf("expected updated app metadata and connection in status: %s", stRec.Body.String())
	}
}
