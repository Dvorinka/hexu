//go:build dbtest

package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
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

func doRawGitHubWebhook(srv *Server, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(rec, req)
	return rec
}

func signTestGitHubWebhook(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestGitHubAppManifestInstallCallbackSharedTenantsAndWebhooksDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	ownerA := seedAuthOrgUser(t, st, ctx, password)
	ownerB := seedAuthOrgUser(t, st, ctx, password)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	privAlt, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey alt: %v", err)
	}
	pemAlt := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privAlt)}))

	const sharedAppNumID int64 = 6099001
	const sharedSlug = "hexu-shared-saas"
	const sharedWebhookSecret = "whsec_shared_saas_secret"

	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app-manifests/manifest_code_shared/conversions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":             sharedAppNumID,
				"slug":           sharedSlug,
				"name":           "HEXU Shared SaaS",
				"pem":            pemText,
				"webhook_secret": sharedWebhookSecret,
				"client_id":      "Iv_shared_client",
				"client_secret":  "sec_shared_client",
				"html_url":       "https://github.com/apps/" + sharedSlug,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/login/oauth/access_token":
			raw, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(raw))
			if vals.Get("client_id") != "Iv_shared_client" || vals.Get("client_secret") != "sec_shared_client" {
				t.Fatalf("unexpected oauth creds in exchange: %v", vals)
			}
			switch vals.Get("code") {
			case "orgb_owner_code":
				_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "ghu_orgb_owner"})
			case "attacker_code":
				_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "ghu_attacker"})
			default:
				http.Error(w, `{"error":"bad_verification_code"}`, http.StatusBadRequest)
			}
		case r.Method == http.MethodGet && r.URL.Path == "/user/installations":
			switch r.Header.Get("Authorization") {
			case "Bearer ghu_orgb_owner":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"total_count":   1,
					"installations": []map[string]any{{"id": 777002}},
				})
			case "Bearer ghu_attacker":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"total_count":   1,
					"installations": []map[string]any{{"id": 555001}},
				})
			default:
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}
		case r.Method == http.MethodGet && r.URL.Path == "/app":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       6099002,
				"slug":     "hexu-private-orga",
				"name":     "HEXU Private Org A",
				"html_url": "https://github.com/apps/hexu-private-orga",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/app/installations":
			// Only used when Org A reconciles private app or shared if wrongly called.
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"id":                   777002,
				"repository_selection": "selected",
				"permissions":          map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"},
				"events":               []string{"push", "repository"},
				"account":              map[string]string{"login": "acme-org-b", "type": "Organization"},
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/app/installations/777002":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                   777002,
				"repository_selection": "selected",
				"permissions":          map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"},
				"events":               []string{"push", "repository"},
				"account":              map[string]string{"login": "acme-org-b", "type": "Organization"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghMock.Close()

	secretKey := []byte("01234567890123456789012345678901")
	cipher, err := secrets.New(secretKey)
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	srv := New(&config.Config{
		Env:           "development",
		SecretKey:     secretKey,
		SessionTTL:    time.Hour,
		PublicBaseURL: "https://hexu.example.invalid",
		GitHubAPIURL:  ghMock.URL,
	}, st, cipher, zap.NewNop(), nil)

	sessA := sessionCookieFromLogin(t, srv, ownerA.Email, password)
	sessB := sessionCookieFromLogin(t, srv, ownerB.Email, password)

	// 1. Default 1-click manifest creates a private app with write permissions and OAuth setup_url.
	manPrivRec := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/manifest", nil, nil, sessA)
	if manPrivRec.Code != http.StatusOK {
		t.Fatalf("GET /github-app/manifest status=%d body=%s", manPrivRec.Code, manPrivRec.Body.String())
	}
	var manPriv struct {
		URL      string         `json:"url"`
		Manifest map[string]any `json:"manifest"`
	}
	_ = json.Unmarshal(manPrivRec.Body.Bytes(), &manPriv)
	if manPriv.Manifest["public"] != false ||
		manPriv.Manifest["request_oauth_on_install"] != true ||
		manPriv.Manifest["setup_url"] != "https://hexu.example.invalid/api/v1/github-app/install/callback" {
		t.Fatalf("unexpected private manifest: %+v", manPriv.Manifest)
	}
	permsMap, _ := manPriv.Manifest["default_permissions"].(map[string]any)
	if permsMap["contents"] != "write" || permsMap["issues"] != "write" || permsMap["pull_requests"] != "write" || permsMap["metadata"] != "read" {
		t.Fatalf("unexpected default_permissions: %+v", permsMap)
	}
	if !strings.Contains(manPriv.URL, "?state=") {
		t.Fatalf("manifest URL missing signed state: %q", manPriv.URL)
	}

	// 2. Shared manifest returns public=true and signed state.
	manSharedRec := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/manifest?shared=true", nil, nil, sessA)
	if manSharedRec.Code != http.StatusOK {
		t.Fatalf("GET /github-app/manifest?shared=true status=%d", manSharedRec.Code)
	}
	var manShared struct {
		URL      string         `json:"url"`
		Manifest map[string]any `json:"manifest"`
	}
	_ = json.Unmarshal(manSharedRec.Body.Bytes(), &manShared)
	if manShared.Manifest["public"] != true {
		t.Fatalf("shared manifest public = %v, want true", manShared.Manifest["public"])
	}
	parsedCreateURL, err := url.Parse(manShared.URL)
	if err != nil {
		t.Fatalf("parse create URL: %v", err)
	}
	manifestState := parsedCreateURL.Query().Get("state")

	// Tampered state rejected on manifest callback.
	badCB := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/callback?code=manifest_code_shared&state=tampered", nil, nil, sessA)
	if badCB.Code != http.StatusBadRequest || apiErrorCode(t, badCB) != "invalid_oauth_state" {
		t.Fatalf("tampered manifest callback status=%d body=%s", badCB.Code, badCB.Body.String())
	}

	// Valid manifest callback registers shared app + OAuth client creds and redirects with install state.
	cbRec := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/callback?code=manifest_code_shared&state="+url.QueryEscape(manifestState), nil, nil, sessA)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("manifest callback status=%d body=%s", cbRec.Code, cbRec.Body.String())
	}
	cbLoc := cbRec.Header().Get("Location")
	if !strings.HasPrefix(cbLoc, "https://github.com/apps/"+sharedSlug+"/installations/new?state=") {
		t.Fatalf("unexpected callback redirect location: %q", cbLoc)
	}

	// Register a separate private app without OAuth on Org A to verify isolation vs shared app.
	privRegRec := doJSONRequest(srv, http.MethodPost, "/api/v1/github-app/register", map[string]any{
		"app_id":          6099002,
		"private_key_pem": pemAlt,
		"reconcile":       false,
	}, nil, sessA)
	if privRegRec.Code != http.StatusCreated {
		t.Fatalf("register private app status=%d body=%s", privRegRec.Code, privRegRec.Body.String())
	}
	var privRegPayload struct {
		App struct {
			ID string `json:"id"`
		} `json:"app"`
	}
	_ = json.Unmarshal(privRegRec.Body.Bytes(), &privRegPayload)
	privAppUUID := privRegPayload.App.ID

	// Org B sees ONLY Org A's shared app (not Org A's private app).
	stBRec := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/status", nil, nil, sessB)
	if stBRec.Code != http.StatusOK {
		t.Fatalf("Org B status=%d body=%s", stBRec.Code, stBRec.Body.String())
	}
	var stB struct {
		Apps []struct {
			ID             string `json:"id"`
			Slug           string `json:"slug"`
			ConnectURL     string `json:"connect_url"`
			IsShared       bool   `json:"is_shared"`
			Public         bool   `json:"public"`
			HasOAuthClient bool   `json:"has_oauth_client"`
			OwnedByOrg     bool   `json:"owned_by_org"`
		} `json:"apps"`
		Connections []store.Connection `json:"connections"`
	}
	_ = json.Unmarshal(stBRec.Body.Bytes(), &stB)
	if len(stB.Apps) != 1 || stB.Apps[0].Slug != sharedSlug || !stB.Apps[0].IsShared ||
		!stB.Apps[0].Public || !stB.Apps[0].HasOAuthClient || stB.Apps[0].OwnedByOrg ||
		len(stB.Connections) != 0 {
		t.Fatalf("unexpected Org B status: %+v", stB)
	}
	sharedAppUUID := stB.Apps[0].ID

	// 3. Org B starts install via connect_url -> signed install state.
	instStartRec := doJSONRequest(srv, http.MethodGet, stB.Apps[0].ConnectURL, nil, nil, sessB)
	if instStartRec.Code != http.StatusFound {
		t.Fatalf("start install status=%d body=%s", instStartRec.Code, instStartRec.Body.String())
	}
	instStartURL, _ := url.Parse(instStartRec.Header().Get("Location"))
	installStateB := instStartURL.Query().Get("state")
	if installStateB == "" {
		t.Fatalf("expected state in install redirect: %q", instStartRec.Header().Get("Location"))
	}

	// setup_action=request redirects without error.
	reqOnly := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/install/callback?setup_action=request", nil, nil, sessB)
	if reqOnly.Code != http.StatusFound || reqOnly.Header().Get("Location") != "https://hexu.example.invalid/integrations?github_install=requested" {
		t.Fatalf("setup_action=request resp=%d loc=%q", reqOnly.Code, reqOnly.Header().Get("Location"))
	}

	// Org A cannot pass Org B's installStateB (user/org mismatch), nor omit code.
	crossState := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/install/callback?installation_id=777002&code=orgb_owner_code&state="+url.QueryEscape(installStateB), nil, nil, sessA)
	if crossState.Code != http.StatusBadRequest || apiErrorCode(t, crossState) != "invalid_oauth_state" {
		t.Fatalf("cross-org state status=%d body=%s", crossState.Code, crossState.Body.String())
	}
	noCode := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/install/callback?installation_id=777002&state="+url.QueryEscape(installStateB), nil, nil, sessB)
	if noCode.Code != http.StatusBadRequest || apiErrorCode(t, noCode) != "missing_oauth_code" {
		t.Fatalf("missing code status=%d body=%s", noCode.Code, noCode.Body.String())
	}

	// Attacker OAuth token lacking access to 777002 is rejected 403.
	deniedOwner := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/install/callback?installation_id=777002&code=attacker_code&state="+url.QueryEscape(installStateB), nil, nil, sessB)
	if deniedOwner.Code != http.StatusForbidden || apiErrorCode(t, deniedOwner) != "installation_ownership_unverified" {
		t.Fatalf("non-owner install status=%d body=%s", deniedOwner.Code, deniedOwner.Body.String())
	}

	// Unclaimed shared-app webhook BEFORE binding is recorded as ignored (org_id IS NULL) and leaks zero data into Org A!
	unclaimedBody := []byte(`{"action":"created","installation":{"id":999999,"repository_selection":"selected","account":{"login":"stranger","type":"User"}}}`)
	unclaimedDeliveryID := "deliv-unclaimed-" + uuid.NewString()
	unclaimedRec := doRawGitHubWebhook(srv, unclaimedBody, map[string]string{
		"X-Hub-Signature-256": signTestGitHubWebhook(sharedWebhookSecret, unclaimedBody),
		"X-GitHub-Delivery":   unclaimedDeliveryID,
		"X-GitHub-Event":      "installation",
	})
	if unclaimedRec.Code != http.StatusAccepted || !strings.Contains(unclaimedRec.Body.String(), `"ignored":true`) {
		t.Fatalf("unclaimed webhook status=%d body=%s", unclaimedRec.Code, unclaimedRec.Body.String())
	}
	var sharedOrgAConns int
	_ = st.Pool().QueryRow(ctx, `SELECT count(*) FROM connections WHERE org_id=$1 AND github_app_id=$2::uuid`, ownerA.OrgID, sharedAppUUID).Scan(&sharedOrgAConns)
	if sharedOrgAConns != 0 {
		t.Fatalf("Org A leaked %d shared-app connections on unclaimed shared webhook, want 0", sharedOrgAConns)
	}
	var unclaimedStatus string
	var unclaimedOrg *string
	if err := st.Pool().QueryRow(ctx, `SELECT status, org_id::text FROM webhook_deliveries WHERE delivery_id=$1`, unclaimedDeliveryID).Scan(&unclaimedStatus, &unclaimedOrg); err != nil {
		t.Fatalf("query unclaimed delivery: %v", err)
	}
	if unclaimedStatus != "ignored" || unclaimedOrg != nil {
		t.Fatalf("unclaimed delivery got status=%q org_id=%v, want ignored & NULL", unclaimedStatus, unclaimedOrg)
	}

	// Valid Org B install callback binds installation 777002 exclusively to Org B and queues connection.sync.
	bindRec := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/install/callback?installation_id=777002&code=orgb_owner_code&setup_action=install&state="+url.QueryEscape(installStateB), nil, nil, sessB)
	if bindRec.Code != http.StatusFound {
		t.Fatalf("valid install bind status=%d body=%s", bindRec.Code, bindRec.Body.String())
	}
	bindLoc := bindRec.Header().Get("Location")
	if !strings.Contains(bindLoc, "/integrations?connected=github") || !strings.Contains(bindLoc, "account=acme-org-b") {
		t.Fatalf("unexpected bind redirect location: %q", bindLoc)
	}

	// Re-install/hijack attempt by Org A on same installation 777002 fails 409 installation_already_claimed.
	instStartA := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/install?app_id="+sharedAppUUID, nil, nil, sessA)
	instStartURLA, _ := url.Parse(instStartA.Header().Get("Location"))
	installStateA := instStartURLA.Query().Get("state")
	hijackRec := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/install/callback?installation_id=777002&code=orgb_owner_code&state="+url.QueryEscape(installStateA), nil, nil, sessA)
	if hijackRec.Code != http.StatusConflict || apiErrorCode(t, hijackRec) != "installation_already_claimed" {
		t.Fatalf("duplicate installation claim status=%d body=%s", hijackRec.Code, hijackRec.Body.String())
	}

	// 4. Shared-app webhook for claimed installation 777002 routes ONLY to Org B!
	claimedPushBody := []byte(`{"ref":"refs/heads/main","after":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","repository":{"full_name":"acme-org-b/svc","default_branch":"main"},"installation":{"id":777002}}`)
	claimedDeliveryID := "deliv-claimed-" + uuid.NewString()
	claimedWebhook := doRawGitHubWebhook(srv, claimedPushBody, map[string]string{
		"X-Hub-Signature-256": signTestGitHubWebhook(sharedWebhookSecret, claimedPushBody),
		"X-GitHub-Delivery":   claimedDeliveryID,
		"X-GitHub-Event":      "push",
	})
	if claimedWebhook.Code != http.StatusAccepted || strings.Contains(claimedWebhook.Body.String(), `"ignored":true`) {
		t.Fatalf("claimed webhook status=%d body=%s", claimedWebhook.Code, claimedWebhook.Body.String())
	}
	var webhookOrg string
	if err := st.Pool().QueryRow(ctx, `SELECT org_id::text FROM webhook_deliveries WHERE delivery_id=$1`, claimedDeliveryID).Scan(&webhookOrg); err != nil {
		t.Fatalf("query claimed delivery org: %v", err)
	}
	if webhookOrg != ownerB.OrgID.String() {
		t.Fatalf("claimed webhook org = %s, want Org B (%s)", webhookOrg, ownerB.OrgID)
	}

	// 5. Reconcile isolation: Org A reconciling sharedAppUUID sees 0 installations; Org B sees its own 1 installation.
	recARec := doJSONRequest(srv, http.MethodPost, "/api/v1/github-app/reconcile", map[string]any{"app_id": sharedAppUUID, "sync": false}, nil, sessA)
	if recARec.Code != http.StatusOK {
		t.Fatalf("Org A reconcile status=%d body=%s", recARec.Code, recARec.Body.String())
	}
	var recA struct {
		InstallationsDiscovered int `json:"installations_discovered"`
	}
	_ = json.Unmarshal(recARec.Body.Bytes(), &recA)
	if recA.InstallationsDiscovered != 0 {
		t.Fatalf("Org A discovered %d shared installations, want 0", recA.InstallationsDiscovered)
	}

	recBRec := doJSONRequest(srv, http.MethodPost, "/api/v1/github-app/reconcile", map[string]any{"app_id": sharedAppUUID, "sync": false}, nil, sessB)
	if recBRec.Code != http.StatusOK {
		t.Fatalf("Org B reconcile status=%d body=%s", recBRec.Code, recBRec.Body.String())
	}
	var recB struct {
		InstallationsDiscovered int `json:"installations_discovered"`
	}
	_ = json.Unmarshal(recBRec.Body.Bytes(), &recB)
	if recB.InstallationsDiscovered != 1 {
		t.Fatalf("Org B discovered %d shared installations, want 1", recB.InstallationsDiscovered)
	}

	// 6. PATCH & DELETE RBAC.
	nonOwnerPatch := doJSONRequest(srv, http.MethodPatch, "/api/v1/github-app/"+sharedAppUUID, map[string]any{"is_shared": false}, nil, sessB)
	if nonOwnerPatch.Code != http.StatusNotFound {
		t.Fatalf("non-owner PATCH status=%d, want 404", nonOwnerPatch.Code)
	}
	shareWithoutOAuth := doJSONRequest(srv, http.MethodPatch, "/api/v1/github-app/"+privAppUUID, map[string]any{"is_shared": true}, nil, sessA)
	if shareWithoutOAuth.Code != http.StatusBadRequest || apiErrorCode(t, shareWithoutOAuth) != "oauth_required_for_shared_app" {
		t.Fatalf("share without OAuth status=%d body=%s", shareWithoutOAuth.Code, shareWithoutOAuth.Body.String())
	}
	unshare := doJSONRequest(srv, http.MethodPatch, "/api/v1/github-app/"+sharedAppUUID, map[string]any{"is_shared": false}, nil, sessA)
	if unshare.Code != http.StatusOK {
		t.Fatalf("unshare PATCH status=%d body=%s", unshare.Code, unshare.Body.String())
	}
	stBAfterUnshare := doJSONRequest(srv, http.MethodGet, "/api/v1/github-app/status", nil, nil, sessB)
	if strings.Contains(stBAfterUnshare.Body.String(), sharedSlug) {
		t.Fatalf("Org B still sees unshared app: %s", stBAfterUnshare.Body.String())
	}
	nonOwnerDel := doJSONRequest(srv, http.MethodDelete, "/api/v1/github-app/"+privAppUUID, nil, nil, sessB)
	if nonOwnerDel.Code != http.StatusNotFound {
		t.Fatalf("non-owner DELETE status=%d, want 404", nonOwnerDel.Code)
	}
	ownerDel := doJSONRequest(srv, http.MethodDelete, "/api/v1/github-app/"+privAppUUID, nil, nil, sessA)
	if ownerDel.Code != http.StatusNoContent {
		t.Fatalf("owner DELETE status=%d body=%s", ownerDel.Code, ownerDel.Body.String())
	}
}
