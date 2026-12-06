package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestConnectWithTokenFileSavesMode0600Config(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)

	tokFile := filepath.Join(t.TempDir(), "hexu.token")
	if err := os.WriteFile(tokFile, []byte("hexu_mk_testtoken123\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/auth/me" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer hexu_mk_testtoken123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"user": map[string]string{"email": "owner@example.invalid", "role": "owner"},
		})
	}))
	defer srv.Close()

	if err := runConnect([]string{"--url", srv.URL, "--token-file", tokFile}); err != nil {
		t.Fatalf("runConnect --token-file: %v", err)
	}

	cfgPath := filepath.Join(cfgHome, "hexu", "config.json")
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat config.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config.json mode = %o, want 0600", info.Mode().Perm())
	}
	loaded := loadCLIConfig()
	if loaded.URL != srv.URL || loaded.Token != "hexu_mk_testtoken123" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}
}

func TestGitHubAppCLIConnectReconcileSyncAndDisconnect(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)

	origInterval := githubAppPollInterval
	origTimeout := githubAppPollTimeout
	githubAppPollInterval = 5 * time.Millisecond
	githubAppPollTimeout = time.Second
	defer func() {
		githubAppPollInterval = origInterval
		githubAppPollTimeout = origTimeout
	}()

	var reconcileCalls atomic.Int32
	var syncCalled, disconnectCalled atomic.Bool
	connID := "11111111-1111-4111-8111-111111111111"
	appID := "22222222-2222-4222-8222-222222222222"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		appView := map[string]any{
			"id": appID, "app_id": 6077904, "slug": "hexu-tdvorak", "name": "HEXU",
			"html_url":           "https://github.com/apps/hexu-tdvorak",
			"install_url":        "https://github.com/apps/hexu-tdvorak/installations/new",
			"settings_url":       "https://github.com/settings/apps/hexu-tdvorak",
			"webhook_url":        "https://hexu.example.invalid/api/v1/webhooks/github",
			"has_webhook_secret": true,
		}
		installedConn := map[string]any{
			"id": connID, "provider": "github", "status": "installed",
			"installation_id": 777, "account_login": "Dvorinka", "repository_selection": "selected",
		}
		pendingConn := map[string]any{
			"id": connID, "provider": "github", "status": "setup_pending",
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/github-app/status":
			conns := []any{pendingConn}
			if reconcileCalls.Load() >= 2 {
				conns = []any{installedConn}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"apps": []any{appView}, "connections": conns})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/github-app/reconcile":
			n := reconcileCalls.Add(1)
			if n < 2 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"apps": []any{appView}, "installations_discovered": 0, "connections": []any{pendingConn}, "jobs": []any{},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"apps": []any{appView}, "installations_discovered": 1, "connections": []any{installedConn},
				"jobs": []any{map[string]string{"id": "33333333-3333-4333-8333-333333333333", "type": "connection.sync", "status": "queued"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/github-app/register":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode register body: %v", err)
			}
			if int(body["app_id"].(float64)) != 6077904 || !strings.Contains(body["private_key_pem"].(string), "BEGIN RSA PRIVATE KEY") {
				t.Fatalf("unexpected register payload: %+v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"app": appView, "connections": []any{installedConn}, "jobs": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/connections/"+connID+"/sync":
			syncCalled.Store(true)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"job": map[string]string{"id": "44444444-4444-4444-8444-444444444444", "status": "queued"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/connections/"+connID:
			disconnectCalled.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	if err := saveProfileConfig("default", srv.URL, "test-tok"); err != nil {
		t.Fatalf("saveProfileConfig: %v", err)
	}

	if err := runGitHubApp([]string{"status", "--json"}); err != nil {
		t.Fatalf("github-app status: %v", err)
	}
	if err := runGitHubApp([]string{"connect", "--no-browser"}); err != nil {
		t.Fatalf("github-app connect smart poll: %v", err)
	}
	if reconcileCalls.Load() < 2 {
		t.Fatalf("expected polling reconcile >= 2 calls, got %d", reconcileCalls.Load())
	}

	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	pemPath := filepath.Join(t.TempDir(), "app.pem")
	_ = os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}), 0o600)
	if err := runGitHubApp([]string{"connect", "--app-id", "6077904", "--pem-file", pemPath, "--no-wait"}); err != nil {
		t.Fatalf("github-app direct connect: %v", err)
	}

	if err := runGitHubApp([]string{"sync", "--json"}); err != nil {
		t.Fatalf("github-app sync: %v", err)
	}
	if !syncCalled.Load() {
		t.Fatal("expected sync endpoint call")
	}

	if err := runGitHubApp([]string{"disconnect", connID}); err != nil {
		t.Fatalf("github-app disconnect: %v", err)
	}
	if !disconnectCalled.Load() {
		t.Fatal("expected disconnect endpoint call")
	}
}
