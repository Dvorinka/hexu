//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/grypescanner"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
)

const registryBrokerSecret = "ghcr-token-value-for-broker-test"

// TestRegistryCredentialBrokerDB proves brokered registry credentials flow:
// a container scan queued with brokered-read-only isolation lets the
// claiming worker obtain the decrypted registry secret scoped to its run
// (grant row + audit without the secret), revoke it, and that non-brokered
// runs are refused.
func TestRegistryCredentialBrokerDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	_ = sessionCookieFromLogin(t, srv, user.Email, password)

	secCT, secNonce, err := cipher.Encrypt(registryBrokerSecret)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := st.CreateRegistryConnection(ctx, store.RegistryConnection{
		OrgID: user.OrgID, Name: "ghcr", RegistryURL: "https://ghcr.io", Username: "robot",
		SecretCiphertext: secCT, SecretNonce: secNonce,
	})
	if err != nil {
		t.Fatalf("CreateRegistryConnection: %v", err)
	}
	slug := "regbroker-" + uuid.NewString()[:6]
	proj, err := st.UpsertProject(ctx, store.Project{
		OrgID: user.OrgID, Slug: slug, Name: slug, Provider: "registry",
		RepoFullName: "ghcr.io/owner/app", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}

	digest := "sha256:" + strings.Repeat("ab", 32)
	engine := scancontract.EngineSpec{Name: "grype", Version: grypescanner.PinnedVersion, ConfigSHA256: grypescanner.DefaultConfigSHA256}

	queue := func(mode string) store.ScanRequest {
		isolation := grypescanner.ImageIsolation("ghcr.io")
		isolation.CredentialMode = mode
		stored, err := srv.queueContainerImageScan(ctx, user, proj.ID, digest, "ghcr.io/owner/app", scancontract.ScanContainerVulnerabilities, engine, isolation)
		if err != nil {
			t.Fatalf("queueContainerImageScan(%s): %v", mode, err)
		}
		return stored
	}
	brokeredReq := queue("brokered-read-only")

	regRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name":         "regbroker-worker-" + uuid.NewString()[:6],
		"capabilities": map[string]any{"scan_types": []string{string(scancontract.ScanContainerVulnerabilities)}},
		"pool":         "default", "max_concurrency": 2,
	}, nil, nil)
	// Registration requires an owner session cookie; redo with cookie if needed.
	if regRec.Code != http.StatusCreated {
		cookie := sessionCookieFromLogin(t, srv, user.Email, password)
		regRec = doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
			"name":         "regbroker-worker-" + uuid.NewString()[:6],
			"capabilities": map[string]any{"scan_types": []string{string(scancontract.ScanContainerVulnerabilities)}},
			"pool":         "default", "max_concurrency": 2,
		}, nil, cookie)
	}
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register scan worker = %d: %s", regRec.Code, regRec.Body.String())
	}
	var regResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)
	auth := map[string]string{"Authorization": "Bearer " + regResp.Token}

	claim := func() scancontract.WorkEnvelope {
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/claim", nil, auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("claim = %d: %s", rec.Code, rec.Body.String())
		}
		var claimed struct {
			Work *scancontract.WorkEnvelope `json:"work"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &claimed)
		if claimed.Work == nil {
			t.Fatal("claim returned no work")
		}
		return *claimed.Work
	}

	work := claim()
	if work.ScanRequestID != brokeredReq.ID {
		t.Fatalf("claimed request %s, want brokered %s", work.ScanRequestID, brokeredReq.ID)
	}
	if work.Isolation.CredentialMode != "brokered-read-only" {
		t.Fatalf("envelope credential_mode=%q, want brokered-read-only", work.Isolation.CredentialMode)
	}

	// Issue: worker receives the decrypted secret scoped to this run.
	issueRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+work.ScanRunID.String()+"/registry-credential", map[string]any{}, auth)
	if issueRec.Code != http.StatusCreated {
		t.Fatalf("issue registry credential = %d: %s", issueRec.Code, issueRec.Body.String())
	}
	var cred struct {
		GrantID  uuid.UUID `json:"grant_id"`
		Registry string    `json:"registry"`
		Username string    `json:"username"`
		Password string    `json:"password"`
	}
	if err := json.Unmarshal(issueRec.Body.Bytes(), &cred); err != nil {
		t.Fatalf("decode credential: %v", err)
	}
	if cred.GrantID == uuid.Nil || cred.Username != "robot" || cred.Password != registryBrokerSecret || cred.Registry != "ghcr.io" {
		t.Fatalf("unexpected credential: id=%s user=%q pass_match=%v registry=%q", cred.GrantID, cred.Username, cred.Password == registryBrokerSecret, cred.Registry)
	}

	// Grant row exists; audit trail never contains the secret.
	var grantCount int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM registry_credential_grants WHERE id=$1 AND scan_run_id=$2`, cred.GrantID, work.ScanRunID).Scan(&grantCount); err != nil || grantCount != 1 {
		t.Fatalf("grant rows=%d err=%v", grantCount, err)
	}
	var leaked int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE org_id=$1 AND (subject LIKE '%'||$2||'%' OR metadata::text LIKE '%'||$2||'%')`, user.OrgID, registryBrokerSecret).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("secret leaked into audit rows=%d err=%v", leaked, err)
	}

	// Revoke works once, then 404.
	revokeRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+work.ScanRunID.String()+"/registry-credential/revoke", map[string]any{"grant_id": cred.GrantID.String()}, auth)
	if revokeRec.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d: %s", revokeRec.Code, revokeRec.Body.String())
	}
	var revokedSet bool
	if err := st.Pool().QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM registry_credential_grants WHERE id=$1`, cred.GrantID).Scan(&revokedSet); err != nil || !revokedSet {
		t.Fatalf("grant revoked_at set=%v err=%v", revokedSet, err)
	}
	revoke2 := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+work.ScanRunID.String()+"/registry-credential/revoke", map[string]any{"grant_id": cred.GrantID.String()}, auth)
	if revoke2.Code != http.StatusNotFound {
		t.Fatalf("second revoke = %d, want 404", revoke2.Code)
	}

	// Non-brokered run: queue a none-mode scan, claim it, broker refused.
	noneReq := queue("none")
	work2 := claim()
	if work2.ScanRequestID != noneReq.ID {
		t.Fatalf("claimed request %s, want none-mode %s", work2.ScanRequestID, noneReq.ID)
	}
	denyRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+work2.ScanRunID.String()+"/registry-credential", map[string]any{}, auth)
	if denyRec.Code != http.StatusForbidden || apiErrorCode(t, denyRec) != "credential_mode_forbidden" {
		t.Fatalf("none-mode broker = %d code=%s, want 403 credential_mode_forbidden", denyRec.Code, apiErrorCode(t, denyRec))
	}
	_ = conn
}
