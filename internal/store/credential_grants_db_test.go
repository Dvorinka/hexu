//go:build dbtest

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/updatecontract"
)

func TestCredentialGrantsAndActiveUpdateRunDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	proj := newDBTestProject(t, st, ctx, orgID, "cred-store", "active")

	hashRaw := sha256.Sum256([]byte("cred-worker-" + uuid.NewString()))
	worker, err := st.CreateUpdateWorker(ctx, UpdateWorker{
		OrgID:        orgID,
		Name:         "cred-worker-" + uuid.NewString()[:8],
		TokenHash:    hex.EncodeToString(hashRaw[:]),
		TokenPrefix:  "hexu_upd",
		Capabilities: json.RawMessage(`{"phases":["plan","apply"]}`),
		RegisteredBy: &userID,
	})
	if err != nil {
		t.Fatalf("CreateUpdateWorker: %v", err)
	}
	otherWorker, err := st.CreateUpdateWorker(ctx, UpdateWorker{
		OrgID:        orgID,
		Name:         "cred-other-" + uuid.NewString()[:8],
		TokenHash:    hex.EncodeToString(sha256.New().Sum([]byte("other-" + uuid.NewString()))[:32]),
		TokenPrefix:  "hexu_upd",
		Capabilities: json.RawMessage(`{"phases":["plan"]}`),
		RegisteredBy: &userID,
	})
	if err != nil {
		t.Fatalf("CreateUpdateWorker other: %v", err)
	}

	commitSHA := strings.Repeat("a", 40)
	engine := updatecontract.EngineSpec{Name: "renovate", Version: "39.0.0", PolicySHA256: strings.Repeat("b", 64)}
	planIso := updatecontract.DefaultIsolation(updatecontract.PhasePlan)
	digest, err := updatecontract.WorkEnvelope{
		Contract: updatecontract.Version, OrgID: orgID, ProjectID: proj.ID, CommitSHA: commitSHA, Engine: engine, Isolation: planIso,
	}.ComputeInputDigest()
	if err != nil {
		t.Fatalf("ComputeInputDigest: %v", err)
	}
	engJSON, _ := json.Marshal(engine)
	isoJSON, _ := json.Marshal(planIso)
	req, err := st.CreateUpdatePlanRequest(ctx, UpdateRequest{
		ID: uuid.New(), OrgID: orgID, ProjectID: proj.ID, CommitSHA: commitSHA, Engine: engJSON,
		Policy: json.RawMessage(`{"automerge":false}`), Isolation: isoJSON, InputDigest: digest,
		IdempotencyKey: "cred-test-" + uuid.NewString(), RequestedBy: &userID,
	})
	if err != nil {
		t.Fatalf("CreateUpdatePlanRequest: %v", err)
	}
	run, _, err := st.ClaimUpdateRun(ctx, worker)
	if err != nil {
		t.Fatalf("ClaimUpdateRun: %v", err)
	}
	if got, err := st.ActiveUpdateRunForWorker(ctx, worker, run.ID); err != nil || got.ID != run.ID {
		t.Fatalf("ActiveUpdateRunForWorker owner = %+v, err=%v", got, err)
	}
	if _, err := st.ActiveUpdateRunForWorker(ctx, otherWorker, run.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("ActiveUpdateRunForWorker wrong worker err=%v, want ErrConflict", err)
	}

	tokenSHA := hex.EncodeToString(sha256.New().Sum([]byte("ghs_1"))[:32])
	grant, err := st.CreateCredentialGrant(ctx, CredentialGrant{
		OrgID: orgID, ProjectID: proj.ID, WorkerKind: "update", WorkerID: worker.ID, RunID: run.ID,
		CredentialMode: "brokered-pr-write", Provider: "github", Repository: proj.RepoFullName,
		Permissions: json.RawMessage(`{"contents":"write","pull_requests":"write"}`),
		TokenSHA256: tokenSHA, TokenCiphertext: []byte("sealed-bytes"), TokenNonce: []byte("123456789012"),
		ExpiresAt: time.Now().UTC().Add(-time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateCredentialGrant: %v", err)
	}
	// JSON projection must omit token hash/ciphertext/nonce.
	rawJSON, _ := json.Marshal(grant)
	for _, hidden := range []string{"sealed-bytes", "token_sha256", "token_ciphertext", "token_nonce"} {
		if strings.Contains(string(rawJSON), hidden) {
			t.Fatalf("CredentialGrant JSON leaked %q: %s", hidden, rawJSON)
		}
	}

	// Duplicate active grant for same (worker_kind, run_id) must fail ErrExists.
	if _, err := st.CreateCredentialGrant(ctx, CredentialGrant{
		OrgID: orgID, ProjectID: proj.ID, WorkerKind: "update", WorkerID: worker.ID, RunID: run.ID,
		CredentialMode: "brokered-pr-write", Provider: "github", Repository: proj.RepoFullName,
		Permissions: json.RawMessage(`{"contents":"write"}`),
		TokenSHA256: tokenSHA, TokenCiphertext: []byte("x"), TokenNonce: []byte("123456789012"),
		ExpiresAt: time.Now().UTC().Add(time.Minute),
	}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate active grant err=%v, want ErrExists", err)
	}

	reqGrants, err := st.ActiveCredentialGrantsForRequest(ctx, "update", orgID, req.ID)
	if err != nil || len(reqGrants) != 1 || reqGrants[0].ID != grant.ID {
		t.Fatalf("ActiveCredentialGrantsForRequest = %+v, err=%v", reqGrants, err)
	}
	expired, err := st.ExpiredActiveCredentialGrants(ctx, time.Now().UTC(), 100)
	if err != nil {
		t.Fatalf("ExpiredActiveCredentialGrants: %v", err)
	}
	var sawExpired bool
	for _, g := range expired {
		if g.ID == grant.ID {
			sawExpired = true
		}
	}
	if !sawExpired {
		t.Fatalf("expected expired grant %s in ExpiredActiveCredentialGrants", grant.ID)
	}

	if err := st.MarkCredentialGrantRevoked(ctx, grant.ID, "worker_revoked"); err != nil {
		t.Fatalf("MarkCredentialGrantRevoked: %v", err)
	}
	if _, err := st.ActiveCredentialGrantForRun(ctx, "update", run.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected revoked grant to be absent from ActiveCredentialGrantForRun, got err=%v", err)
	}
	var ctLen, nonceLen int
	var reason string
	if err := st.pool.QueryRow(ctx, `SELECT octet_length(token_ciphertext), octet_length(token_nonce), revoke_reason FROM credential_grants WHERE id=$1`, grant.ID).Scan(&ctLen, &nonceLen, &reason); err != nil {
		t.Fatalf("inspect revoked grant bytes: %v", err)
	}
	if ctLen != 0 || nonceLen != 0 || reason != "worker_revoked" {
		t.Fatalf("revoked grant not wiped cleanly: ctLen=%d nonceLen=%d reason=%q", ctLen, nonceLen, reason)
	}

	// Re-issuing for the same run is allowed once prior grant is revoked.
	grant2, err := st.CreateCredentialGrant(ctx, CredentialGrant{
		OrgID: orgID, ProjectID: proj.ID, WorkerKind: "update", WorkerID: worker.ID, RunID: run.ID,
		CredentialMode: "brokered-pr-write", Provider: "github", Repository: proj.RepoFullName,
		Permissions: json.RawMessage(`{"contents":"write","pull_requests":"write"}`),
		TokenSHA256: tokenSHA, TokenCiphertext: []byte("sealed-2"), TokenNonce: []byte("123456789012"),
		ExpiresAt: time.Now().UTC().Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("re-issue after revoke failed: %v", err)
	}

	listed, err := st.CredentialGrants(ctx, orgID, &proj.ID, "update", 20)
	if err != nil || len(listed) != 2 || listed[0].ID != grant2.ID {
		t.Fatalf("CredentialGrants = %+v, err=%v", listed, err)
	}
	if scanListed, err := st.CredentialGrants(ctx, orgID, &proj.ID, "scan", 20); err != nil || len(scanListed) != 0 {
		t.Fatalf("CredentialGrants(scan) = %+v, err=%v", scanListed, err)
	}
	if _, err := st.CredentialGrants(ctx, orgID, nil, "bogus", 10); err == nil {
		t.Fatal("expected unsupported worker_kind to fail")
	}
}
