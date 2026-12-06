//go:build dbtest

package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/agentcontract"
	"github.com/dvorinka/hexu/internal/blobintegrity"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
)

func TestAgentScopeACLCredentialBrokerAndLifecycleDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	_, memberEmail := seedMemberUserInOrg(t, st, ctx, owner.OrgID, password)

	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	pemCT, pemNonce, _ := cipher.Encrypt(pemText)
	secCT, secNonce, _ := cipher.Encrypt("webhook-secret")

	type mintRec struct {
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}
	var mu sync.Mutex
	var mints []mintRec
	var revokedTokens []string
	tokSeq := 0
	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/888/access_tokens":
			var rec mintRec
			_ = json.NewDecoder(r.Body).Decode(&rec)
			mints = append(mints, rec)
			tokSeq++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      fmt.Sprintf("ghs_agent_tok_%d", tokSeq),
				"expires_at": time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339),
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/installation/token":
			revokedTokens = append(revokedTokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockGH.Close()

	srv := New(&config.Config{
		Env:          "development",
		SessionTTL:   time.Hour,
		GitHubAPIURL: mockGH.URL,
	}, st, cipher, zap.NewNop(), nil)

	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	memberCookie := sessionCookieFromLogin(t, srv, memberEmail, password)

	appRow, err := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: owner.OrgID, AppID: 88801, Slug: "hexu-agent-" + uuid.NewString()[:6],
		Name: "HEXU Agent Test", PEMCiphertext: pemCT, PEMNonce: pemNonce,
		SecretCiphertext: secCT, SecretNonce: secNonce, HTMLURL: mockGH.URL, CreatedBy: owner.ID,
	})
	if err != nil {
		t.Fatalf("PutGitHubApp: %v", err)
	}
	instID := int64(888)
	conn, err := st.UpsertConnection(ctx, store.Connection{
		OrgID: owner.OrgID, Provider: "github", Status: "connected", GitHubAppID: &appRow.ID,
		InstallationID: &instID, AccountLogin: "octo", AccountType: "Organization",
		RepositorySelection: "selected", Capabilities: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("UpsertConnection: %v", err)
	}
	slug := "agent-api-" + uuid.NewString()[:6]
	proj, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, ConnectionID: &conn.ID, Slug: slug, Name: slug, Provider: "github",
		RepoFullName: "octo/" + slug, DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}
	manifest := []byte(`{"name":"agent-api","version":"1.0.0"}`)
	sz := int64(len(manifest))
	snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: owner.OrgID, ProjectID: proj.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: strings.Repeat("c", 40), TreeSHA: "tree-" + uuid.NewString()[:8],
	}, []store.RepositoryFileEntry{{
		Path: "package.json", EntryType: "blob", Mode: "100644", SizeBytes: &sz,
		BlobSHA: gitBlobSHA1(manifest), Ecosystem: "npm", FileKind: "manifest",
	}})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	blobRow, err := st.PutRepositoryBlob(ctx, store.RepositoryBlob{
		OrgID: owner.OrgID, Provider: "github", BlobSHA: gitBlobSHA1(manifest), SizeBytes: sz,
		Content: manifest, ContentSHA256: blobintegrity.ContentSHA256(manifest), Encoding: "base64", FetchedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("PutRepositoryBlob: %v", err)
	}
	entries, err := st.RepositoryDependencyEntries(ctx, owner.OrgID, snap.ID)
	if err != nil || len(entries) != 1 {
		t.Fatalf("RepositoryDependencyEntries = %+v err=%v", entries, err)
	}
	if _, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
		OrgID: owner.OrgID, SnapshotID: snap.ID, FileEntryID: entries[0].ID,
		RepositoryBlobID: &blobRow.ID, Status: "fetched", MaxBytes: 1024 * 1024,
	}); err != nil {
		t.Fatalf("PutManifestFileIngestion: %v", err)
	}

	// Mint a write token (no agent:write) and an explicit read+agent:write token.
	rwTokRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "no-agent-write", "scopes": []string{"read", "write"},
	}, nil, ownerCookie)
	if rwTokRec.Code != http.StatusCreated {
		t.Fatalf("mint rw = %d: %s", rwTokRec.Code, rwTokRec.Body.String())
	}
	var rwTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rwTokRec.Body.Bytes(), &rwTok)

	agentTokRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "mcp-agent-write", "scopes": []string{"read", "agent:write"},
	}, nil, ownerCookie)
	if agentTokRec.Code != http.StatusCreated {
		t.Fatalf("mint agent:write = %d: %s", agentTokRec.Code, agentTokRec.Body.String())
	}
	var agentTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(agentTokRec.Body.Bytes(), &agentTok)

	agentHeaders := map[string]string{"Authorization": "Bearer " + agentTok.Token}
	rwHeaders := map[string]string{"Authorization": "Bearer " + rwTok.Token}

	// Token without agent:write is rejected 403 insufficient_scope.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/agent-tasks", map[string]any{
		"provider": "command", "title": "Blocked queue", "objective": "Should be blocked without agent:write scope.",
	}, rwHeaders); rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "insufficient_scope" {
		t.Fatalf("queue without agent:write = %d (%s), want 403 insufficient_scope", rec.Code, rec.Body.String())
	}

	// Non-admin member with default triage ACL (below maintain) is blocked 403 project_access_denied.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/agent-tasks", map[string]any{
		"provider": "command", "title": "ACL blocked", "objective": "Members with only triage access cannot queue agent edits.",
	}, nil, memberCookie); rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "project_access_denied" {
		t.Fatalf("member triage queue = %d (%s), want 403 project_access_denied", rec.Code, rec.Body.String())
	}

	// Queue with read+agent:write token succeeds (201) and forces policy guardrails on.
	qRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/agent-tasks", map[string]any{
		"provider":     "command",
		"title":        "Upgrade express package",
		"objective":    "Upgrade express to 4.21.0 in package.json with tests.",
		"target_paths": []string{"package.json"},
		"policy":       map[string]any{"forbid_workflow_edits": false, "automerge_forbidden": false},
	}, agentHeaders)
	if qRec.Code != http.StatusCreated {
		t.Fatalf("queue with agent:write = %d: %s", qRec.Code, qRec.Body.String())
	}
	var qBody struct {
		AgentTask store.AgentTask `json:"agent_task"`
		Warnings  []string        `json:"sanitization_warnings"`
	}
	_ = json.Unmarshal(qRec.Body.Bytes(), &qBody)
	if len(qBody.Warnings) != 2 {
		t.Fatalf("warnings = %v, want 2", qBody.Warnings)
	}

	// Register worker & complete propose phase.
	wRec := doJSONRequest(srv, http.MethodPost, "/api/v1/agent-workers", map[string]any{
		"name":         "agent-w-" + uuid.NewString()[:6],
		"capabilities": map[string]any{"phases": []string{"propose", "apply"}, "providers": []string{"command"}},
	}, nil, ownerCookie)
	if wRec.Code != http.StatusCreated {
		t.Fatalf("create worker = %d: %s", wRec.Code, wRec.Body.String())
	}
	var wBody struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(wRec.Body.Bytes(), &wBody)
	workerHeaders := map[string]string{"Authorization": "Bearer " + wBody.Token}

	c1 := doJSONRequest(srv, http.MethodPost, "/api/v1/agent-worker/claim", nil, workerHeaders)
	var claim1 struct {
		Work *agentcontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(c1.Body.Bytes(), &claim1)
	if claim1.Work == nil || claim1.Work.Phase != agentcontract.PhasePropose {
		t.Fatalf("unexpected claim1: %s", c1.Body.String())
	}

	// Propose phase must reject credential minting (403 propose_credentials_forbidden).
	if cred := doJSONRequest(srv, http.MethodPost, "/api/v1/agent-worker/runs/"+claim1.Work.AgentRunID.String()+"/credentials", nil, workerHeaders); cred.Code != http.StatusForbidden || apiErrorCode(t, cred) != "propose_credentials_forbidden" {
		t.Fatalf("propose credential mint = %d (%s), want 403 propose_credentials_forbidden", cred.Code, cred.Body.String())
	}

	// Complete propose cleanly.
	prop := agentcontract.ProposalArtifact{
		Schema:    agentcontract.ProposalSchema,
		Summary:   "Upgrade express to 4.21.0",
		Rationale: "Resolve advisory.",
		Provider:  agentcontract.ProviderCommand,
		Changes: []agentcontract.ProposedChange{{
			Path: "package.json", ChangeType: "modify", Summary: "Bump express", Diff: "--- a/package.json\n+++ b/package.json\n",
		}},
	}
	propDigest, _ := prop.CanonicalDigest()
	now := time.Now().UTC()
	if res := doJSONRequest(srv, http.MethodPost, "/api/v1/agent-worker/runs/"+claim1.Work.AgentRunID.String()+"/result", agentcontract.ResultEnvelope{
		Contract: agentcontract.Version, AgentTaskID: qBody.AgentTask.ID, AgentRunID: claim1.Work.AgentRunID,
		OrgID: owner.OrgID, Phase: agentcontract.PhasePropose, InputDigest: claim1.Work.InputDigest,
		Status: agentcontract.ResultSucceeded, Provider: agentcontract.ProviderCommand,
		StartedAt: now.Add(-time.Second), FinishedAt: now, ProposalDigest: propDigest, Proposal: &prop,
	}, workerHeaders); res.Code != http.StatusOK {
		t.Fatalf("complete propose = %d: %s", res.Code, res.Body.String())
	}

	// agent:write token MUST NOT self-approve (403 insufficient_scope).
	if selfApp := doJSONRequest(srv, http.MethodPost, "/api/v1/agent-tasks/"+qBody.AgentTask.ID.String()+"/approve", map[string]any{
		"proposal_digest": propDigest,
	}, agentHeaders); selfApp.Code != http.StatusForbidden {
		t.Fatalf("agent:write self-approve = %d, want 403", selfApp.Code)
	}

	// Wrong digest approve -> 409; exact admin approve -> 200.
	if badApp := doJSONRequest(srv, http.MethodPost, "/api/v1/agent-tasks/"+qBody.AgentTask.ID.String()+"/approve", map[string]any{
		"proposal_digest": strings.Repeat("0", 64),
	}, nil, ownerCookie); badApp.Code != http.StatusConflict {
		t.Fatalf("wrong digest approve = %d, want 409", badApp.Code)
	}
	if okApp := doJSONRequest(srv, http.MethodPost, "/api/v1/agent-tasks/"+qBody.AgentTask.ID.String()+"/approve", map[string]any{
		"proposal_digest": propDigest, "note": "approved in dbtest",
	}, nil, ownerCookie); okApp.Code != http.StatusOK {
		t.Fatalf("owner approve = %d: %s", okApp.Code, okApp.Body.String())
	}

	c2 := doJSONRequest(srv, http.MethodPost, "/api/v1/agent-worker/claim", nil, workerHeaders)
	var claim2 struct {
		Work *agentcontract.WorkEnvelope `json:"work"`
	}
	_ = json.Unmarshal(c2.Body.Bytes(), &claim2)
	if claim2.Work == nil || claim2.Work.Phase != agentcontract.PhaseApply {
		t.Fatalf("expected apply claim, got %s", c2.Body.String())
	}

	credApply := doJSONRequest(srv, http.MethodPost, "/api/v1/agent-worker/runs/"+claim2.Work.AgentRunID.String()+"/credentials", nil, workerHeaders)
	if credApply.Code != http.StatusCreated {
		t.Fatalf("apply cred mint = %d: %s", credApply.Code, credApply.Body.String())
	}
	var credBody struct {
		Grant store.CredentialGrant `json:"grant"`
		Token string                `json:"token"`
	}
	_ = json.Unmarshal(credApply.Body.Bytes(), &credBody)
	if credBody.Token != "ghs_agent_tok_1" {
		t.Fatalf("unexpected token %q", credBody.Token)
	}

	// Complete apply -> automatically revokes active agent credential grant & wipes ciphertext.
	res2 := doJSONRequest(srv, http.MethodPost, "/api/v1/agent-worker/runs/"+claim2.Work.AgentRunID.String()+"/result", agentcontract.ResultEnvelope{
		Contract: agentcontract.Version, AgentTaskID: qBody.AgentTask.ID, AgentRunID: claim2.Work.AgentRunID,
		OrgID: owner.OrgID, Phase: agentcontract.PhaseApply, InputDigest: claim2.Work.InputDigest,
		Status: agentcontract.ResultSucceeded, Provider: agentcontract.ProviderCommand,
		StartedAt: now, FinishedAt: now.Add(time.Second), ProposalDigest: propDigest,
		PullRequest: &agentcontract.PullRequestEvidence{
			Number: 12, URL: "https://github.com/octo/" + slug + "/pull/12", Branch: "hexu/agent-express", HeadSHA: strings.Repeat("e", 40),
		},
	}, workerHeaders)
	if res2.Code != http.StatusOK {
		t.Fatalf("complete apply = %d: %s", res2.Code, res2.Body.String())
	}
	var ctLen int
	var revokedAt *time.Time
	if err := st.Pool().QueryRow(ctx, `SELECT octet_length(token_ciphertext), revoked_at FROM credential_grants WHERE id=$1`, credBody.Grant.ID).Scan(&ctLen, &revokedAt); err != nil || ctLen != 0 || revokedAt == nil {
		t.Fatalf("agent grant not auto-revoked/wiped: ctLen=%d revokedAt=%v err=%v", ctLen, revokedAt, err)
	}

	// Task detail returns runs and task-scoped credential_grants without token ciphertext.
	detail := doJSONRequest(srv, http.MethodGet, "/api/v1/agent-tasks/"+qBody.AgentTask.ID.String(), nil, agentHeaders)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), credBody.Grant.ID.String()) || strings.Contains(detail.Body.String(), "ghs_agent_tok_1") {
		t.Fatalf("GET /agent-tasks/:id unexpected = %d body=%s", detail.Code, detail.Body.String())
	}
}
