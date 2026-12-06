//go:build dbtest

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/store"
)

func seedMemberUserInOrg(t *testing.T, st *store.Store, ctx context.Context, orgID uuid.UUID, password string) (store.User, string) {
	t.Helper()
	memberID := uuid.New()
	suffix := uuid.NewString()[:8]
	email := "member-" + suffix + "@example.invalid"
	pwHash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `INSERT INTO users (id, email, name, password_hash) VALUES ($1,$2,$3,$4)`,
		memberID, email, "Member User", pwHash); err != nil {
		t.Fatalf("insert member user: %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1,$2,'member')`,
		orgID, memberID); err != nil {
		t.Fatalf("insert member org_members: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM users WHERE id=$1`, memberID)
	})
	return store.User{ID: memberID, Email: email, OrgID: orgID, Role: "member"}, email
}

func TestRiskAcceptanceAPILifecycleRBACAndVEXDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	member, memberEmail := seedMemberUserInOrg(t, st, ctx, owner.OrgID, password)
	otherOrgUser := seedAuthOrgUser(t, st, ctx, password)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, `DELETE FROM risk_acceptance_requests WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM finding_assessments WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM scan_runs WHERE org_id=$1`, owner.OrgID)
	})

	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatalf("artifacts.Open: %v", err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, nil, zap.NewNop(), artStore)

	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	memberCookie := sessionCookieFromLogin(t, srv, memberEmail, password)
	otherOrgCookie := sessionCookieFromLogin(t, srv, otherOrgUser.Email, password)

	proj := seedUpdateProjectWithSnapshot(t, st, owner, "risk-accept-api", false)

	// Mint read-only API token for scope enforcement checks.
	readTokRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "read-risk-accept", "scopes": []string{"read"},
	}, nil, ownerCookie)
	if readTokRec.Code != http.StatusCreated {
		t.Fatalf("create read token = %d: %s", readTokRec.Code, readTokRec.Body.String())
	}
	var readTokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(readTokRec.Body.Bytes(), &readTokResp)
	readAuth := map[string]string{"Authorization": "Bearer " + readTokResp.Token}

	// Register worker & complete baseline scan with 2 findings.
	regRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name":         "ra-api-worker-" + uuid.NewString()[:6],
		"capabilities": map[string]any{"scan_types": []string{"dependency-vulnerabilities"}},
	}, nil, ownerCookie)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register worker = %d: %s", regRec.Code, regRec.Body.String())
	}
	var regResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)

	startRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/scans?scan_type=dependency-vulnerabilities", nil, nil, ownerCookie)
	if startRec.Code != http.StatusCreated {
		t.Fatalf("start baseline scan = %d: %s", startRec.Code, startRec.Body.String())
	}
	completeClaimedScanForTest(t, srv, regResp.Token, []evidence.NormalizedPackage{
		{
			Ecosystem:  "npm",
			Name:       "lodash",
			Version:    "4.17.20",
			PURL:       "pkg:npm/lodash@4.17.20",
			SourcePath: "package.json",
			SourceType: "manifest",
		},
	}, []evidence.NormalizedFinding{
		{
			ID:             "GHSA-ra-1",
			Summary:        "Prototype pollution",
			Severity:       "HIGH",
			PackagePURL:    "pkg:npm/lodash@4.17.20",
			PackageName:    "lodash",
			PackageVersion: "4.17.20",
			Ecosystem:      "npm",
			SourcePath:     "package.json",
		},
		{
			ID:             "GHSA-ra-2",
			Summary:        "Command injection",
			Severity:       "CRITICAL",
			PackagePURL:    "pkg:npm/lodash@4.17.20",
			PackageName:    "lodash",
			PackageVersion: "4.17.20",
			Ecosystem:      "npm",
			SourcePath:     "package.json",
		},
	})

	item1 := map[string]string{"vulnerability_id": "GHSA-ra-1", "package_purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json"}
	item2 := map[string]string{"vulnerability_id": "GHSA-ra-2", "package_purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json"}
	future30d := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	future400d := time.Now().UTC().Add(400 * 24 * time.Hour).Truncate(time.Second)

	// Validation checks (400 / 404).
	invalidBodies := []map[string]any{
		{"title": "Missing expiry", "kind": "risk_acceptance", "state": "affected", "reason": "r", "items": []any{item1}},
		{"title": "Too long expiry", "kind": "risk_acceptance", "state": "affected", "reason": "r", "expires_at": future400d, "items": []any{item1}},
		{"title": "Bad state", "kind": "risk_acceptance", "state": "fixed", "reason": "r", "expires_at": future30d, "items": []any{item1}},
		{"title": "Bad FP state", "kind": "false_positive", "state": "affected", "reason": "r", "items": []any{item1}},
		{"title": "Missing just", "kind": "false_positive", "state": "not_affected", "reason": "r", "items": []any{item1}},
		{"title": "Duplicate item", "kind": "risk_acceptance", "state": "affected", "reason": "r", "expires_at": future30d, "items": []any{item1, item1}},
	}
	for i, payload := range invalidBodies {
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/risk-acceptances", payload, nil, ownerCookie)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid case %d = %d (%s), want 400", i, rec.Code, rec.Body.String())
		}
	}
	missingFindingRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/risk-acceptances", map[string]any{
		"title": "Unknown CVE", "kind": "risk_acceptance", "state": "affected", "reason": "r", "expires_at": future30d,
		"items": []any{map[string]string{"vulnerability_id": "GHSA-missing", "package_purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json"}},
	}, nil, ownerCookie)
	if missingFindingRec.Code != http.StatusNotFound {
		t.Fatalf("missing finding = %d, want 404", missingFindingRec.Code)
	}

	// Read-only token must fail write endpoints with 403.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/risk-acceptances", map[string]any{
		"title": "Blocked write", "kind": "risk_acceptance", "state": "affected", "reason": "r", "expires_at": future30d, "items": []any{item1},
	}, readAuth); rec.Code != http.StatusForbidden {
		t.Fatalf("read token create = %d, want 403", rec.Code)
	}

	// Non-admin member proposes a 2-item false-positive suppression request -> 201 pending.
	createRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/risk-acceptances", map[string]any{
		"title":            "Suppress unreachable lodash paths",
		"kind":             "false_positive",
		"state":            "not_affected",
		"justification":    "vulnerable_code_not_in_execute_path",
		"reason":           "Static call graph excludes template/zipObjectDeep",
		"action_statement": "Monitor in quarterly audit",
		"expires_at":       future30d,
		"items":            []any{item1, item2},
	}, nil, memberCookie)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("member create = %d: %s", createRec.Code, createRec.Body.String())
	}
	var createResp struct {
		RiskAcceptance store.RiskAcceptanceRequest `json:"risk_acceptance"`
		Items          []store.RiskAcceptanceItem  `json:"items"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode createResp: %v", err)
	}
	reqID := createResp.RiskAcceptance.ID
	if createResp.RiskAcceptance.Status != "pending" || *createResp.RiskAcceptance.RequestedBy != member.ID || len(createResp.Items) != 2 {
		t.Fatalf("unexpected createResp: %+v", createResp)
	}

	// Read-only token CAN read list and detail -> 200; other org gets 404.
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/risk-acceptances?project_id="+proj.ID.String(), nil, readAuth); rec.Code != http.StatusOK {
		t.Fatalf("read token list = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/risk-acceptances/"+reqID.String(), nil, readAuth); rec.Code != http.StatusOK {
		t.Fatalf("read token detail = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/risk-acceptances/"+reqID.String(), nil, nil, otherOrgCookie); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-org detail = %d, want 404", rec.Code)
	}

	// Read-only token and member cannot approve/reject/revoke -> 403.
	for _, tc := range []struct {
		name   string
		path   string
		auth   map[string]string
		cookie *http.Cookie
	}{
		{"read approve", "/api/v1/risk-acceptances/" + reqID.String() + "/approve", readAuth, nil},
		{"read reject", "/api/v1/risk-acceptances/" + reqID.String() + "/reject", readAuth, nil},
		{"read cancel", "/api/v1/risk-acceptances/" + reqID.String() + "/cancel", readAuth, nil},
		{"read revoke", "/api/v1/risk-acceptances/" + reqID.String() + "/revoke", readAuth, nil},
		{"member approve", "/api/v1/risk-acceptances/" + reqID.String() + "/approve", nil, memberCookie},
		{"member reject", "/api/v1/risk-acceptances/" + reqID.String() + "/reject", nil, memberCookie},
		{"member revoke", "/api/v1/risk-acceptances/" + reqID.String() + "/revoke", nil, memberCookie},
	} {
		var recCode int
		if tc.auth != nil {
			recCode = doJSONRequest(srv, http.MethodPost, tc.path, map[string]any{}, tc.auth).Code
		} else {
			recCode = doJSONRequest(srv, http.MethodPost, tc.path, map[string]any{}, nil, tc.cookie).Code
		}
		if recCode != http.StatusForbidden {
			t.Fatalf("%s = %d, want 403", tc.name, recCode)
		}
	}

	// Owner approves request with matching digest -> 200 and attaches 2 assessments + VEX statements.
	approveRec := doJSONRequest(srv, http.MethodPost, "/api/v1/risk-acceptances/"+reqID.String()+"/approve", map[string]any{
		"request_digest": createResp.RiskAcceptance.RequestDigest,
		"decision_note":  "Verified call graph exclusions",
	}, nil, ownerCookie)
	if approveRec.Code != http.StatusOK {
		t.Fatalf("owner approve = %d: %s", approveRec.Code, approveRec.Body.String())
	}
	var approveResp struct {
		RiskAcceptance     store.RiskAcceptanceRequest `json:"risk_acceptance"`
		AppliedAssessments int                         `json:"applied_assessments"`
	}
	_ = json.Unmarshal(approveRec.Body.Bytes(), &approveResp)
	if approveResp.RiskAcceptance.Status != "approved" || approveResp.AppliedAssessments != 2 {
		t.Fatalf("unexpected approveResp: %+v", approveResp)
	}

	findingsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/findings", nil, nil, ownerCookie)
	if findingsRec.Code != http.StatusOK {
		t.Fatalf("GET /findings = %d: %s", findingsRec.Code, findingsRec.Body.String())
	}
	var findingsResp struct {
		Findings []store.ScanFinding `json:"findings"`
	}
	_ = json.Unmarshal(findingsRec.Body.Bytes(), &findingsResp)
	if len(findingsResp.Findings) != 2 {
		t.Fatalf("findings len = %d, want 2", len(findingsResp.Findings))
	}
	for i, f := range findingsResp.Findings {
		if f.Assessment == nil || f.Assessment.RiskAcceptanceID == nil || *f.Assessment.RiskAcceptanceID != reqID {
			t.Fatalf("finding %d assessment missing risk_acceptance_id=%s: %+v", i, reqID, f.Assessment)
		}
	}

	vexApprovedRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/vex", nil, nil, ownerCookie)
	if vexApprovedRec.Code != http.StatusOK {
		t.Fatalf("GET /vex after approve = %d: %s", vexApprovedRec.Code, vexApprovedRec.Body.String())
	}
	var vexApproved struct {
		Statements []any `json:"statements"`
	}
	_ = json.Unmarshal(vexApprovedRec.Body.Bytes(), &vexApproved)
	if len(vexApproved.Statements) != 2 {
		t.Fatalf("VEX statements after approve = %d, want 2", len(vexApproved.Statements))
	}

	// Owner revokes approved request -> assessments expired immediately, default VEX has 0 statements, include_expired=true keeps 2.
	revokeRec := doJSONRequest(srv, http.MethodPost, "/api/v1/risk-acceptances/"+reqID.String()+"/revoke", map[string]any{
		"revocation_note": "Path became reachable in new endpoint",
	}, nil, ownerCookie)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("owner revoke = %d: %s", revokeRec.Code, revokeRec.Body.String())
	}
	var revokeResp struct {
		RiskAcceptance     store.RiskAcceptanceRequest `json:"risk_acceptance"`
		RevokedAssessments int                         `json:"revoked_assessments"`
	}
	_ = json.Unmarshal(revokeRec.Body.Bytes(), &revokeResp)
	if revokeResp.RiskAcceptance.Status != "revoked" || revokeResp.RevokedAssessments != 2 {
		t.Fatalf("unexpected revokeResp: %+v", revokeResp)
	}

	findingsAfterRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/findings", nil, nil, ownerCookie)
	var findingsAfter struct {
		Findings []store.ScanFinding `json:"findings"`
	}
	_ = json.Unmarshal(findingsAfterRec.Body.Bytes(), &findingsAfter)
	for i, f := range findingsAfter.Findings {
		if f.Assessment != nil {
			t.Fatalf("finding %d still has active assessment after revoke: %+v", i, f.Assessment)
		}
	}

	vexDefaultRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/vex", nil, nil, ownerCookie)
	var vexDefault struct {
		Statements []any `json:"statements"`
	}
	_ = json.Unmarshal(vexDefaultRec.Body.Bytes(), &vexDefault)
	if len(vexDefault.Statements) != 0 {
		t.Fatalf("default VEX statements after revoke = %d, want 0", len(vexDefault.Statements))
	}

	vexHistoricalRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/vex?include_expired=true", nil, nil, ownerCookie)
	var vexHistorical struct {
		Statements []any `json:"statements"`
	}
	_ = json.Unmarshal(vexHistoricalRec.Body.Bytes(), &vexHistorical)
	if len(vexHistorical.Statements) != 2 {
		t.Fatalf("VEX ?include_expired=true statements = %d, want 2", len(vexHistorical.Statements))
	}

	// Member cancels own pending request, but cannot cancel owner's pending request (403).
	memberOwnRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/risk-acceptances", map[string]any{
		"title": "Member cancel own", "kind": "bulk_triage", "state": "under_investigation", "reason": "checking", "items": []any{item1},
	}, nil, memberCookie)
	if memberOwnRec.Code != http.StatusCreated {
		t.Fatalf("member create own = %d", memberOwnRec.Code)
	}
	var memberOwnResp struct {
		RiskAcceptance store.RiskAcceptanceRequest `json:"risk_acceptance"`
	}
	_ = json.Unmarshal(memberOwnRec.Body.Bytes(), &memberOwnResp)
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/risk-acceptances/"+memberOwnResp.RiskAcceptance.ID.String()+"/cancel", map[string]any{
		"decision_note": "no longer needed",
	}, nil, memberCookie); rec.Code != http.StatusOK {
		t.Fatalf("member self-cancel = %d: %s", rec.Code, rec.Body.String())
	}

	ownerOwnRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/risk-acceptances", map[string]any{
		"title": "Owner request", "kind": "bulk_triage", "state": "under_investigation", "reason": "checking", "items": []any{item2},
	}, nil, ownerCookie)
	if ownerOwnRec.Code != http.StatusCreated {
		t.Fatalf("owner create = %d", ownerOwnRec.Code)
	}
	var ownerOwnResp struct {
		RiskAcceptance store.RiskAcceptanceRequest `json:"risk_acceptance"`
	}
	_ = json.Unmarshal(ownerOwnRec.Body.Bytes(), &ownerOwnResp)
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/risk-acceptances/"+ownerOwnResp.RiskAcceptance.ID.String()+"/cancel", map[string]any{}, nil, memberCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("member cancel owner request = %d, want 403", rec.Code)
	}
}
