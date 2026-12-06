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
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/store"
)

func TestTeamsOrgMembersAndProjectACLAPIDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	otherOwner := seedAuthOrgUser(t, st, ctx, password)

	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatalf("artifacts.Open: %v", err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, nil, zap.NewNop(), artStore)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	projOpen := seedUpdateProjectWithSnapshot(t, st, owner, "acl-open", false)
	projSec := seedUpdateProjectWithSnapshot(t, st, owner, "acl-sec", false)
	otherProj := seedUpdateProjectWithSnapshot(t, st, otherOwner, "acl-other-org", false)

	// Seed baseline scans on both projects so scan, finding, SBOM, and portfolio endpoints return real rows.
	regRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name":         "acl-worker-" + uuid.NewString()[:6],
		"capabilities": map[string]any{"scan_types": []string{"dependency-vulnerabilities"}},
	}, nil, ownerCookie)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register worker = %d: %s", regRec.Code, regRec.Body.String())
	}
	var regResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)

	startAndFinish := func(projectID uuid.UUID, vulnID string) uuid.UUID {
		startRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+projectID.String()+"/scans?scan_type=dependency-vulnerabilities", nil, nil, ownerCookie)
		if startRec.Code != http.StatusCreated {
			t.Fatalf("start scan = %d: %s", startRec.Code, startRec.Body.String())
		}
		scanReq := completeClaimedScanForTest(t, srv, regResp.Token, []evidence.NormalizedPackage{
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
				ID:             vulnID,
				Summary:        "Prototype pollution",
				Severity:       "HIGH",
				PackagePURL:    "pkg:npm/lodash@4.17.20",
				PackageName:    "lodash",
				PackageVersion: "4.17.20",
				Ecosystem:      "npm",
				SourcePath:     "package.json",
			},
		})
		return scanReq.ID
	}

	openScanID := startAndFinish(projOpen.ID, "GHSA-acl-open-1")
	secScanID := startAndFinish(projSec.ID, "GHSA-acl-sec-1")

	readTokRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "acl-readonly", "scopes": []string{"read"},
	}, nil, ownerCookie)
	if readTokRec.Code != http.StatusCreated {
		t.Fatalf("create read token = %d: %s", readTokRec.Code, readTokRec.Body.String())
	}
	var readTokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(readTokRec.Body.Bytes(), &readTokResp)
	readAuth := map[string]string{"Authorization": "Bearer " + readTokResp.Token}

	aliceEmail := "alice-" + uuid.NewString()[:8] + "@example.invalid"
	bobEmail := "bob-" + uuid.NewString()[:8] + "@example.invalid"

	createMember := func(email, name string) store.OrgMember {
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/org/members", map[string]any{
			"email": email, "name": name, "password": password, "role": "member",
		}, nil, ownerCookie)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create member %s = %d: %s", email, rec.Code, rec.Body.String())
		}
		var out struct {
			Member store.OrgMember `json:"member"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		t.Cleanup(func() {
			_, _ = st.Pool().Exec(context.Background(), `DELETE FROM users WHERE id=$1`, out.Member.UserID)
		})
		return out.Member
	}

	alice := createMember(aliceEmail, "Alice Sec")
	bob := createMember(bobEmail, "Bob Dev")

	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, `DELETE FROM risk_acceptance_requests WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM finding_assessments WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM teams WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM scan_runs WHERE org_id=$1`, owner.OrgID)
	})

	// Duplicate member -> 409; read-only token -> 403 insufficient_scope.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/org/members", map[string]any{
		"email": aliceEmail, "name": "Dup", "password": password, "role": "member",
	}, nil, ownerCookie); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate member = %d, want 409", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/org/members", map[string]any{
		"email": "blocked-" + uuid.NewString()[:6] + "@example.invalid", "name": "Blocked", "password": password, "role": "member",
	}, readAuth); rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "insufficient_scope" {
		t.Fatalf("read token create member = %d/%s, want 403/insufficient_scope", rec.Code, rec.Body.String())
	}

	aliceCookie := sessionCookieFromLogin(t, srv, aliceEmail, password)
	bobCookie := sessionCookieFromLogin(t, srv, bobEmail, password)

	// Member cannot create org member or teams -> 403 forbidden.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/org/members", map[string]any{
		"email": "unauth-" + uuid.NewString()[:6] + "@example.invalid", "name": "Unauth", "password": password, "role": "member",
	}, nil, aliceCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("member create org member = %d, want 403", rec.Code)
	}

	// Owner cannot demote sole owner -> 409; promotes bob to admin -> 200; admin bob cannot promote alice to owner -> 403; owner demotes bob -> 200.
	if rec := doJSONRequest(srv, http.MethodPatch, "/api/v1/org/members/"+owner.ID.String(), map[string]any{"role": "admin"}, nil, ownerCookie); rec.Code != http.StatusConflict {
		t.Fatalf("demote sole owner = %d, want 409", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodPatch, "/api/v1/org/members/"+bob.UserID.String(), map[string]any{"role": "admin"}, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("promote bob admin = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPatch, "/api/v1/org/members/"+alice.UserID.String(), map[string]any{"role": "owner"}, nil, bobCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("admin promote owner = %d, want 403", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodPatch, "/api/v1/org/members/"+bob.UserID.String(), map[string]any{"role": "member"}, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("demote bob member = %d: %s", rec.Code, rec.Body.String())
	}

	// Team CRUD: auto-slugify, explicit slug, duplicate slug -> 409, member -> 403.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/teams", map[string]any{"name": "Denied"}, nil, aliceCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("member create team = %d, want 403", rec.Code)
	}
	teamReadRec := doJSONRequest(srv, http.MethodPost, "/api/v1/teams", map[string]any{
		"name": "AppSec Readers", "description": "Read-only access",
	}, nil, ownerCookie)
	if teamReadRec.Code != http.StatusCreated {
		t.Fatalf("create teamRead = %d: %s", teamReadRec.Code, teamReadRec.Body.String())
	}
	var teamReadResp struct {
		Team store.Team `json:"team"`
	}
	_ = json.Unmarshal(teamReadRec.Body.Bytes(), &teamReadResp)
	if teamReadResp.Team.Slug != "appsec-readers" {
		t.Fatalf("auto slug = %q, want appsec-readers", teamReadResp.Team.Slug)
	}

	teamMaintRec := doJSONRequest(srv, http.MethodPost, "/api/v1/teams", map[string]any{
		"name": "AppSec Maintainers", "slug": "appsec-maintainers",
	}, nil, ownerCookie)
	if teamMaintRec.Code != http.StatusCreated {
		t.Fatalf("create teamMaint = %d: %s", teamMaintRec.Code, teamMaintRec.Body.String())
	}
	var teamMaintResp struct {
		Team store.Team `json:"team"`
	}
	_ = json.Unmarshal(teamMaintRec.Body.Bytes(), &teamMaintResp)

	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/teams", map[string]any{
		"name": "Duplicate", "slug": "appsec-readers",
	}, nil, ownerCookie); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate slug = %d, want 409", rec.Code)
	}

	// List & get teams.
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/teams", nil, readAuth); rec.Code != http.StatusOK {
		t.Fatalf("GET /teams = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/teams/"+teamReadResp.Team.ID.String(), nil, readAuth); rec.Code != http.StatusOK {
		t.Fatalf("GET /teams/:id = %d: %s", rec.Code, rec.Body.String())
	}

	// Cross-org grant fails 404.
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/teams/"+teamReadResp.Team.ID.String()+"/projects/"+otherProj.ID.String(), map[string]any{"permission": "read"}, nil, ownerCookie); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-org grant = %d, want 404", rec.Code)
	}

	// Bind alice to teamRead and grant read on projSec (making projSec restricted).
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/teams/"+teamReadResp.Team.ID.String()+"/members/"+alice.UserID.String(), map[string]any{"role": "member"}, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("add alice to teamRead = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/teams/"+teamReadResp.Team.ID.String()+"/projects/"+projSec.ID.String(), map[string]any{"permission": "read"}, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("grant read on projSec = %d: %s", rec.Code, rec.Body.String())
	}

	// Bob (not on any granted team) must see only projOpen across list/rollup endpoints and get 403 project_access_denied on projSec.
	bobProjectsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects", nil, nil, bobCookie)
	if bobProjectsRec.Code != http.StatusOK {
		t.Fatalf("bob GET /projects = %d: %s", bobProjectsRec.Code, bobProjectsRec.Body.String())
	}
	var bobProjects struct {
		Projects []store.Project `json:"projects"`
	}
	_ = json.Unmarshal(bobProjectsRec.Body.Bytes(), &bobProjects)
	if len(bobProjects.Projects) != 1 || bobProjects.Projects[0].ID != projOpen.ID {
		t.Fatalf("bob visible projects = %+v, want only projOpen (%s)", bobProjects.Projects, projOpen.ID)
	}

	bobScansRec := doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests", nil, nil, bobCookie)
	if bobScansRec.Code != http.StatusOK {
		t.Fatalf("bob GET /scan-requests = %d", bobScansRec.Code)
	}
	var bobScans struct {
		ScanRequests []store.ScanRequest `json:"scan_requests"`
	}
	_ = json.Unmarshal(bobScansRec.Body.Bytes(), &bobScans)
	if len(bobScans.ScanRequests) != 1 || bobScans.ScanRequests[0].ID != openScanID {
		t.Fatalf("bob visible scan_requests = %+v, want only openScanID (%s)", bobScans.ScanRequests, openScanID)
	}

	bobSBOMsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/sboms", nil, nil, bobCookie)
	if bobSBOMsRec.Code != http.StatusOK {
		t.Fatalf("bob GET /sboms = %d", bobSBOMsRec.Code)
	}
	var bobSBOMs struct {
		SBOMs []store.SBOMCatalogEntry `json:"sboms"`
	}
	_ = json.Unmarshal(bobSBOMsRec.Body.Bytes(), &bobSBOMs)
	if len(bobSBOMs.SBOMs) != 1 || bobSBOMs.SBOMs[0].ProjectID != projOpen.ID {
		t.Fatalf("bob visible sboms = %+v, want only projOpen", bobSBOMs.SBOMs)
	}

	bobPortRec := doJSONRequest(srv, http.MethodGet, "/api/v1/reports/portfolio", nil, nil, bobCookie)
	if bobPortRec.Code != http.StatusOK {
		t.Fatalf("bob GET /reports/portfolio = %d", bobPortRec.Code)
	}
	var bobPort struct {
		Projects []struct {
			ProjectID uuid.UUID `json:"project_id"`
		} `json:"projects"`
	}
	_ = json.Unmarshal(bobPortRec.Body.Bytes(), &bobPort)
	if len(bobPort.Projects) != 1 || bobPort.Projects[0].ProjectID != projOpen.ID {
		t.Fatalf("bob portfolio projects = %+v, want only projOpen", bobPort.Projects)
	}

	for _, denied := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/projects/" + projSec.ID.String() + "/inventory", nil},
		{http.MethodGet, "/api/v1/projects/" + projSec.ID.String() + "/findings", nil},
		{http.MethodGet, "/api/v1/projects/" + projSec.ID.String() + "/vex", nil},
		{http.MethodGet, "/api/v1/projects/" + projSec.ID.String() + "/report", nil},
		{http.MethodGet, "/api/v1/scan-requests/" + secScanID.String(), nil},
		{http.MethodGet, "/api/v1/scan-requests/" + secScanID.String() + "/findings", nil},
		{http.MethodGet, "/api/v1/sboms?project_id=" + projSec.ID.String(), nil},
		{http.MethodPost, "/api/v1/projects/" + projSec.ID.String() + "/risk-acceptances", map[string]any{"title": "Blocked"}},
		{http.MethodPost, "/api/v1/projects/" + projOpen.ID.String() + "/scans", nil},
	} {
		rec := doJSONRequest(srv, denied.method, denied.path, denied.body, nil, bobCookie)
		if rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "project_access_denied" {
			t.Fatalf("bob %s %s = %d (%s), want 403 project_access_denied", denied.method, denied.path, rec.Code, rec.Body.String())
		}
	}

	// Bob CAN read projOpen findings and propose triage on unrestricted projOpen.
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+projOpen.ID.String()+"/findings", nil, nil, bobCookie); rec.Code != http.StatusOK {
		t.Fatalf("bob GET projOpen findings = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+projOpen.ID.String()+"/risk-acceptances", map[string]any{
		"title": "Open triage", "kind": "bulk_triage", "state": "under_investigation", "reason": "checking",
		"items": []map[string]string{{"vulnerability_id": "GHSA-acl-open-1", "package_purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json"}},
	}, nil, bobCookie); rec.Code != http.StatusCreated {
		t.Fatalf("bob create open risk acceptance = %d: %s", rec.Code, rec.Body.String())
	}

	// Alice (read grant on projSec) sees both projects and reads projSec + secScanID, but cannot triage or maintain projSec.
	aliceProjectsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects", nil, nil, aliceCookie)
	var aliceProjects struct {
		Projects []store.Project `json:"projects"`
	}
	_ = json.Unmarshal(aliceProjectsRec.Body.Bytes(), &aliceProjects)
	if len(aliceProjects.Projects) != 2 {
		t.Fatalf("alice visible projects = %d, want 2", len(aliceProjects.Projects))
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+projSec.ID.String()+"/findings", nil, nil, aliceCookie); rec.Code != http.StatusOK {
		t.Fatalf("alice read projSec findings = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests/"+secScanID.String(), nil, nil, aliceCookie); rec.Code != http.StatusOK {
		t.Fatalf("alice read secScanID = %d: %s", rec.Code, rec.Body.String())
	}
	secItem := map[string]string{"vulnerability_id": "GHSA-acl-sec-1", "package_purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json"}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+projSec.ID.String()+"/risk-acceptances", map[string]any{
		"title": "Read-only blocked", "kind": "bulk_triage", "state": "under_investigation", "reason": "checking", "items": []any{secItem},
	}, nil, aliceCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("alice read-grant risk acceptance = %d, want 403", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+projSec.ID.String()+"/scans", nil, nil, aliceCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("alice read-grant start scan = %d, want 403", rec.Code)
	}

	// Upgrade teamRead to triage -> risk acceptance allowed (201), start scan still 403.
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/teams/"+teamReadResp.Team.ID.String()+"/projects/"+projSec.ID.String(), map[string]any{"permission": "triage"}, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("upgrade teamRead triage = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+projSec.ID.String()+"/risk-acceptances", map[string]any{
		"title": "Triage allowed", "kind": "bulk_triage", "state": "under_investigation", "reason": "checking", "items": []any{secItem},
	}, nil, aliceCookie); rec.Code != http.StatusCreated {
		t.Fatalf("alice triage risk acceptance = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+projSec.ID.String()+"/scans", nil, nil, aliceCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("alice triage-grant start scan = %d, want 403", rec.Code)
	}

	// Add alice to teamMaint with maintain on projSec -> finding assessment & scan start succeed while org admin routes stay 403.
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/teams/"+teamMaintResp.Team.ID.String()+"/members/"+alice.UserID.String(), map[string]any{"role": "maintainer"}, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("add alice teamMaint = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/teams/"+teamMaintResp.Team.ID.String()+"/projects/"+projSec.ID.String(), map[string]any{"permission": "maintain"}, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("grant maintain = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+projSec.ID.String()+"/finding-assessments", map[string]any{
		"vulnerability_id": "GHSA-acl-sec-1", "package_purl": "pkg:npm/lodash@4.17.20", "source_path": "package.json",
		"state": "under_investigation", "reason": "triaging as maintainer",
	}, nil, aliceCookie); rec.Code != http.StatusOK {
		t.Fatalf("alice maintain finding assessment = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+projSec.ID.String()+"/scans", nil, nil, aliceCookie); rec.Code != http.StatusCreated {
		t.Fatalf("alice maintain start scan = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/teams", map[string]any{"name": "Still Forbidden"}, nil, aliceCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("alice org-admin route = %d, want 403", rec.Code)
	}

	// Delete maintain grant -> alice reverts to triage -> start scan denied again (403).
	if rec := doJSONRequest(srv, http.MethodDelete, "/api/v1/teams/"+teamMaintResp.Team.ID.String()+"/projects/"+projSec.ID.String(), nil, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("delete maintain grant = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+projSec.ID.String()+"/scans", nil, nil, aliceCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("alice post-revoke start scan = %d, want 403", rec.Code)
	}

	// Cleanup routes return 200.
	if rec := doJSONRequest(srv, http.MethodDelete, "/api/v1/teams/"+teamReadResp.Team.ID.String()+"/members/"+alice.UserID.String(), nil, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("remove team member = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodDelete, "/api/v1/teams/"+teamMaintResp.Team.ID.String(), nil, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("delete team = %d: %s", rec.Code, rec.Body.String())
	}
}
