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
	"github.com/dvorinka/hexu/internal/intel"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/store"
)

func TestSeverityPolicyAPIAndMatchRescoringDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM scan_runs WHERE org_id=$1`, user.OrgID)
	})

	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, nil, zap.NewNop(), artStore)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)

	// Mint read and write tokens; PUT/DELETE /intelligence/policy require admin scope.
	mintToken := func(name string, scopes []string) map[string]string {
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{"name": name, "scopes": scopes}, nil, cookie)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create token %s = %d: %s", name, rec.Code, rec.Body.String())
		}
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return map[string]string{"Authorization": "Bearer " + out.Token}
	}
	readAuth := mintToken("policy-read", []string{"read"})
	writeAuth := mintToken("policy-write", []string{"read", "write"})

	// 1. Read default policy with read-scoped token.
	getRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/policy", nil, readAuth)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /intelligence/policy = %d: %s", getRec.Code, getRec.Body.String())
	}
	var policyResp struct {
		Policy store.SeverityPolicyRecord `json:"policy"`
	}
	_ = json.Unmarshal(getRec.Body.Bytes(), &policyResp)
	if policyResp.Policy.Customized || policyResp.Policy.EPSSHighThreshold != 0.5 {
		t.Fatalf("unexpected default policy: %+v", policyResp.Policy)
	}

	// 2. Write & read tokens cannot mutate or reset policy without admin scope.
	for _, headers := range []map[string]string{readAuth, writeAuth} {
		putForbidden := doJSONRequest(srv, http.MethodPut, "/api/v1/intelligence/policy", map[string]any{"kev_bonus": 40}, headers)
		if putForbidden.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on PUT without admin scope, got %d", putForbidden.Code)
		}
		delForbidden := doJSONRequest(srv, http.MethodDelete, "/api/v1/intelligence/policy", nil, headers)
		if delForbidden.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on DELETE without admin scope, got %d", delForbidden.Code)
		}
	}

	// 3. Invalid threshold ordering fails cleanly with 400.
	badRec := doJSONRequest(srv, http.MethodPut, "/api/v1/intelligence/policy", map[string]any{
		"epss_high_threshold":     0.4,
		"epss_elevated_threshold": 0.4,
	}, nil, cookie)
	if badRec.Code != http.StatusBadRequest || apiErrorCode(t, badRec) != "invalid_policy" {
		t.Fatalf("expected 400 invalid_policy, got %d: %s", badRec.Code, badRec.Body.String())
	}

	// 4. Seed project, scan finding, and intelligence mirrors to verify dynamic match scoring.
	proj := seedUpdateProjectWithSnapshot(t, st, user, "policy-eval", false)
	regRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name":         "policy-worker-" + uuid.NewString()[:6],
		"capabilities": map[string]any{"scan_types": []string{"dependency-vulnerabilities"}},
	}, nil, cookie)
	if regRec.Code != http.StatusCreated {
		t.Fatal(regRec.Body.String())
	}
	var reg struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &reg)
	startRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/scans?scan_type=dependency-vulnerabilities", nil, nil, cookie)
	if startRec.Code != http.StatusCreated {
		t.Fatal(startRec.Body.String())
	}
	completeClaimedScanForTest(t, srv, reg.Token, []evidence.NormalizedPackage{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", SourcePath: "package.json", SourceType: "manifest"},
	}, []evidence.NormalizedFinding{
		{
			ID: "GHSA-pol-1", Aliases: []string{"CVE-2026-4444"},
			Summary: "Advisory test finding", Severity: "LOW",
			PackagePURL: "pkg:npm/lodash@4.17.20", PackageName: "lodash", PackageVersion: "4.17.20",
			Ecosystem: "npm", SourcePath: "package.json",
		},
	})

	// Seed local EPSS (0.40) and OSV sources & rebuild matches.
	epssDef, _ := intel.Definition(intel.EPSSKey)
	osvDef, _ := intel.Definition(intel.OSVKey)
	epssSrc, err := st.EnsureIntelligenceSource(ctx, store.IntelligenceSource{
		OrgID: user.OrgID, Key: epssDef.Key, Name: epssDef.Name, UpstreamURL: epssDef.UpstreamURL,
		License: epssDef.License, Attribution: epssDef.Attribution, RedistributionClass: epssDef.RedistributionClass,
		Transformer: epssDef.Transformer, NormalizationVersion: epssDef.NormalizationVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	osvSrc, err := st.EnsureIntelligenceSource(ctx, store.IntelligenceSource{
		OrgID: user.OrgID, Key: osvDef.Key, Name: osvDef.Name, UpstreamURL: osvDef.UpstreamURL,
		License: osvDef.License, Attribution: osvDef.Attribution, RedistributionClass: osvDef.RedistributionClass,
		Transformer: osvDef.Transformer, NormalizationVersion: osvDef.NormalizationVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	epssVal := 0.40
	pctVal := 0.85
	if err := st.ReplaceIntelligenceItems(ctx, user.OrgID, epssSrc.ID, []store.IntelligenceItemInput{{
		ExternalID: "CVE-2026-4444", EPSSScore: &epssVal, EPSSPercentile: &pctVal,
		Raw: json.RawMessage(`{"cve":"CVE-2026-4444"}`), RawSHA256: "1111111111111111111111111111111111111111111111111111111111111111",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceIntelligenceItems(ctx, user.OrgID, osvSrc.ID, []store.IntelligenceItemInput{{
		ExternalID: "GHSA-pol-1", Aliases: []string{"CVE-2026-4444"},
		Raw: json.RawMessage(`{"id":"GHSA-pol-1"}`), RawSHA256: "2222222222222222222222222222222222222222222222222222222222222222",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.RebuildIntelligenceMatches(ctx, user.OrgID); err != nil {
		t.Fatal(err)
	}

	type matchesBody struct {
		Matches []struct {
			EffectiveSeverity      string              `json:"effective_severity"`
			ExploitationLikelihood string              `json:"exploitation_likelihood"`
			PriorityScore          int                 `json:"priority_score"`
			ScoreBreakdown         []intel.ScoreFactor `json:"score_breakdown"`
		} `json:"matches"`
		Policy store.SeverityPolicyRecord `json:"policy"`
	}

	// Default policy: EPSS 0.40 -> elevated_probability, LOW escalated to MEDIUM, LOW(10) + EPSS(10) + OSV(5) = 25.
	mDefRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/matches?project_id="+proj.ID.String(), nil, readAuth)
	if mDefRec.Code != http.StatusOK {
		t.Fatalf("GET /intelligence/matches = %d: %s", mDefRec.Code, mDefRec.Body.String())
	}
	var mDef matchesBody
	_ = json.Unmarshal(mDefRec.Body.Bytes(), &mDef)
	if len(mDef.Matches) != 1 || mDef.Matches[0].ExploitationLikelihood != "elevated_probability" ||
		mDef.Matches[0].EffectiveSeverity != "MEDIUM" || mDef.Matches[0].PriorityScore != 25 || mDef.Policy.Customized {
		t.Fatalf("unexpected default match evaluation: %+v", mDef)
	}

	// Custom policy: lower EPSS high threshold to 0.35 & boost EPSS/advisory weights -> high_probability, CRITICAL floor, score 49.
	putRec := doJSONRequest(srv, http.MethodPut, "/api/v1/intelligence/policy", map[string]any{
		"epss_high_threshold":          0.35,
		"epss_high_min_severity":       "CRITICAL",
		"epss_max_bonus":               60,
		"advisory_corroboration_bonus": 15,
	}, nil, cookie)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /intelligence/policy = %d: %s", putRec.Code, putRec.Body.String())
	}

	mCustRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/matches?project_id="+proj.ID.String(), nil, readAuth)
	var mCust matchesBody
	_ = json.Unmarshal(mCustRec.Body.Bytes(), &mCust)
	if len(mCust.Matches) != 1 || mCust.Matches[0].ExploitationLikelihood != "high_probability" ||
		mCust.Matches[0].EffectiveSeverity != "CRITICAL" || mCust.Matches[0].PriorityScore != 10+24+15 || !mCust.Policy.Customized {
		t.Fatalf("unexpected custom match evaluation: %+v", mCust)
	}

	// Reset restores default evaluation immediately.
	delRec := doJSONRequest(srv, http.MethodDelete, "/api/v1/intelligence/policy", nil, nil, cookie)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /intelligence/policy = %d: %s", delRec.Code, delRec.Body.String())
	}
	mResetRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/matches?project_id="+proj.ID.String(), nil, readAuth)
	var mReset matchesBody
	_ = json.Unmarshal(mResetRec.Body.Bytes(), &mReset)
	if mReset.Policy.Customized || mReset.Matches[0].PriorityScore != 25 || mReset.Matches[0].EffectiveSeverity != "MEDIUM" {
		t.Fatalf("expected restored default match evaluation after reset, got %+v", mReset)
	}
}
