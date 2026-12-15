//go:build dbtest

package api

import (
	"context"
	"crypto/sha1"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/blobintegrity"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/intel"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/store"
)

func TestLargeDataEndpointsFilteringAndCSVExportDB(t *testing.T) {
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

	seedProject := func(slugPrefix string, files []struct {
		path      string
		ecosystem string
		kind      string
		content   string
		deps      []store.DependencyOccurrenceInput
	}) (store.Project, map[string]uuid.UUID) {
		slug := slugPrefix + "-" + uuid.NewString()[:8]
		proj, err := st.UpsertProject(ctx, store.Project{
			OrgID:         user.OrgID,
			Slug:          slug,
			Name:          slug,
			Provider:      "github",
			RepoFullName:  "octo/" + slug,
			DefaultBranch: "main",
			Status:        "active",
		})
		if err != nil {
			t.Fatalf("UpsertProject(%s): %v", slug, err)
		}
		entriesIn := make([]store.RepositoryFileEntry, 0, len(files))
		for _, f := range files {
			contentBytes := []byte(f.content)
			size := int64(len(contentBytes))
			h := sha1.New()
			_, _ = fmt.Fprintf(h, "blob %d\x00", len(contentBytes))
			_, _ = h.Write(contentBytes)
			blobSHA := hex.EncodeToString(h.Sum(nil))
			entriesIn = append(entriesIn, store.RepositoryFileEntry{
				Path:      f.path,
				EntryType: "blob",
				Mode:      "100644",
				SizeBytes: &size,
				BlobSHA:   blobSHA,
				Ecosystem: f.ecosystem,
				FileKind:  f.kind,
			})
		}
		snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
			OrgID: user.OrgID, ProjectID: proj.ID, Provider: "github",
			DefaultBranch: "main", CommitSHA: strings.Repeat("c", 40), TreeSHA: "tree-" + uuid.NewString()[:8],
		}, entriesIn)
		if err != nil {
			t.Fatalf("PutRepositorySnapshot(%s): %v", slug, err)
		}
		entries, err := st.RepositoryDependencyEntries(ctx, user.OrgID, snap.ID)
		if err != nil {
			t.Fatalf("RepositoryDependencyEntries(%s): %v", slug, err)
		}
		entryByPath := map[string]uuid.UUID{}
		for _, e := range entries {
			entryByPath[e.Path] = e.ID
			for _, f := range files {
				if f.path != e.Path {
					continue
				}
				contentBytes := []byte(f.content)
				blob, err := st.PutRepositoryBlob(ctx, store.RepositoryBlob{
					OrgID:         user.OrgID,
					Provider:      "github",
					BlobSHA:       e.BlobSHA,
					SizeBytes:     int64(len(contentBytes)),
					Content:       contentBytes,
					ContentSHA256: blobintegrity.ContentSHA256(contentBytes),
					Encoding:      "utf-8",
					FetchedAt:     time.Now().UTC(),
				})
				if err != nil {
					t.Fatalf("PutRepositoryBlob(%s): %v", e.Path, err)
				}
				ing, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
					OrgID: user.OrgID, SnapshotID: snap.ID, FileEntryID: e.ID,
					RepositoryBlobID: &blob.ID, Status: "fetched", MaxBytes: 1048576,
				})
				if err != nil {
					t.Fatalf("PutManifestFileIngestion(%s): %v", e.Path, err)
				}
				if err := st.ReplaceDependencyOccurrences(ctx, ing, f.deps); err != nil {
					t.Fatalf("ReplaceDependencyOccurrences(%s): %v", e.Path, err)
				}
			}
		}
		return proj, entryByPath
	}

	proj1, proj1Entries := seedProject("large-alpha", []struct {
		path      string
		ecosystem string
		kind      string
		content   string
		deps      []store.DependencyOccurrenceInput
	}{
		{
			path: "package.json", ecosystem: "npm", kind: "manifest",
			content: `{"name":"alpha","dependencies":{"lodash":"4.17.20"}}`,
			deps: []store.DependencyOccurrenceInput{
				{
					Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20",
					Relationship: "direct", Scope: "runtime", ResolvedVersion: "4.17.20",
					Locator: "package.json#lodash", Parser: "hexu-dependency-parser/3",
				},
				{
					Ecosystem: "npm", Name: "minimist", Version: "1.2.5", PURL: "pkg:npm/minimist@1.2.5",
					Relationship: "transitive", Scope: "runtime", ResolvedVersion: "1.2.5",
					Locator: "package.json#minimist", Parser: "hexu-dependency-parser/3",
				},
			},
		},
		{
			path: "apps/api/go.mod", ecosystem: "go", kind: "manifest",
			content: "module example.com/alpha\nrequire github.com/jackc/pgx/v5 v5.7.6\n",
			deps: []store.DependencyOccurrenceInput{
				{
					Ecosystem: "golang", Namespace: "github.com/jackc", Name: "pgx/v5", Version: "v5.7.6",
					PURL: "pkg:golang/github.com/jackc/pgx/v5@v5.7.6", Relationship: "direct", Scope: "unknown",
					ResolvedVersion: "v5.7.6", Locator: "go.mod#pgx", Parser: "hexu-dependency-parser/3",
				},
			},
		},
	})
	proj2, _ := seedProject("large-beta", []struct {
		path      string
		ecosystem string
		kind      string
		content   string
		deps      []store.DependencyOccurrenceInput
	}{
		{
			path: "package.json", ecosystem: "npm", kind: "manifest",
			content: `{"name":"beta","dependencies":{"lodash":"4.17.20"}}`,
			deps: []store.DependencyOccurrenceInput{
				{
					Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20",
					Relationship: "transitive", Scope: "runtime", ResolvedVersion: "4.17.20",
					Locator: "package.json#lodash", Parser: "hexu-dependency-parser/3",
				},
			},
		},
		{
			path: "go.sum", ecosystem: "go", kind: "lockfile",
			content: "gopkg.in/check.v1 v1.0.0 h1:sum=\n",
			deps: []store.DependencyOccurrenceInput{
				{
					Ecosystem: "golang", Namespace: "gopkg.in", Name: "check.v1", Version: "v1.0.0",
					PURL: "pkg:golang/gopkg.in/check.v1@v1.0.0", Relationship: "unknown", Scope: "unknown",
					ResolvedVersion: "v1.0.0", Locator: "go.sum#check.v1", Parser: "hexu-dependency-parser/3",
				},
			},
		},
	})

	regRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name":         "large-data-worker-" + uuid.NewString()[:6],
		"capabilities": map[string]any{"scan_types": []string{"dependency-vulnerabilities", "sbom-analysis"}},
	}, nil, cookie)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("POST /scan-workers = %d: %s", regRec.Code, regRec.Body.String())
	}
	var workerReg struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &workerReg)

	// Scan 1 -> proj1
	start1 := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj1.ID.String()+"/scans?scan_type=dependency-vulnerabilities", nil, nil, cookie)
	if start1.Code != http.StatusCreated {
		t.Fatalf("start scan 1 = %d: %s", start1.Code, start1.Body.String())
	}
	completeClaimedScanForTest(t, srv, workerReg.Token, []evidence.NormalizedPackage{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", SourcePath: "package.json", SourceType: "manifest"},
		{Ecosystem: "golang", Name: "github.com/jackc/pgx/v5", Version: "v5.7.6", PURL: "pkg:golang/github.com/jackc/pgx/v5@v5.7.6", SourcePath: "apps/api/go.mod", SourceType: "manifest"},
	}, []evidence.NormalizedFinding{
		{
			ID: "GHSA-shared-9901", Aliases: []string{"CVE-2026-9901"},
			Summary: "=SUM(1,2) formula test", Severity: "HIGH",
			PackagePURL: "pkg:npm/lodash@4.17.20", PackageName: "lodash", PackageVersion: "4.17.20",
			Ecosystem: "npm", SourcePath: "package.json", FixedVersions: []string{"4.17.21"},
		},
		{
			ID: "CVE-2026-9902", Severity: "MEDIUM",
			PackagePURL: "pkg:golang/github.com/jackc/pgx/v5@v5.7.6", PackageName: "github.com/jackc/pgx/v5", PackageVersion: "v5.7.6",
			Ecosystem: "golang", SourcePath: "apps/api/go.mod", FixedVersions: []string{"5.9.0"},
		},
	})

	// Scan 2 -> proj2
	start2 := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj2.ID.String()+"/scans?scan_type=dependency-vulnerabilities", nil, nil, cookie)
	if start2.Code != http.StatusCreated {
		t.Fatalf("start scan 2 = %d: %s", start2.Code, start2.Body.String())
	}
	completeClaimedScanForTest(t, srv, workerReg.Token, []evidence.NormalizedPackage{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", SourcePath: "package.json", SourceType: "manifest"},
	}, []evidence.NormalizedFinding{
		{
			ID: "GHSA-shared-9901", Aliases: []string{"CVE-2026-9901"},
			Summary: "=SUM(1,2) formula test", Severity: "HIGH",
			PackagePURL: "pkg:npm/lodash@4.17.20", PackageName: "lodash", PackageVersion: "4.17.20",
			Ecosystem: "npm", SourcePath: "package.json", FixedVersions: []string{"4.17.21"},
		},
	})

	// Extra queued SBOM scan on proj1 so /scan-requests filters & pagination see mixed status & type.
	start3 := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj1.ID.String()+"/scans?scan_type=sbom-analysis", nil, nil, cookie)
	if start3.Code != http.StatusCreated {
		t.Fatalf("start scan 3 = %d: %s", start3.Code, start3.Body.String())
	}

	// Open security PR record on proj1's lodash finding for has_pr filters & open_pr_count.
	if _, err := st.UpsertGitHubAutomationItem(ctx, store.GitHubAutomationItem{
		OrgID:          user.OrgID,
		ProjectID:      proj1.ID,
		Kind:           "pull_request",
		DedupKey:       "npm/package.json/lodash",
		Status:         "open",
		Title:          "chore(security): bump lodash to 4.17.21",
		ExternalNumber: 42,
		ExternalURL:    "https://github.com/octo/alpha/pull/42",
		BranchName:     "hexu/security/npm-lodash",
		BaseBranch:     "main",
		PackageName:    "lodash",
		Ecosystem:      "npm",
		SourcePath:     "package.json",
		TargetVersion:  "4.17.21",
		MaxSeverity:    "HIGH",
		FindingCount:   1,
	}); err != nil {
		t.Fatalf("UpsertGitHubAutomationItem: %v", err)
	}

	// Seed intelligence mirrors (KEV, EPSS, GHSA, Malware) and rebuild matches.
	seedSource := func(key string) store.IntelligenceSource {
		def, ok := intel.Definition(key)
		if !ok {
			t.Fatalf("unknown intel key %q", key)
		}
		src, err := st.EnsureIntelligenceSource(ctx, store.IntelligenceSource{
			OrgID: user.OrgID, Key: def.Key, Name: def.Name, UpstreamURL: def.UpstreamURL,
			License: def.License, Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
			Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
		})
		if err != nil {
			t.Fatalf("EnsureIntelligenceSource(%s): %v", key, err)
		}
		return src
	}
	kevSrc := seedSource(intel.KEVKey)
	epssSrc := seedSource(intel.EPSSKey)
	ghsaSrc := seedSource(intel.GHSAKey)
	malSrc := seedSource(intel.OpenSSFMaliciousKey)

	due := time.Now().UTC().Add(7 * 24 * time.Hour)
	added := time.Now().UTC().Add(-24 * time.Hour)
	epssHigh := 0.91
	epssHighPct := 0.98
	epssLow := 0.22
	epssLowPct := 0.65

	if err := st.ReplaceIntelligenceItems(ctx, user.OrgID, kevSrc.ID, []store.IntelligenceItemInput{{
		ExternalID: "CVE-2026-9901", KEVExploited: true, VendorProject: "OpenJS", Product: "Lodash",
		VulnerabilityName: "Lodash prototype flaw", RequiredAction: "Upgrade to 4.17.21",
		Notes: "Confirmed active exploitation", EvidenceURL: "https://www.cisa.gov/kev#CVE-2026-9901",
		ReferenceURLs: []string{"https://nvd.nist.gov/vuln/detail/CVE-2026-9901"},
		DateAdded:     &added, DueDate: &due,
		Raw: json.RawMessage(`{"cveID":"CVE-2026-9901"}`), RawSHA256: strings.Repeat("1", 64),
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkIntelligenceSourceSucceeded(ctx, kevSrc.ID, 1, strings.Repeat("1", 64), "2026.12.07"); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceIntelligenceItems(ctx, user.OrgID, epssSrc.ID, []store.IntelligenceItemInput{
		{
			ExternalID: "CVE-2026-9901", EPSSScore: &epssHigh, EPSSPercentile: &epssHighPct,
			Raw: json.RawMessage(`{"cve":"CVE-2026-9901"}`), RawSHA256: strings.Repeat("2", 64),
		},
		{
			ExternalID: "CVE-2026-9902", EPSSScore: &epssLow, EPSSPercentile: &epssLowPct,
			Raw: json.RawMessage(`{"cve":"CVE-2026-9902"}`), RawSHA256: strings.Repeat("3", 64),
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkIntelligenceSourceSucceeded(ctx, epssSrc.ID, 2, strings.Repeat("2", 64), "2026-12-07"); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceIntelligenceItems(ctx, user.OrgID, ghsaSrc.ID, []store.IntelligenceItemInput{{
		ExternalID: "GHSA-shared-9901", Aliases: []string{"CVE-2026-9901"},
		Notes: "Severity: HIGH", UpstreamModifiedAt: &added,
		Raw: json.RawMessage(`{"id":"GHSA-shared-9901","severity":"HIGH"}`), RawSHA256: strings.Repeat("4", 64),
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkIntelligenceSourceSucceeded(ctx, ghsaSrc.ID, 1, strings.Repeat("4", 64), "rev-1"); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceIntelligenceItems(ctx, user.OrgID, malSrc.ID, []store.IntelligenceItemInput{{
		ExternalID: "MAL-2026-0001", Product: "evil-pkg", Notes: "Malicious package warning",
		UpstreamModifiedAt: &added,
		Raw:                json.RawMessage(`{"id":"MAL-2026-0001","severity":"CRITICAL"}`), RawSHA256: strings.Repeat("5", 64),
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkIntelligenceSourceSucceeded(ctx, malSrc.ID, 1, strings.Repeat("5", 64), "rev-1"); err != nil {
		t.Fatal(err)
	}
	if err := st.RebuildIntelligenceMatches(ctx, user.OrgID); err != nil {
		t.Fatal(err)
	}

	// Seed jobs with distinct types & terminal/active statuses.
	j1, err := st.EnqueueJob(ctx, user.OrgID, &proj1.ID, "large_data_job_alpha", json.RawMessage(`{}`), 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnqueueJob(ctx, user.OrgID, &proj2.ID, "large_data_job_beta", json.RawMessage(`{}`), 5); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, `UPDATE jobs SET status='succeeded', completed_at=now() WHERE id=$1`, j1.ID); err != nil {
		t.Fatal(err)
	}

	// 1. /api/v1/intelligence/sources exposes matched impact counts.
	srcRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/sources", nil, nil, cookie)
	if srcRec.Code != http.StatusOK {
		t.Fatalf("GET /intelligence/sources = %d: %s", srcRec.Code, srcRec.Body.String())
	}
	var srcBody struct {
		Sources []store.IntelligenceSource `json:"sources"`
	}
	_ = json.Unmarshal(srcRec.Body.Bytes(), &srcBody)
	var foundKEVSrc bool
	for _, s := range srcBody.Sources {
		if s.Key == intel.KEVKey && s.MatchedFindings == 2 && s.MatchedProjects == 2 {
			foundKEVSrc = true
		}
	}
	if !foundKEVSrc {
		t.Fatalf("expected cisa-kev matched_findings=2 matched_projects=2, got %+v", srcBody.Sources)
	}

	// 2. /api/v1/intelligence/items with kinds, source, matched_only, sort & validation errors.
	itemsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/items?kind=advisories&matched_only=true&sort=impact", nil, nil, cookie)
	if itemsRec.Code != http.StatusOK {
		t.Fatalf("GET /intelligence/items = %d: %s", itemsRec.Code, itemsRec.Body.String())
	}
	var itemsBody struct {
		Items   []store.IntelligenceItemRecord `json:"items"`
		Summary store.IntelligenceItemsSummary `json:"summary"`
		Page    struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	_ = json.Unmarshal(itemsRec.Body.Bytes(), &itemsBody)
	if itemsBody.Page.Total != 2 || len(itemsBody.Items) != 2 {
		t.Fatalf("expected 2 matched advisory items (excluding epss & unmatched malware), got total=%d len=%d", itemsBody.Page.Total, len(itemsBody.Items))
	}
	if itemsBody.Summary.TotalKEV != 1 || itemsBody.Summary.TotalMalware != 1 || itemsBody.Summary.TotalScores != 2 {
		t.Fatalf("unexpected items summary counts: %+v", itemsBody.Summary)
	}
	var sawProvenance bool
	for _, it := range itemsBody.Items {
		if it.SourceKey == intel.KEVKey && it.SourceUpstreamURL != "" && it.SourceLicense == "CC0-1.0" &&
			it.RawSHA256 != "" && it.MatchedProjects == 2 && len(it.MatchedProjectNames) == 2 {
			sawProvenance = true
		}
	}
	if !sawProvenance {
		t.Fatalf("expected full provenance & matched repos on KEV item, got %+v", itemsBody.Items)
	}
	malRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/items?kind=malware", nil, nil, cookie)
	if malRec.Code != http.StatusOK {
		t.Fatalf("GET /intelligence/items?kind=malware = %d", malRec.Code)
	}
	var malBody struct {
		Items []store.IntelligenceItemRecord `json:"items"`
	}
	_ = json.Unmarshal(malRec.Body.Bytes(), &malBody)
	if len(malBody.Items) != 1 || malBody.Items[0].ExternalID != "MAL-2026-0001" {
		t.Fatalf("expected MAL-2026-0001, got %+v", malBody.Items)
	}
	scoresRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/items?kind=scores&sort=epss", nil, nil, cookie)
	if scoresRec.Code != http.StatusOK {
		t.Fatalf("GET /intelligence/items?kind=scores = %d", scoresRec.Code)
	}
	var scoresBody struct {
		Items []store.IntelligenceItemRecord `json:"items"`
	}
	_ = json.Unmarshal(scoresRec.Body.Bytes(), &scoresBody)
	if len(scoresBody.Items) != 2 || scoresBody.Items[0].ExternalID != "CVE-2026-9901" {
		t.Fatalf("expected EPSS sorted descending with CVE-2026-9901 first, got %+v", scoresBody.Items)
	}
	if bad := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/items?kind=bogus", nil, nil, cookie); bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid kind, got %d", bad.Code)
	}
	if bad := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/items?source=bogus", nil, nil, cookie); bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid source, got %d", bad.Code)
	}

	// 3. /api/v1/intelligence/matches source/ecosystem/sort filters.
	allMatchesRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/matches", nil, nil, cookie)
	if allMatchesRec.Code != http.StatusOK {
		t.Fatalf("GET /intelligence/matches (all) = %d: %s", allMatchesRec.Code, allMatchesRec.Body.String())
	}
	var allMatchesBody struct {
		Summary struct {
			Ecosystems []string `json:"ecosystems"`
		} `json:"summary"`
	}
	_ = json.Unmarshal(allMatchesRec.Body.Bytes(), &allMatchesBody)
	if len(allMatchesBody.Summary.Ecosystems) < 2 {
		t.Fatalf("expected >=2 summary ecosystems across all matches, got %v", allMatchesBody.Summary.Ecosystems)
	}
	matchesRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/matches?source=cisa-kev&ecosystem=npm&sort=epss", nil, nil, cookie)
	if matchesRec.Code != http.StatusOK {
		t.Fatalf("GET /intelligence/matches = %d: %s", matchesRec.Code, matchesRec.Body.String())
	}
	var matchesBody struct {
		Matches []store.IntelligenceMatch `json:"matches"`
	}
	_ = json.Unmarshal(matchesRec.Body.Bytes(), &matchesBody)
	if len(matchesBody.Matches) != 2 {
		t.Fatalf("expected 2 KEV npm matches, got matches=%d", len(matchesBody.Matches))
	}

	// 4. /api/v1/findings/advisories aggregation + filters.
	advRec := doJSONRequest(srv, http.MethodGet, "/api/v1/findings/advisories?sort=repos", nil, nil, cookie)
	if advRec.Code != http.StatusOK {
		t.Fatalf("GET /findings/advisories = %d: %s", advRec.Code, advRec.Body.String())
	}
	var advBody struct {
		Advisories []store.PortfolioAdvisoryGroup `json:"advisories"`
		Page       struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	_ = json.Unmarshal(advRec.Body.Bytes(), &advBody)
	if advBody.Page.Total != 2 || len(advBody.Advisories) != 2 {
		t.Fatalf("expected 2 advisory groups, got %d (%+v)", advBody.Page.Total, advBody.Advisories)
	}
	firstAdv := advBody.Advisories[0]
	if firstAdv.VulnerabilityID != "GHSA-shared-9901" || firstAdv.Severity != "HIGH" || firstAdv.EffectiveSeverity != "CRITICAL" || firstAdv.ProjectCount != 2 || firstAdv.OpenPRCount != 1 || len(firstAdv.SourceKeys) < 2 {
		t.Fatalf("expected GHSA-shared-9901 first with raw HIGH, policy-escalated CRITICAL, project_count=2 open_pr_count=1 and sources, got %+v", firstAdv)
	}
	pkgRec := doJSONRequest(srv, http.MethodGet, "/api/v1/findings/packages?kev=true", nil, nil, cookie)
	if pkgRec.Code != http.StatusOK {
		t.Fatalf("GET /findings/packages?kev=true = %d", pkgRec.Code)
	}
	var pkgBody struct {
		Packages []store.PortfolioPackageGroup `json:"packages"`
	}
	_ = json.Unmarshal(pkgRec.Body.Bytes(), &pkgBody)
	if len(pkgBody.Packages) != 2 || pkgBody.Packages[0].MaxSeverity != "HIGH" || pkgBody.Packages[0].EffectiveSeverity != "CRITICAL" {
		t.Fatalf("expected policy-escalated effective_severity=CRITICAL on KEV package groups, got %+v", pkgBody.Packages)
	}
	advNoPR := doJSONRequest(srv, http.MethodGet, "/api/v1/findings/advisories?has_pr=false", nil, nil, cookie)
	if advNoPR.Code != http.StatusOK {
		t.Fatalf("GET /findings/advisories?has_pr=false = %d", advNoPR.Code)
	}
	var advNoPRBody struct {
		Advisories []store.PortfolioAdvisoryGroup `json:"advisories"`
	}
	_ = json.Unmarshal(advNoPR.Body.Bytes(), &advNoPRBody)
	if len(advNoPRBody.Advisories) != 2 {
		t.Fatalf("expected both advisories to have findings without PR (proj2 lodash & proj1 pgx), got %+v", advNoPRBody.Advisories)
	}
	if bad := doJSONRequest(srv, http.MethodGet, "/api/v1/findings/advisories?sort=bad", nil, nil, cookie); bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid sort on /findings/advisories, got %d", bad.Code)
	}

	// 5. /api/v1/findings CSV export + formula neutralization + has_pr/source filters.
	csvRec := doJSONRequest(srv, http.MethodGet, "/api/v1/findings?source=cisa-kev&has_pr=true&format=csv", nil, nil, cookie)
	if csvRec.Code != http.StatusOK {
		t.Fatalf("GET /findings?format=csv = %d: %s", csvRec.Code, csvRec.Body.String())
	}
	if ct := csvRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("expected text/csv Content-Type, got %q", ct)
	}
	if cd := csvRec.Header().Get("Content-Disposition"); !strings.Contains(cd, "hexu-findings.csv") {
		t.Fatalf("expected hexu-findings.csv disposition, got %q", cd)
	}
	csvRows, err := csv.NewReader(strings.NewReader(csvRec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v\n%s", err, csvRec.Body.String())
	}
	if len(csvRows) != 2 || csvRows[1][0] != "GHSA-shared-9901" || csvRows[1][1] != "HIGH" || csvRows[1][2] != "CRITICAL" || csvRows[1][13] != "'=SUM(1,2) formula test" {
		t.Fatalf("unexpected CSV rows (expected header + 1 neutralized KEV+PR row with effective_severity): %+v", csvRows)
	}
	if len(csvRows[0]) != 17 || csvRows[0][14] != "exposure" || csvRows[0][15] != "reachability" || csvRows[0][16] != "reachability_source" {
		t.Fatalf("expected exposure, reachability, reachability_source appended as the last CSV columns, got header %v", csvRows[0])
	}
	switch csvRows[1][14] {
	case store.ExposureRuntime, store.ExposureDevelopment, store.ExposureUnknown:
	default:
		t.Fatalf("unexpected CSV exposure value %q", csvRows[1][14])
	}
	for _, path := range []string{"/api/v1/findings", "/api/v1/findings/packages", "/api/v1/findings/advisories"} {
		if bad := doJSONRequest(srv, http.MethodGet, path+"?exposure=prod", nil, nil, cookie); bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "invalid_exposure") {
			t.Fatalf("expected 400 invalid_exposure on %s, got %d: %s", path, bad.Code, bad.Body.String())
		}
	}
	fJSONRec := doJSONRequest(srv, http.MethodGet, "/api/v1/findings?source=cisa-kev&has_pr=true", nil, nil, cookie)
	if fJSONRec.Code != http.StatusOK {
		t.Fatalf("GET /findings = %d", fJSONRec.Code)
	}
	var fJSONBody struct {
		Findings []store.PortfolioFinding `json:"findings"`
	}
	_ = json.Unmarshal(fJSONRec.Body.Bytes(), &fJSONBody)
	if len(fJSONBody.Findings) != 1 || fJSONBody.Findings[0].Severity != "HIGH" || fJSONBody.Findings[0].EffectiveSeverity != "CRITICAL" {
		t.Fatalf("expected raw HIGH + policy-escalated CRITICAL on JSON /findings, got %+v", fJSONBody.Findings)
	}

	// 6. /api/v1/dependency-index filters: project_id, relationship=direct, kev_only=true, relationship=unknown.
	depIdxRec := doJSONRequest(srv, http.MethodGet, "/api/v1/dependency-index?project_id="+proj1.ID.String()+"&relationship=direct&kev_only=true", nil, nil, cookie)
	if depIdxRec.Code != http.StatusOK {
		t.Fatalf("GET /dependency-index = %d: %s", depIdxRec.Code, depIdxRec.Body.String())
	}
	var depIdxBody struct {
		Entries []store.DependencyIndexEntry `json:"entries"`
	}
	_ = json.Unmarshal(depIdxRec.Body.Bytes(), &depIdxBody)
	if len(depIdxBody.Entries) != 1 || depIdxBody.Entries[0].Package.Name != "lodash" || depIdxBody.Entries[0].DirectCount < 1 || depIdxBody.Entries[0].UnknownCount != 0 {
		t.Fatalf("expected 1 direct KEV lodash entry with unknown_count=0, got %+v", depIdxBody.Entries)
	}
	depUnkRec := doJSONRequest(srv, http.MethodGet, "/api/v1/dependency-index?relationship=unknown&q=check.v1", nil, nil, cookie)
	if depUnkRec.Code != http.StatusOK {
		t.Fatalf("GET /dependency-index?relationship=unknown = %d: %s", depUnkRec.Code, depUnkRec.Body.String())
	}
	var depUnkBody struct {
		Entries []store.DependencyIndexEntry `json:"entries"`
	}
	_ = json.Unmarshal(depUnkRec.Body.Bytes(), &depUnkBody)
	if len(depUnkBody.Entries) != 1 || depUnkBody.Entries[0].Package.Name != "check.v1" || depUnkBody.Entries[0].UnknownCount != 1 {
		t.Fatalf("expected 1 check.v1 entry with unknown_count=1, got %+v", depUnkBody.Entries)
	}

	// 7. /api/v1/projects/:id/inventory dependency search, relationship, and file_entry_id filters.
	goEntryID := proj1Entries["apps/api/go.mod"]
	invRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+proj1.ID.String()+"/inventory?relationship=direct&file_entry_id="+goEntryID.String()+"&q=pgx", nil, nil, cookie)
	if invRec.Code != http.StatusOK {
		t.Fatalf("GET /projects/:id/inventory filtered = %d: %s", invRec.Code, invRec.Body.String())
	}
	var invBody struct {
		Dependencies   []store.DependencyOccurrence `json:"dependencies"`
		DependencyPage struct {
			Total int `json:"total"`
		} `json:"dependency_page"`
	}
	_ = json.Unmarshal(invRec.Body.Bytes(), &invBody)
	if invBody.DependencyPage.Total != 1 || len(invBody.Dependencies) != 1 || invBody.Dependencies[0].Package.Name != "pgx/v5" {
		t.Fatalf("expected 1 filtered pgx/v5 dependency, got total=%d deps=%+v", invBody.DependencyPage.Total, invBody.Dependencies)
	}

	// 8. /api/v1/scan-requests server-side pagination, status, scan_type & summary.
	allScansRec := doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests?limit=2&offset=1", nil, nil, cookie)
	if allScansRec.Code != http.StatusOK {
		t.Fatalf("GET /scan-requests paginated = %d: %s", allScansRec.Code, allScansRec.Body.String())
	}
	var scansBody struct {
		ScanRequests []store.ScanRequest       `json:"scan_requests"`
		Summary      store.ScanRequestsSummary `json:"summary"`
		Page         struct {
			Limit  int `json:"limit"`
			Offset int `json:"offset"`
			Total  int `json:"total"`
		} `json:"page"`
	}
	_ = json.Unmarshal(allScansRec.Body.Bytes(), &scansBody)
	if scansBody.Page.Total != 3 || scansBody.Page.Offset != 1 || len(scansBody.ScanRequests) != 2 ||
		scansBody.Summary.Total != 3 || scansBody.Summary.Succeeded != 2 || scansBody.Summary.Active != 1 {
		t.Fatalf("unexpected paginated scan-requests response: %+v", scansBody)
	}
	scansRec := doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests?project_id="+proj1.ID.String()+"&status=active&scan_type=sbom-analysis&limit=1&offset=0", nil, nil, cookie)
	if scansRec.Code != http.StatusOK {
		t.Fatalf("GET /scan-requests filtered = %d: %s", scansRec.Code, scansRec.Body.String())
	}
	var filteredScansBody struct {
		ScanRequests []store.ScanRequest       `json:"scan_requests"`
		Summary      store.ScanRequestsSummary `json:"summary"`
		Page         struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	_ = json.Unmarshal(scansRec.Body.Bytes(), &filteredScansBody)
	if filteredScansBody.Page.Total != 1 || len(filteredScansBody.ScanRequests) != 1 ||
		filteredScansBody.ScanRequests[0].ScanType != "sbom-analysis" ||
		filteredScansBody.Summary.Total != 1 || filteredScansBody.Summary.Queued != 1 {
		t.Fatalf("unexpected filtered scan-requests response: %+v", filteredScansBody)
	}

	// 9. /api/v1/jobs server-side pagination, status, type, q & summary.types.
	jobsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/jobs?status=succeeded&type=large_data_job_alpha&q=alpha&limit=1&offset=0", nil, nil, cookie)
	if jobsRec.Code != http.StatusOK {
		t.Fatalf("GET /jobs filtered = %d: %s", jobsRec.Code, jobsRec.Body.String())
	}
	var jobsBody struct {
		Jobs    []store.Job       `json:"jobs"`
		Summary store.JobsSummary `json:"summary"`
		Page    struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	_ = json.Unmarshal(jobsRec.Body.Bytes(), &jobsBody)
	if jobsBody.Page.Total != 1 || len(jobsBody.Jobs) != 1 || jobsBody.Jobs[0].Type != "large_data_job_alpha" || len(jobsBody.Summary.Types) < 2 {
		t.Fatalf("unexpected filtered jobs response: %+v", jobsBody)
	}

	// 10. /api/v1/sboms latest_only, q search, and full-catalog summary.
	// Complete the already-queued sbom-analysis scan on proj1 first, then start & complete a second one.
	sbomPkgs := []evidence.NormalizedPackage{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", SourcePath: "package.json", SourceType: "manifest"},
	}
	completeClaimedScanForTest(t, srv, workerReg.Token, sbomPkgs, nil)
	extraSBOM := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj1.ID.String()+"/scans?scan_type=sbom-analysis", nil, nil, cookie)
	if extraSBOM.Code != http.StatusCreated {
		t.Fatalf("start second sbom scan = %d: %s", extraSBOM.Code, extraSBOM.Body.String())
	}
	completeClaimedScanForTest(t, srv, workerReg.Token, sbomPkgs, nil)
	sbomAllRec := doJSONRequest(srv, http.MethodGet, "/api/v1/sboms?limit=1&offset=0", nil, nil, cookie)
	if sbomAllRec.Code != http.StatusOK {
		t.Fatalf("GET /sboms = %d: %s", sbomAllRec.Code, sbomAllRec.Body.String())
	}
	var sbomBody struct {
		SBOMs   []store.SBOMCatalogEntry `json:"sboms"`
		Summary store.SBOMCatalogSummary `json:"summary"`
		Page    struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	_ = json.Unmarshal(sbomAllRec.Body.Bytes(), &sbomBody)
	if sbomBody.Page.Total != 4 || sbomBody.Summary.Total != 4 || sbomBody.Summary.SyftCount != 2 ||
		sbomBody.Summary.DependencyScanCount != 2 || sbomBody.Summary.ProjectsCovered != 2 {
		t.Fatalf("expected full-catalog SBOM summary despite limit=1, got page=%+v summary=%+v", sbomBody.Page, sbomBody.Summary)
	}
	sbomLatestRec := doJSONRequest(srv, http.MethodGet, "/api/v1/sboms?latest_only=true&q=large-alpha", nil, nil, cookie)
	if sbomLatestRec.Code != http.StatusOK {
		t.Fatalf("GET /sboms?latest_only=true&q=large-alpha = %d: %s", sbomLatestRec.Code, sbomLatestRec.Body.String())
	}
	var sbomLatestBody struct {
		SBOMs   []store.SBOMCatalogEntry `json:"sboms"`
		Summary store.SBOMCatalogSummary `json:"summary"`
		Page    struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	_ = json.Unmarshal(sbomLatestRec.Body.Bytes(), &sbomLatestBody)
	if sbomLatestBody.Page.Total != 1 || len(sbomLatestBody.SBOMs) != 1 ||
		sbomLatestBody.SBOMs[0].ProjectID != proj1.ID || sbomLatestBody.SBOMs[0].ScanType != "sbom-analysis" ||
		sbomLatestBody.Summary.ProjectsCovered != 1 {
		t.Fatalf("expected 1 deduped sbom-analysis entry for large-alpha, got %+v", sbomLatestBody)
	}
}
