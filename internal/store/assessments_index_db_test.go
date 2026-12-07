//go:build dbtest

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/scancontract"
)

func seedSucceededScanEvidence(t *testing.T, st *Store, ctx context.Context, orgID, projectID, userID uuid.UUID, findings []ScanFinding) ScanRun {
	t.Helper()
	suffix := uuid.NewString()[:8]
	worker, _ := registerTestScanWorker(t, st, ctx, orgID, userID, "ev-worker-"+suffix, []string{"dependency-vulnerabilities"})
	req, _, engine := mustCreateTestScanRequest(t, st, ctx, orgID, projectID, userID, scancontract.ScanDependencyVulnerabilities, 1, nil)
	run, work, err := st.ClaimScanRun(ctx, worker)
	if err != nil {
		t.Fatalf("claim scan run for evidence: %v", err)
	}
	normSHA := strings.Repeat("e", 64)
	finished := time.Now().UTC()
	res := scancontract.ResultEnvelope{
		Contract:      scancontract.Version,
		ScanRequestID: req.ID,
		ScanRunID:     run.ID,
		OrgID:         orgID,
		InputDigest:   work.InputDigest,
		Status:        scancontract.ResultSucceeded,
		Engine: scancontract.EngineEvidence{
			Name: engine.Name, Version: engine.Version, ConfigSHA256: engine.ConfigSHA256,
		},
		StartedAt:  finished.Add(-time.Second),
		FinishedAt: finished,
		RawOutput: &scancontract.ArtifactRef{
			Kind: scancontract.ArtifactRawOutput, Storage: "control-plane",
			Key: artifacts.RunKeyPrefix(orgID, run.ID) + "raw.json", SHA256: strings.Repeat("f", 64), SizeBytes: 64, MediaType: "application/json",
		},
		NormalizedOutput: &scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key: artifacts.RunKeyPrefix(orgID, run.ID) + "normalized.json", SHA256: normSHA, SizeBytes: 64, MediaType: "application/json", Schema: "hexu.scan.normalized.v1",
		},
		Summary: scancontract.ScanSummary{PackageCount: 1, FindingCount: len(findings)},
	}
	ev := &ScanEvidenceInput{
		ScanType:         string(scancontract.ScanDependencyVulnerabilities),
		Schema:           "hexu.scan.normalized.v1",
		NormalizedSHA256: normSHA,
		Packages: []ScanPackage{
			{Ecosystem: "golang", Name: "example.com/mod", Version: "v1.0.0", PURL: "pkg:golang/example.com/mod@v1.0.0", SourcePath: "go.mod", SourceType: "lockfile", DependencyGroups: []string{}},
		},
		Findings: findings,
	}
	if err := st.CompleteScanRun(ctx, worker, res, ev); err != nil {
		t.Fatalf("complete scan run for evidence: %v", err)
	}
	return run
}

func seedSnapshotDependencies(t *testing.T, st *Store, ctx context.Context, orgID, projectID uuid.UUID, createdAt time.Time, manifestPath, ecosystem string, deps []DependencyOccurrenceInput) RepositorySnapshot {
	t.Helper()
	commit := hex.EncodeToString(sha256.New().Sum([]byte(projectID.String() + manifestPath + createdAt.String())))[:40]
	tree := strings.Repeat("1", 40)
	snap, err := st.PutRepositorySnapshot(ctx, RepositorySnapshot{
		OrgID: orgID, ProjectID: projectID, Provider: "github", DefaultBranch: "main",
		CommitSHA: commit, TreeSHA: tree,
	}, []RepositoryFileEntry{
		{Path: manifestPath, EntryType: "blob", Mode: "100644", BlobSHA: strings.Repeat("2", 40), Ecosystem: ecosystem, FileKind: "manifest"},
	})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE repository_snapshots SET created_at=$2 WHERE id=$1`, snap.ID, createdAt); err != nil {
		t.Fatalf("update snapshot created_at: %v", err)
	}
	entries, err := st.RepositoryDependencyEntries(ctx, orgID, snap.ID)
	if err != nil || len(entries) != 1 {
		t.Fatalf("RepositoryDependencyEntries count=%d err=%v", len(entries), err)
	}
	ing, err := st.PutManifestFileIngestion(ctx, ManifestFileIngestion{
		OrgID: orgID, SnapshotID: snap.ID, FileEntryID: entries[0].ID, Status: "fetched", MaxBytes: 1024 * 1024,
	})
	if err != nil {
		t.Fatalf("PutManifestFileIngestion: %v", err)
	}
	if err := st.ReplaceDependencyOccurrences(ctx, ing, deps); err != nil {
		t.Fatalf("ReplaceDependencyOccurrences: %v", err)
	}
	return snap
}

func TestFindingAssessmentsUpsertAndExpiry(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "assess-proj", "active")

	seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, userID, []ScanFinding{
		{
			VulnerabilityID: "CVE-2026-0001", Severity: "HIGH",
			PackagePURL: "pkg:golang/example.com/mod@v1.0.0", PackageName: "example.com/mod",
			PackageVersion: "v1.0.0", Ecosystem: "golang", SourcePath: "go.mod",
		},
	})

	exists, err := st.FindingEvidenceExists(ctx, orgID, project.ID, "pkg:golang/example.com/mod@v1.0.0", "CVE-2026-0001", "go.mod")
	if err != nil || !exists {
		t.Fatalf("FindingEvidenceExists exact = (%v, %v), want (true, nil)", exists, err)
	}
	missing, err := st.FindingEvidenceExists(ctx, orgID, project.ID, "pkg:golang/example.com/mod@v1.0.0", "CVE-2026-9999", "go.mod")
	if err != nil || missing {
		t.Fatalf("FindingEvidenceExists unknown = (%v, %v), want (false, nil)", missing, err)
	}

	fp := strings.Repeat("a", 64)
	future := time.Now().UTC().Add(24 * time.Hour)
	if _, err := st.UpsertFindingAssessment(ctx, FindingAssessment{
		OrgID: orgID, ProjectID: project.ID, Fingerprint: fp,
		VulnerabilityID: "CVE-2026-0001", PackagePURL: "pkg:golang/example.com/mod@v1.0.0", SourcePath: "go.mod",
		State: "not_affected", Justification: "vulnerable_code_not_present", Detail: "unused helper",
		ExpiresAt: &future, UpdatedBy: &userID,
	}); err != nil {
		t.Fatalf("UpsertFindingAssessment active: %v", err)
	}
	byFP, err := st.FindingAssessmentsByFingerprint(ctx, orgID, project.ID)
	if err != nil || byFP[fp].State != "not_affected" {
		t.Fatalf("active assessment missing: map=%+v err=%v", byFP, err)
	}

	// Upsert in place with fixed + past expiry: list preserves 1 row, active-by-fingerprint excludes expired.
	past := time.Now().UTC().Add(-time.Hour)
	if _, err := st.UpsertFindingAssessment(ctx, FindingAssessment{
		OrgID: orgID, ProjectID: project.ID, Fingerprint: fp,
		VulnerabilityID: "CVE-2026-0001", PackagePURL: "pkg:golang/example.com/mod@v1.0.0", SourcePath: "go.mod",
		State: "fixed", Detail: "upgraded", ExpiresAt: &past, UpdatedBy: &userID,
	}); err != nil {
		t.Fatalf("UpsertFindingAssessment expired: %v", err)
	}
	all, err := st.FindingAssessments(ctx, orgID, project.ID)
	if err != nil || len(all) != 1 || all[0].State != "fixed" {
		t.Fatalf("FindingAssessments len=%d rows=%+v err=%v, want 1 updated row", len(all), all, err)
	}
	activeAfterExpiry, err := st.FindingAssessmentsByFingerprint(ctx, orgID, project.ID)
	if err != nil || len(activeAfterExpiry) != 0 {
		t.Fatalf("expired assessment remained active: %+v err=%v", activeAfterExpiry, err)
	}
}

func TestDependencyIndexLatestSnapshotAndFilters(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	projA := newDBTestProject(t, st, ctx, orgID, "idx-a", "active")
	projB := newDBTestProject(t, st, ctx, orgID, "idx-b", "active")
	projRemoved := newDBTestProject(t, st, ctx, orgID, "idx-removed", "removed")

	now := time.Now().UTC()
	// Superseded older snapshot for projA must NOT pollute DependencyIndex.
	seedSnapshotDependencies(t, st, ctx, orgID, projA.ID, now.Add(-2*time.Hour), "go.mod", "golang", []DependencyOccurrenceInput{
		{
			Ecosystem: "golang", Name: "example.com/legacy", Version: "v0.1.0",
			PURL: "pkg:golang/example.com/legacy@v0.1.0", Relationship: "direct", Scope: "runtime",
			Locator: "legacy@v0.1.0", Parser: "go.mod",
		},
	})
	// Latest snapshot for projA.
	seedSnapshotDependencies(t, st, ctx, orgID, projA.ID, now, "go.mod", "golang", []DependencyOccurrenceInput{
		{
			Ecosystem: "golang", Name: "example.com/shared", Version: "v1.2.3",
			PURL: "pkg:golang/example.com/shared@v1.2.3", Relationship: "direct", Scope: "runtime",
			Locator: "shared@v1.2.3", Parser: "go.mod",
		},
		{
			Ecosystem: "npm", Name: "only-a", Version: "1.0.0",
			PURL: "pkg:npm/only-a@1.0.0", Relationship: "direct", Scope: "runtime",
			Locator: "only-a@1.0.0", Parser: "package.json",
		},
	})
	// Latest snapshot for projB.
	seedSnapshotDependencies(t, st, ctx, orgID, projB.ID, now, "go.mod", "golang", []DependencyOccurrenceInput{
		{
			Ecosystem: "golang", Name: "example.com/shared", Version: "v1.2.3",
			PURL: "pkg:golang/example.com/shared@v1.2.3", Relationship: "direct", Scope: "runtime",
			Locator: "shared-b@v1.2.3", Parser: "go.mod",
		},
	})
	// Removed project must be ignored.
	seedSnapshotDependencies(t, st, ctx, orgID, projRemoved.ID, now, "go.mod", "golang", []DependencyOccurrenceInput{
		{
			Ecosystem: "golang", Name: "example.com/shared", Version: "v1.2.3",
			PURL: "pkg:golang/example.com/shared@v1.2.3", Relationship: "direct", Scope: "runtime",
			Locator: "shared-removed@v1.2.3", Parser: "go.mod",
		},
	})

	entries, total, err := st.DependencyIndex(ctx, orgID, "", "", 100, 0)
	if err != nil {
		t.Fatalf("DependencyIndex all: %v", err)
	}
	if total != 2 || len(entries) != 2 {
		t.Fatalf("DependencyIndex total=%d len=%d, want 2 (no superseded/removed)", total, len(entries))
	}
	if entries[0].Package.Name != "example.com/shared" || entries[0].ProjectCount != 2 {
		t.Fatalf("top dependency entry = %+v, want shared with ProjectCount=2", entries[0])
	}

	npmOnly, npmTotal, err := st.DependencyIndex(ctx, orgID, "npm", "", 100, 0)
	if err != nil || npmTotal != 1 || npmOnly[0].Package.Name != "only-a" {
		t.Fatalf("npm filter wrong: entries=%+v total=%d err=%v", npmOnly, npmTotal, err)
	}
	queryHit, qTotal, err := st.DependencyIndex(ctx, orgID, "", "SHARED", 100, 0)
	if err != nil || qTotal != 1 || queryHit[0].Package.Name != "example.com/shared" {
		t.Fatalf("case-insensitive query filter wrong: entries=%+v total=%d err=%v", queryHit, qTotal, err)
	}
	if _, _, err := st.DependencyIndex(ctx, orgID, "ruby", "", 100, 0); err == nil {
		t.Fatal("unsupported ecosystem ruby must return error")
	}

	// Verify previously blocked ecosystems (maven, gem, composer) are accepted cleanly.
	for _, eco := range []string{"maven", "gem", "composer"} {
		if _, _, _, err := st.DependencyIndexFiltered(ctx, orgID, DependencyIndexFilter{Ecosystem: eco}); err != nil {
			t.Fatalf("DependencyIndexFiltered(%s): %v", eco, err)
		}
	}
}

func TestDependencyIndexFilteredVulnerabilitiesAndFacets(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	projA := newDBTestProject(t, st, ctx, orgID, "idx-vuln-a", "active")
	projB := newDBTestProject(t, st, ctx, orgID, "idx-vuln-b", "active")
	now := time.Now().UTC()

	seedSnapshotDependencies(t, st, ctx, orgID, projA.ID, now, "pom.xml", "maven", []DependencyOccurrenceInput{
		{
			Ecosystem: "maven", Namespace: "org.apache.commons", Name: "commons-text", Version: "1.9",
			PURL: "pkg:maven/org.apache.commons/commons-text@1.9", Relationship: "direct", Scope: "runtime",
			Locator: "commons-text@1.9", Parser: "pom.xml",
		},
		{
			Ecosystem: "npm", Name: "safe-pkg", Version: "1.0.0",
			PURL: "pkg:npm/safe-pkg@1.0.0", Relationship: "direct", Scope: "runtime",
			Locator: "safe-pkg@1.0.0", Parser: "package.json",
		},
	})
	seedSnapshotDependencies(t, st, ctx, orgID, projB.ID, now, "pom.xml", "maven", []DependencyOccurrenceInput{
		{
			Ecosystem: "maven", Namespace: "org.apache.commons", Name: "commons-text", Version: "1.9",
			PURL: "pkg:maven/org.apache.commons/commons-text@1.9", Relationship: "direct", Scope: "runtime",
			Locator: "commons-text@1.9", Parser: "pom.xml",
		},
	})
	// Two distinct CVEs against the same PURL must set VulnCount=2 WITHOUT doubling Occurrences!
	seedSucceededScanEvidence(t, st, ctx, orgID, projA.ID, userID, []ScanFinding{
		{
			VulnerabilityID: "CVE-2022-42889", Severity: "CRITICAL",
			PackagePURL: "pkg:maven/org.apache.commons/commons-text@1.9", PackageName: "commons-text",
			PackageVersion: "1.9", Ecosystem: "maven", SourcePath: "pom.xml",
		},
		{
			VulnerabilityID: "CVE-2022-42890", Severity: "MEDIUM",
			PackagePURL: "pkg:maven/org.apache.commons/commons-text@1.9", PackageName: "commons-text",
			PackageVersion: "1.9", Ecosystem: "maven", SourcePath: "pom.xml",
		},
	})

	entries, summary, total, err := st.DependencyIndexFiltered(ctx, orgID, DependencyIndexFilter{
		VulnerableOnly: true,
		Sort:           "vulns",
		Limit:          50,
	})
	if err != nil {
		t.Fatalf("DependencyIndexFiltered(vulnerable_only): %v", err)
	}
	if total != 1 || len(entries) != 1 || summary.TotalPackages != 2 || summary.VulnerablePackages != 1 {
		t.Fatalf("unexpected filtered/summary counts: total=%d len=%d summary=%+v", total, len(entries), summary)
	}
	got := entries[0]
	if got.Package.Name != "commons-text" || got.ProjectCount != 2 || got.Occurrences != 2 || got.VulnCount != 2 || got.MaxSeverity != "CRITICAL" || len(got.ProjectIDs) != 2 {
		t.Fatalf("unexpected vulnerability-enriched dependency entry (check occurrence inflation): %+v", got)
	}
}

func TestIntelligenceMirrorReplaceAndDeterministicMatching(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "intel-proj", "active")

	seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, userID, []ScanFinding{
		{
			VulnerabilityID: "CVE-2026-1001", Severity: "CRITICAL",
			PackagePURL: "pkg:golang/example.com/mod@v1.0.0", PackageName: "example.com/mod",
			PackageVersion: "v1.0.0", Ecosystem: "golang", SourcePath: "go.mod",
		},
		{
			VulnerabilityID: "GHSA-xxxx-yyyy-zzzz", Aliases: []string{"CVE-2026-2002", "CVE-2026-3003"}, Severity: "HIGH",
			PackagePURL: "pkg:golang/example.com/other@v2.0.0", PackageName: "example.com/other",
			PackageVersion: "v2.0.0", Ecosystem: "golang", SourcePath: "go.mod",
		},
		{
			VulnerabilityID: "RUSTSEC-2026-4004", Aliases: []string{"CVE-2026-4004"}, Severity: "MEDIUM",
			PackagePURL: "pkg:golang/example.com/third@v3.0.0", PackageName: "example.com/third",
			PackageVersion: "v3.0.0", Ecosystem: "golang", SourcePath: "go.mod",
		},
	})

	src, err := st.EnsureIntelligenceSource(ctx, IntelligenceSource{
		OrgID: orgID, Key: "cisa-kev", Name: "CISA KEV",
		UpstreamURL: "https://example.invalid/kev.json", License: "CC0-1.0",
		Attribution: "CISA", RedistributionClass: "green",
		Transformer: "kev.v1", NormalizationVersion: 1,
	})
	if err != nil {
		t.Fatalf("EnsureIntelligenceSource: %v", err)
	}
	osvSrc, err := st.EnsureIntelligenceSource(ctx, IntelligenceSource{
		OrgID: orgID, Key: "osv", Name: "OSV Vulnerability Database",
		UpstreamURL: "https://example.invalid/osv.zip", License: "CC-BY-4.0",
		Attribution: "OSV.dev", RedistributionClass: "attribution",
		Transformer: "hexu-intel-osv", NormalizationVersion: 1,
	})
	if err != nil {
		t.Fatalf("EnsureIntelligenceSource osv: %v", err)
	}

	raw := json.RawMessage(`{"cve":"fixture"}`)
	rawSHA := strings.Repeat("7", 64)
	if err := st.ReplaceIntelligenceItems(ctx, orgID, src.ID, []IntelligenceItemInput{
		{ExternalID: "CVE-2026-1001", KEVExploited: true, VulnerabilityName: "Direct flaw", Raw: raw, RawSHA256: rawSHA},
		{ExternalID: "CVE-2026-2002", KEVExploited: false, VulnerabilityName: "Aliased flaw", Raw: raw, RawSHA256: rawSHA},
	}); err != nil {
		t.Fatalf("ReplaceIntelligenceItems (initial): %v", err)
	}
	if err := st.ReplaceIntelligenceItems(ctx, orgID, osvSrc.ID, []IntelligenceItemInput{
		{
			ExternalID: "GO-2026-3003", Aliases: []string{"CVE-2026-1001", "GHSA-xxxx-yyyy-zzzz"},
			VulnerabilityName: "OSV bidirectional match",
			EvidenceURL:       "https://pkg.go.dev/vuln/GO-2026-3003",
			ReferenceURLs:     []string{"https://go.dev/cl/3003"},
			Raw:               raw, RawSHA256: rawSHA,
		},
		{ExternalID: "GHSA-4004-4004-4004", Aliases: []string{"CVE-2026-4004"}, VulnerabilityName: "Shared alias intersection", Raw: raw, RawSHA256: rawSHA},
	}); err != nil {
		t.Fatalf("ReplaceIntelligenceItems (osv): %v", err)
	}
	if err := st.RebuildIntelligenceMatches(ctx, orgID); err != nil {
		t.Fatalf("RebuildIntelligenceMatches (initial): %v", err)
	}

	matches, summary, total, err := st.IntelligenceMatchesFiltered(ctx, orgID, IntelligenceMatchFilter{
		ProjectID:         &project.ID,
		EPSSHighThreshold: 0.5,
		Limit:             50,
	})
	if err != nil || total != 3 || len(matches) != 3 || summary.Total != 3 || summary.KEV != 1 {
		t.Fatalf("initial matches=(len:%d total:%d summary:%+v err:%v), want 3/1 KEV", len(matches), total, summary, err)
	}
	kevMatches, kevSummary, kevTotal, err := st.IntelligenceMatchesFiltered(ctx, orgID, IntelligenceMatchFilter{
		ProjectID:         &project.ID,
		Signal:            "kev",
		EPSSHighThreshold: 0.5,
		Limit:             50,
	})
	if err != nil || kevTotal != 1 || len(kevMatches) != 1 || kevSummary.Total != 3 || kevMatches[0].VulnerabilityID != "CVE-2026-1001" {
		t.Fatalf("signal=kev wrong: len=%d total=%d summary=%+v err=%v", len(kevMatches), kevTotal, kevSummary, err)
	}
	qMatches, qSummary, qTotal, err := st.IntelligenceMatchesFiltered(ctx, orgID, IntelligenceMatchFilter{
		ProjectID: &project.ID,
		Query:     "ghsa-xxxx",
		Limit:     50,
	})
	if err != nil || qTotal != 1 || len(qMatches) != 1 || qSummary.Total != 1 || qMatches[0].VulnerabilityID != "GHSA-xxxx-yyyy-zzzz" {
		t.Fatalf("query filter wrong: len=%d total=%d summary=%+v err=%v", len(qMatches), qTotal, qSummary, err)
	}

	var sawDirectAndOSV, sawAliasPair, sawSharedAlias bool
	for _, m := range matches {
		var sigs []IntelligenceSignal
		if err := json.Unmarshal(m.Signals, &sigs); err != nil || len(sigs) == 0 {
			t.Fatalf("decode signals for %s: %v", m.VulnerabilityID, err)
		}
		keys := make([]string, 0, len(sigs))
		types := make([]string, 0, len(sigs))
		for _, s := range sigs {
			keys = append(keys, s.SourceKey)
			types = append(types, s.MatchType)
			if s.SourceKey == "osv" && s.ExternalID == "GO-2026-3003" {
				if s.EvidenceURL != "https://pkg.go.dev/vuln/GO-2026-3003" || !slices.Equal(s.ReferenceURLs, []string{"https://go.dev/cl/3003"}) {
					t.Fatalf("unexpected evidence links on GO-2026-3003 signal: %+v", s)
				}
			}
		}
		if m.VulnerabilityID == "CVE-2026-1001" && m.KEVExploited && slices.Equal(keys, []string{"cisa-kev", "osv"}) && slices.Equal(types, []string{"direct_id", "alias"}) {
			sawDirectAndOSV = true
		}
		if m.VulnerabilityID == "GHSA-xxxx-yyyy-zzzz" && slices.Equal(keys, []string{"cisa-kev", "osv"}) && slices.Equal(types, []string{"alias", "alias"}) {
			sawAliasPair = true
		}
		if m.VulnerabilityID == "RUSTSEC-2026-4004" && slices.Equal(keys, []string{"osv"}) && slices.Equal(types, []string{"alias"}) {
			sawSharedAlias = true
		}
	}
	if !sawDirectAndOSV || !sawAliasPair || !sawSharedAlias {
		t.Fatalf("bidirectional alias matching incomplete: direct+osv=%v ghsa=%v sharedAlias=%v matches=%+v",
			sawDirectAndOSV, sawAliasPair, sawSharedAlias, matches)
	}

	// Replace mirrors omitting CVE-2026-2002 and removing osv matches; stale matches must vanish on rebuild.
	if err := st.ReplaceIntelligenceItems(ctx, orgID, src.ID, []IntelligenceItemInput{
		{ExternalID: "CVE-2026-1001", KEVExploited: true, VulnerabilityName: "Direct flaw", Raw: raw, RawSHA256: rawSHA},
	}); err != nil {
		t.Fatalf("ReplaceIntelligenceItems (shrink): %v", err)
	}
	if err := st.ReplaceIntelligenceItems(ctx, orgID, osvSrc.ID, nil); err != nil {
		t.Fatalf("ReplaceIntelligenceItems (clear osv): %v", err)
	}
	if err := st.RebuildIntelligenceMatches(ctx, orgID); err != nil {
		t.Fatalf("RebuildIntelligenceMatches (shrink): %v", err)
	}
	after, afterTotal, err := st.IntelligenceMatches(ctx, orgID, &project.ID, 50, 0)
	if err != nil || afterTotal != 1 || len(after) != 1 || after[0].VulnerabilityID != "CVE-2026-1001" {
		t.Fatalf("expected only CVE-2026-1001 after mirror shrink, got total=%d rows=%+v err=%v", afterTotal, after, err)
	}
}

func TestPortfolioReportAndFindingIntelligence(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	projScanned := newDBTestProject(t, st, ctx, orgID, "report-scanned", "active")
	projUnscanned := newDBTestProject(t, st, ctx, orgID, "report-unscanned", "active")
	projRemoved := newDBTestProject(t, st, ctx, orgID, "report-removed", "removed")

	// Superseded older scan must NOT contribute to PortfolioReport counts.
	seedSucceededScanEvidence(t, st, ctx, orgID, projScanned.ID, userID, []ScanFinding{
		{
			VulnerabilityID: "CVE-2026-9000", Severity: "HIGH",
			PackagePURL: "pkg:golang/example.com/old@v0.1.0", PackageName: "example.com/old",
			PackageVersion: "v0.1.0", Ecosystem: "golang", SourcePath: "go.mod",
		},
	})
	time.Sleep(5 * time.Millisecond)

	critFinding := ScanFinding{
		VulnerabilityID: "CVE-2026-1111", Severity: "CRITICAL",
		PackagePURL: "pkg:golang/example.com/core@v1.0.0", PackageName: "example.com/core",
		PackageVersion: "v1.0.0", Ecosystem: "golang", SourcePath: "go.mod",
	}
	lowFinding := ScanFinding{
		VulnerabilityID: "CVE-2026-2222", Severity: "LOW",
		PackagePURL: "pkg:golang/example.com/util@v1.2.0", PackageName: "example.com/util",
		PackageVersion: "v1.2.0", Ecosystem: "golang", SourcePath: "go.mod",
	}
	latestRun := seedSucceededScanEvidence(t, st, ctx, orgID, projScanned.ID, userID, []ScanFinding{critFinding, lowFinding})

	// Removed project scan findings must be excluded from org portfolio.
	seedSucceededScanEvidence(t, st, ctx, orgID, projRemoved.ID, userID, []ScanFinding{
		{
			VulnerabilityID: "CVE-2026-9999", Severity: "CRITICAL",
			PackagePURL: "pkg:golang/example.com/removed@v1.0.0", PackageName: "example.com/removed",
			PackageVersion: "v1.0.0", Ecosystem: "golang", SourcePath: "go.mod",
		},
	})

	kevSrc, err := st.EnsureIntelligenceSource(ctx, IntelligenceSource{
		OrgID: orgID, Key: "cisa-kev", Name: "CISA KEV",
		UpstreamURL: "https://example.invalid/kev.json", License: "CC0-1.0",
		Attribution: "CISA", RedistributionClass: "green",
		Transformer: "kev.v1", NormalizationVersion: 1,
	})
	if err != nil {
		t.Fatalf("EnsureIntelligenceSource kev: %v", err)
	}
	osvSrc, err := st.EnsureIntelligenceSource(ctx, IntelligenceSource{
		OrgID: orgID, Key: "osv", Name: "OSV",
		UpstreamURL: "https://example.invalid/osv.zip", License: "CC-BY-4.0",
		Attribution: "OSV.dev", RedistributionClass: "attribution",
		Transformer: "osv.v1", NormalizationVersion: 1,
	})
	if err != nil {
		t.Fatalf("EnsureIntelligenceSource osv: %v", err)
	}
	epssScore := 0.91
	epssPct := 0.99
	raw := json.RawMessage(`{"cve":"report-fixture"}`)
	rawSHA := strings.Repeat("8", 64)
	if err := st.ReplaceIntelligenceItems(ctx, orgID, kevSrc.ID, []IntelligenceItemInput{
		{ExternalID: "CVE-2026-1111", KEVExploited: true, EPSSScore: &epssScore, EPSSPercentile: &epssPct, VulnerabilityName: "KEV flaw", Raw: raw, RawSHA256: rawSHA},
	}); err != nil {
		t.Fatalf("ReplaceIntelligenceItems kev: %v", err)
	}
	if err := st.ReplaceIntelligenceItems(ctx, orgID, osvSrc.ID, []IntelligenceItemInput{
		{ExternalID: "GO-2026-1111", Aliases: []string{"CVE-2026-1111"}, VulnerabilityName: "OSV alias", Raw: raw, RawSHA256: rawSHA},
	}); err != nil {
		t.Fatalf("ReplaceIntelligenceItems osv: %v", err)
	}
	if err := st.RebuildIntelligenceMatches(ctx, orgID); err != nil {
		t.Fatalf("RebuildIntelligenceMatches: %v", err)
	}

	future := time.Now().UTC().Add(24 * time.Hour)
	past := time.Now().UTC().Add(-time.Hour)
	if _, err := st.UpsertFindingAssessment(ctx, FindingAssessment{
		OrgID: orgID, ProjectID: projScanned.ID,
		Fingerprint:     FindingFingerprint(critFinding.PackagePURL, critFinding.VulnerabilityID, critFinding.SourcePath),
		VulnerabilityID: critFinding.VulnerabilityID, PackagePURL: critFinding.PackagePURL, SourcePath: critFinding.SourcePath,
		State: "affected", Detail: "triaged", ExpiresAt: &future, UpdatedBy: &userID,
	}); err != nil {
		t.Fatalf("UpsertFindingAssessment active: %v", err)
	}
	if _, err := st.UpsertFindingAssessment(ctx, FindingAssessment{
		OrgID: orgID, ProjectID: projScanned.ID,
		Fingerprint:     FindingFingerprint(lowFinding.PackagePURL, lowFinding.VulnerabilityID, lowFinding.SourcePath),
		VulnerabilityID: lowFinding.VulnerabilityID, PackagePURL: lowFinding.PackagePURL, SourcePath: lowFinding.SourcePath,
		State: "fixed", Detail: "expired", ExpiresAt: &past, UpdatedBy: &userID,
	}); err != nil {
		t.Fatalf("UpsertFindingAssessment expired: %v", err)
	}

	intelMap, err := st.ScanFindingIntelligence(ctx, orgID, latestRun.ID)
	if err != nil {
		t.Fatalf("ScanFindingIntelligence: %v", err)
	}
	if len(intelMap) != 1 {
		t.Fatalf("ScanFindingIntelligence len = %d, want 1: %+v", len(intelMap), intelMap)
	}
	critIntel, ok := intelMap[FindingIdentityKey(critFinding.PackagePURL, critFinding.VulnerabilityID, critFinding.SourcePath)]
	if !ok || !critIntel.KEVExploited || !slices.Equal(critIntel.MatchedSources, []string{"cisa-kev", "osv"}) {
		t.Fatalf("unexpected ScanFindingIntelligence entry: ok=%v entry=%+v", ok, critIntel)
	}

	portfolio, err := st.PortfolioReport(ctx, orgID)
	if err != nil {
		t.Fatalf("PortfolioReport: %v", err)
	}
	wantSummary := PortfolioSummary{
		ActiveProjects:       2,
		ScannedProjects:      1,
		UnscannedProjects:    1,
		SBOMCoveredProjects:  1,
		TotalFindings:        2,
		CriticalFindings:     1,
		LowFindings:          1,
		KEVExploitedFindings: 1,
		AssessedFindings:     1,
		ActiveAssessments:    1,
	}
	if portfolio.Schema != "hexu.report.portfolio.v1" || portfolio.Summary != wantSummary {
		t.Fatalf("PortfolioReport summary = %+v (schema=%s), want %+v", portfolio.Summary, portfolio.Schema, wantSummary)
	}
	if len(portfolio.Projects) != 2 || portfolio.Projects[0].ProjectID != projScanned.ID || !portfolio.Projects[0].Scanned || portfolio.Projects[1].ProjectID != projUnscanned.ID || portfolio.Projects[1].Scanned {
		t.Fatalf("PortfolioReport projects incorrect: %+v", portfolio.Projects)
	}
	if len(portfolio.Ecosystems) != 1 || portfolio.Ecosystems[0].Ecosystem != "golang" || portfolio.Ecosystems[0].Findings != 2 || portfolio.Ecosystems[0].Critical != 1 {
		t.Fatalf("PortfolioReport ecosystems incorrect: %+v", portfolio.Ecosystems)
	}
}

func TestDependencyGraphForSnapshotAndLicenses(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	proj := newDBTestProject(t, st, ctx, orgID, "graph-proj", "active")

	depth0, depth1 := 0, 1
	snap := seedSnapshotDependencies(t, st, ctx, orgID, proj.ID, time.Now().UTC(), "package-lock.json", "npm", []DependencyOccurrenceInput{
		{
			Ecosystem: "npm", Name: "react", Version: "19.0.0", ResolvedVersion: "19.0.0",
			PURL: "pkg:npm/react@19.0.0", Relationship: "direct", Scope: "runtime",
			Locator: "node_modules/react", Depth: &depth0, Parser: "package-lock.json",
			Evidence: map[string]string{"format": "packages", "license": "MIT"},
		},
		{
			Ecosystem: "npm", Name: "scheduler", Version: "0.25.0", ResolvedVersion: "0.25.0",
			PURL: "pkg:npm/scheduler@0.25.0", Relationship: "transitive", Scope: "runtime",
			Locator: "node_modules/scheduler", ParentLocator: "node_modules/react", Depth: &depth1,
			Parser: "package-lock.json", Evidence: map[string]string{"format": "packages"},
		},
	})

	graph, err := st.DependencyGraphForSnapshot(ctx, orgID, proj.ID, snap.ID, 2000)
	if err != nil {
		t.Fatalf("DependencyGraphForSnapshot: %v", err)
	}
	if graph.TotalNodes != 2 || graph.DirectCount != 1 || graph.TransitiveCount != 1 || graph.Truncated {
		t.Fatalf("unexpected graph counts: %+v", graph)
	}
	if len(graph.Nodes) != 2 || graph.Nodes[0].Name != "react" || graph.Nodes[0].License != "MIT" || graph.Nodes[1].License != "" {
		t.Fatalf("unexpected graph nodes (depth ordering or license): %+v", graph.Nodes)
	}
	if len(graph.Edges) != 1 || graph.Edges[0].SourceID != graph.Nodes[0].ID || graph.Edges[0].TargetID != graph.Nodes[1].ID {
		t.Fatalf("unexpected graph edges: %+v", graph.Edges)
	}
	if graph.LicenseCounts["MIT"] != 1 || graph.LicenseCounts["unreported"] != 1 {
		t.Fatalf("unexpected license counts: %+v", graph.LicenseCounts)
	}
}
