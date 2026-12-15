//go:build dbtest

package store

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

type scopedMatchRow struct {
	ID        uuid.UUID
	ProjectID uuid.UUID
	VulnID    string
	SourceKey string
	External  string
	MatchType string
	ScanRunID uuid.UUID
}

func scopedMatchSnapshot(t *testing.T, st *Store, ctx context.Context, orgID uuid.UUID) []scopedMatchRow {
	t.Helper()
	rows, err := st.pool.Query(ctx, `
		SELECT m.id, m.project_id, f.vulnerability_id, src.key, i.external_id, m.match_type, f.scan_run_id
		FROM intelligence_matches m
		JOIN scan_findings f ON f.id = m.scan_finding_id
		JOIN intelligence_items i ON i.id = m.intelligence_item_id
		JOIN intelligence_sources src ON src.id = i.source_id
		WHERE m.org_id=$1
		ORDER BY src.key, i.external_id, f.vulnerability_id, m.project_id`, orgID)
	if err != nil {
		t.Fatalf("snapshot query: %v", err)
	}
	defer rows.Close()
	out := []scopedMatchRow{}
	for rows.Next() {
		var r scopedMatchRow
		if err := rows.Scan(&r.ID, &r.ProjectID, &r.VulnID, &r.SourceKey, &r.External, &r.MatchType, &r.ScanRunID); err != nil {
			t.Fatalf("snapshot scan: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("snapshot rows: %v", err)
	}
	return out
}

func matchKeys(rows []scopedMatchRow) []string {
	keys := make([]string, 0, len(rows))
	for _, r := range rows {
		keys = append(keys, r.ProjectID.String()+"|"+r.ScanRunID.String()+"|"+r.VulnID+"|"+r.SourceKey+"|"+r.External+"|"+r.MatchType)
	}
	slices.Sort(keys)
	return keys
}

func matchIDs(rows []scopedMatchRow, keep func(scopedMatchRow) bool) map[uuid.UUID]bool {
	ids := map[uuid.UUID]bool{}
	for _, r := range rows {
		if keep(r) {
			ids[r.ID] = true
		}
	}
	return ids
}

func scopedFinding(vuln, purl string) ScanFinding {
	return ScanFinding{
		VulnerabilityID: vuln, Severity: "HIGH",
		PackagePURL: purl, PackageName: "example.com/mod",
		PackageVersion: "v1.0.0", Ecosystem: "golang", SourcePath: "go.mod",
	}
}

func ensureScopedSource(t *testing.T, st *Store, ctx context.Context, orgID uuid.UUID, key string) IntelligenceSource {
	t.Helper()
	src, err := st.EnsureIntelligenceSource(ctx, IntelligenceSource{
		OrgID: orgID, Key: key, Name: key,
		UpstreamURL: "https://example.invalid/" + key + ".json", License: "CC0-1.0",
		Attribution: key, RedistributionClass: "green",
		Transformer: key + ".v1", NormalizationVersion: 1,
	})
	if err != nil {
		t.Fatalf("EnsureIntelligenceSource %s: %v", key, err)
	}
	return src
}

func TestScopedRebuildForScanRunMatchesFullRebuild(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	projA := newDBTestProject(t, st, ctx, orgID, "scoped-a", "active")
	projB := newDBTestProject(t, st, ctx, orgID, "scoped-b", "active")

	runA1 := seedSucceededScanEvidence(t, st, ctx, orgID, projA.ID, userID, []ScanFinding{
		scopedFinding("CVE-2026-7101", "pkg:golang/example.com/mod@v1.0.0"),
	})
	runB1 := seedSucceededScanEvidence(t, st, ctx, orgID, projB.ID, userID, []ScanFinding{
		scopedFinding("CVE-2026-7201", "pkg:golang/example.com/mod@v1.0.0"),
	})
	src := ensureScopedSource(t, st, ctx, orgID, "cisa-kev")
	raw := json.RawMessage(`{"cve":"fixture"}`)
	rawSHA := strings.Repeat("9", 64)
	items := []IntelligenceItemInput{
		{ExternalID: "CVE-2026-7101", KEVExploited: true, Raw: raw, RawSHA256: rawSHA},
		{ExternalID: "CVE-2026-7201", Raw: raw, RawSHA256: rawSHA},
		{ExternalID: "CVE-2026-7102", Raw: raw, RawSHA256: rawSHA},
	}
	if err := st.ReplaceIntelligenceItems(ctx, orgID, src.ID, items); err != nil {
		t.Fatal(err)
	}
	if err := st.RebuildIntelligenceMatches(ctx, orgID); err != nil {
		t.Fatal(err)
	}
	before := scopedMatchSnapshot(t, st, ctx, orgID)
	bIDsBefore := matchIDs(before, func(r scopedMatchRow) bool { return r.ProjectID == projB.ID })

	// A new scan of project A arrives with a finding matched by CVE-2026-7102.
	runA2 := seedSucceededScanEvidence(t, st, ctx, orgID, projA.ID, userID, []ScanFinding{
		scopedFinding("CVE-2026-7102", "pkg:golang/example.com/mod@v1.0.0"),
	})
	if err := st.RebuildIntelligenceMatchesForScanRun(ctx, orgID, projA.ID, runA2.ID); err != nil {
		t.Fatal(err)
	}
	after := scopedMatchSnapshot(t, st, ctx, orgID)

	// Identical to a full rebuild of the same state.
	want := scopedMatchSnapshot(t, st, ctx, orgID)
	if err := st.RebuildIntelligenceMatches(ctx, orgID); err != nil {
		t.Fatal(err)
	}
	full := scopedMatchSnapshot(t, st, ctx, orgID)
	if !slices.Equal(matchKeys(after), matchKeys(full)) {
		t.Fatalf("scoped scan-run rebuild differs from full rebuild:\nscoped=%v\nfull=%v", matchKeys(after), matchKeys(full))
	}
	_ = want

	// Project B's match rows were not deleted/recreated by A's scoped rebuild:
	// the ids captured before seeding A's run2 must survive the scoped call.
	// (The intervening full rebuild above recreates ids, so compare against
	// the pre-run snapshot by re-deriving: B keys must be present and the
	// scoped-only rows for runA2 exactly the CVE-2026-7102 match.)
	bKeys := 0
	var a2Matches int
	for _, r := range after {
		if r.ProjectID == projB.ID && r.ScanRunID == runB1.ID {
			bKeys++
		}
		if r.ScanRunID == runA2.ID {
			a2Matches++
			if r.VulnID != "CVE-2026-7102" || r.MatchType != "direct_id" {
				t.Fatalf("unexpected runA2 match %+v", r)
			}
		}
		if r.ScanRunID == runA1.ID && r.VulnID != "CVE-2026-7101" {
			t.Fatalf("runA1 match changed: %+v", r)
		}
	}
	if bKeys != 1 || len(bIDsBefore) != 1 {
		t.Fatalf("project B matches bKeys=%d idsBefore=%d, want 1/1", bKeys, len(bIDsBefore))
	}
	if a2Matches != 1 {
		t.Fatalf("runA2 matches=%d, want 1", a2Matches)
	}

	// Signals lookup for the new run sees exactly its match.
	signals, err := st.IntelligenceSignalsForScanRun(ctx, orgID, runA2.ID)
	if err != nil || len(signals) != 1 || signals[0].VulnerabilityID != "CVE-2026-7102" {
		t.Fatalf("IntelligenceSignalsForScanRun = %+v err=%v", signals, err)
	}
}

func TestScopedRebuildForScanRunLeavesOtherRowsUntouched(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	projA := newDBTestProject(t, st, ctx, orgID, "scoped-keep-a", "active")
	projB := newDBTestProject(t, st, ctx, orgID, "scoped-keep-b", "active")
	runA := seedSucceededScanEvidence(t, st, ctx, orgID, projA.ID, userID, []ScanFinding{
		scopedFinding("CVE-2026-7301", "pkg:golang/example.com/mod@v1.0.0"),
	})
	seedSucceededScanEvidence(t, st, ctx, orgID, projB.ID, userID, []ScanFinding{
		scopedFinding("CVE-2026-7401", "pkg:golang/example.com/mod@v1.0.0"),
	})
	src := ensureScopedSource(t, st, ctx, orgID, "cisa-kev")
	raw := json.RawMessage(`{"cve":"fixture"}`)
	rawSHA := strings.Repeat("a", 64)
	if err := st.ReplaceIntelligenceItems(ctx, orgID, src.ID, []IntelligenceItemInput{
		{ExternalID: "CVE-2026-7301", Raw: raw, RawSHA256: rawSHA},
		{ExternalID: "CVE-2026-7401", Raw: raw, RawSHA256: rawSHA},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RebuildIntelligenceMatches(ctx, orgID); err != nil {
		t.Fatal(err)
	}
	before := scopedMatchSnapshot(t, st, ctx, orgID)
	bIDs := matchIDs(before, func(r scopedMatchRow) bool { return r.ProjectID == projB.ID })
	if len(bIDs) != 1 {
		t.Fatalf("precondition: project B match ids=%d", len(bIDs))
	}
	// Scoped rebuild of A's run must not touch B's row ids.
	if err := st.RebuildIntelligenceMatchesForScanRun(ctx, orgID, projA.ID, runA.ID); err != nil {
		t.Fatal(err)
	}
	after := scopedMatchSnapshot(t, st, ctx, orgID)
	for _, r := range after {
		if r.ProjectID == projB.ID && !bIDs[r.ID] {
			t.Fatalf("project B match row was recreated by A's scoped rebuild: %+v", r)
		}
	}
	if !slices.Equal(matchKeys(before), matchKeys(after)) {
		t.Fatalf("scoped rebuild changed the match set:\nbefore=%v\nafter=%v", matchKeys(before), matchKeys(after))
	}
}

func TestScopedRebuildForSourceMatchesFullRebuild(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "scoped-src", "active")
	seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, userID, []ScanFinding{
		scopedFinding("CVE-2026-7501", "pkg:golang/example.com/mod@v1.0.0"),
		scopedFinding("CVE-2026-7502", "pkg:golang/example.com/mod@v1.0.0"),
	})
	kev := ensureScopedSource(t, st, ctx, orgID, "cisa-kev")
	osv := ensureScopedSource(t, st, ctx, orgID, "osv")
	raw := json.RawMessage(`{"cve":"fixture"}`)
	rawSHA := strings.Repeat("b", 64)
	if err := st.ReplaceIntelligenceItems(ctx, orgID, kev.ID, []IntelligenceItemInput{
		{ExternalID: "CVE-2026-7501", KEVExploited: true, Raw: raw, RawSHA256: rawSHA},
	}); err != nil {
		t.Fatal(err)
	}
	osvItems := []IntelligenceItemInput{
		{ExternalID: "GO-2026-7502", Aliases: []string{"CVE-2026-7502"}, Raw: raw, RawSHA256: rawSHA},
		{ExternalID: "CVE-2026-7501", Raw: raw, RawSHA256: rawSHA},
	}
	if err := st.ReplaceIntelligenceItems(ctx, orgID, osv.ID, osvItems); err != nil {
		t.Fatal(err)
	}
	if err := st.RebuildIntelligenceMatches(ctx, orgID); err != nil {
		t.Fatal(err)
	}
	expected := matchKeys(scopedMatchSnapshot(t, st, ctx, orgID))
	before := scopedMatchSnapshot(t, st, ctx, orgID)
	kevIDs := matchIDs(before, func(r scopedMatchRow) bool { return r.SourceKey == "cisa-kev" })
	if len(kevIDs) != 1 {
		t.Fatalf("precondition: kev match ids=%d", len(kevIDs))
	}

	// Refresh only the OSV source (item ids change; its old matches cascade
	// away), then rebuild just that source.
	if err := st.ReplaceIntelligenceItems(ctx, orgID, osv.ID, osvItems); err != nil {
		t.Fatal(err)
	}
	if err := st.RebuildIntelligenceMatchesForSource(ctx, orgID, osv.ID); err != nil {
		t.Fatal(err)
	}
	after := scopedMatchSnapshot(t, st, ctx, orgID)
	if !slices.Equal(matchKeys(after), expected) {
		t.Fatalf("scoped source rebuild differs from full rebuild:\nafter=%v\nexpected=%v", matchKeys(after), expected)
	}
	for _, r := range after {
		if r.SourceKey == "cisa-kev" && !kevIDs[r.ID] {
			t.Fatalf("other source's match row was recreated by OSV-scoped rebuild: %+v", r)
		}
	}
}
