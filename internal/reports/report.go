package reports

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

// ProjectReportSchema identifies HEXU's project compliance evidence bundle.
const ProjectReportSchema = "hexu.report.project.v1"

// SeverityCounts tracks exact normalized severity distribution across persisted findings.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

// ProjectSummary holds safe non-secret project identity metadata.
type ProjectSummary struct {
	ID            uuid.UUID `json:"id"`
	Slug          string    `json:"slug"`
	Name          string    `json:"name"`
	Provider      string    `json:"provider"`
	RepoFullName  string    `json:"repo_full_name"`
	RepoURL       string    `json:"repo_url"`
	DefaultBranch string    `json:"default_branch"`
	Private       bool      `json:"private"`
	Archived      bool      `json:"archived"`
	Status        string    `json:"status"`
}

// SnapshotSummary captures provenance for the latest observed repository tree.
type SnapshotSummary struct {
	ID            uuid.UUID `json:"id"`
	CommitSHA     string    `json:"commit_sha"`
	TreeSHA       string    `json:"tree_sha"`
	DefaultBranch string    `json:"default_branch"`
	Truncated     bool      `json:"truncated"`
	EntryCount    int       `json:"entry_count"`
	ManifestCount int       `json:"manifest_count"`
	LockfileCount int       `json:"lockfile_count"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ScanEvidenceSummary describes provenance of one persisted scan evidence record.
type ScanEvidenceSummary struct {
	ScanRequestID    uuid.UUID `json:"scan_request_id"`
	ScanRunID        uuid.UUID `json:"scan_run_id"`
	ScanType         string    `json:"scan_type"`
	EngineName       string    `json:"engine_name"`
	EngineVersion    string    `json:"engine_version"`
	CommitSHA        string    `json:"commit_sha"`
	NormalizedSHA256 string    `json:"normalized_sha256"`
	PackageCount     int       `json:"package_count"`
	FindingCount     int       `json:"finding_count"`
	Truncated        bool      `json:"truncated"`
	Warnings         []string  `json:"warnings"`
	FinishedAt       time.Time `json:"finished_at"`
}

// ReportSummary aggregates explicit scan presence and enriched finding counts.
type ReportSummary struct {
	Scanned              bool           `json:"scanned"`
	TotalFindings        int            `json:"total_findings"`
	AssessedFindings     int            `json:"assessed_findings"`
	UnassessedFindings   int            `json:"unassessed_findings"`
	KEVExploitedFindings int            `json:"kev_exploited_findings"`
	Severity             SeverityCounts `json:"severity"`
}

// ReportFinding pairs one persisted immutable scan finding with optional
// active OpenVEX judgment and local threat-intelligence signals.
type ReportFinding struct {
	VulnerabilityID string                            `json:"vulnerability_id"`
	Aliases         []string                          `json:"aliases"`
	Summary         string                            `json:"summary"`
	Severity        string                            `json:"severity"`
	Published       string                            `json:"published"`
	Modified        string                            `json:"modified"`
	FixedVersions   []string                          `json:"fixed_versions"`
	RangeEvaluation string                            `json:"range_evaluation"`
	PackagePURL     string                            `json:"package_purl"`
	PackageName     string                            `json:"package_name"`
	PackageVersion  string                            `json:"package_version"`
	Ecosystem       string                            `json:"ecosystem"`
	SourcePath      string                            `json:"source_path"`
	Assessment      *store.FindingAssessment          `json:"assessment,omitempty"`
	Intelligence    *store.FindingIntelligenceSummary `json:"intelligence,omitempty"`
}

// ProjectReport is HEXU's machine-readable project compliance and evidence bundle.
type ProjectReport struct {
	Schema         string               `json:"schema"`
	GeneratedAt    time.Time            `json:"generated_at"`
	Project        ProjectSummary       `json:"project"`
	LatestSnapshot *SnapshotSummary     `json:"latest_snapshot"`
	DependencyScan *ScanEvidenceSummary `json:"dependency_scan"`
	SBOMScan       *ScanEvidenceSummary `json:"sbom_scan"`
	Summary        ReportSummary        `json:"summary"`
	Findings       []ReportFinding      `json:"findings"`
}

// NormalizeSeverityBucket collapses reported severities into canonical rollup buckets.
func NormalizeSeverityBucket(severity string) string {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL":
		return "critical"
	case "HIGH":
		return "high"
	case "MEDIUM", "MODERATE":
		return "medium"
	case "LOW":
		return "low"
	default:
		return "unknown"
	}
}

func severityRank(severity string) int {
	switch NormalizeSeverityBucket(severity) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// FindingKey delegates to store.FindingIdentityKey for unambiguous finding lookup.
func FindingKey(packagePURL, vulnerabilityID, sourcePath string) string {
	return store.FindingIdentityKey(packagePURL, vulnerabilityID, sourcePath)
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func summarizeScanEvidence(ev *store.ScanEvidence, req *store.ScanRequest) *ScanEvidenceSummary {
	if ev == nil {
		return nil
	}
	out := &ScanEvidenceSummary{
		ScanRequestID:    ev.ScanRequestID,
		ScanRunID:        ev.ScanRunID,
		ScanType:         ev.ScanType,
		NormalizedSHA256: ev.NormalizedSHA256,
		PackageCount:     ev.PackageCount,
		FindingCount:     ev.FindingCount,
		Truncated:        ev.Truncated,
		Warnings:         nonNilStrings(ev.Warnings),
		FinishedAt:       ev.FinishedAt,
	}
	if req != nil {
		var eng struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if len(req.Engine) > 0 && json.Unmarshal(req.Engine, &eng) == nil {
			out.EngineName = eng.Name
			out.EngineVersion = eng.Version
		}
		var tgt struct {
			Reference string `json:"reference"`
		}
		if len(req.Target) > 0 && json.Unmarshal(req.Target, &tgt) == nil {
			out.CommitSHA = tgt.Reference
		}
	}
	return out
}

// BuildProjectReport assembles an honest, deterministic project compliance report.
// An unscanned project always emits dependency_scan: null and summary.scanned: false.
func BuildProjectReport(
	project store.Project,
	snapshot *store.RepositorySnapshot,
	depEvidence *store.ScanEvidence,
	depReq *store.ScanRequest,
	sbomEvidence *store.ScanEvidence,
	sbomReq *store.ScanRequest,
	findings []store.ScanFinding,
	assessmentsByFingerprint map[string]store.FindingAssessment,
	intelByKey map[string]store.FindingIntelligenceSummary,
	generatedAt time.Time,
) ProjectReport {
	ts := generatedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	var snapSummary *SnapshotSummary
	if snapshot != nil {
		snapSummary = &SnapshotSummary{
			ID:            snapshot.ID,
			CommitSHA:     snapshot.CommitSHA,
			TreeSHA:       snapshot.TreeSHA,
			DefaultBranch: snapshot.DefaultBranch,
			Truncated:     snapshot.Truncated,
			EntryCount:    snapshot.EntryCount,
			ManifestCount: snapshot.ManifestCount,
			LockfileCount: snapshot.LockfileCount,
			UpdatedAt:     snapshot.UpdatedAt,
		}
	}

	report := ProjectReport{
		Schema:      ProjectReportSchema,
		GeneratedAt: ts,
		Project: ProjectSummary{
			ID:            project.ID,
			Slug:          project.Slug,
			Name:          project.Name,
			Provider:      project.Provider,
			RepoFullName:  project.RepoFullName,
			RepoURL:       project.RepoURL,
			DefaultBranch: project.DefaultBranch,
			Private:       project.Private,
			Archived:      project.Archived,
			Status:        project.Status,
		},
		LatestSnapshot: snapSummary,
		DependencyScan: summarizeScanEvidence(depEvidence, depReq),
		SBOMScan:       summarizeScanEvidence(sbomEvidence, sbomReq),
		Summary: ReportSummary{
			Scanned: depEvidence != nil,
		},
		Findings: make([]ReportFinding, 0, len(findings)),
	}

	for _, f := range findings {
		rf := ReportFinding{
			VulnerabilityID: f.VulnerabilityID,
			Aliases:         nonNilStrings(f.Aliases),
			Summary:         f.Summary,
			Severity:        f.Severity,
			Published:       f.Published,
			Modified:        f.Modified,
			FixedVersions:   nonNilStrings(f.FixedVersions),
			RangeEvaluation: f.RangeEvaluation,
			PackagePURL:     f.PackagePURL,
			PackageName:     f.PackageName,
			PackageVersion:  f.PackageVersion,
			Ecosystem:       f.Ecosystem,
			SourcePath:      f.SourcePath,
		}
		if len(assessmentsByFingerprint) > 0 {
			fp := store.FindingFingerprint(f.PackagePURL, f.VulnerabilityID, f.SourcePath)
			if a, ok := assessmentsByFingerprint[fp]; ok {
				copyA := a
				rf.Assessment = &copyA
				report.Summary.AssessedFindings++
			} else {
				report.Summary.UnassessedFindings++
			}
		} else {
			report.Summary.UnassessedFindings++
		}
		if len(intelByKey) > 0 {
			if intel, ok := intelByKey[FindingKey(f.PackagePURL, f.VulnerabilityID, f.SourcePath)]; ok {
				copyIntel := intel
				copyIntel.MatchedSources = nonNilStrings(intel.MatchedSources)
				rf.Intelligence = &copyIntel
				if intel.KEVExploited {
					report.Summary.KEVExploitedFindings++
				}
			}
		}
		switch NormalizeSeverityBucket(f.Severity) {
		case "critical":
			report.Summary.Severity.Critical++
		case "high":
			report.Summary.Severity.High++
		case "medium":
			report.Summary.Severity.Medium++
		case "low":
			report.Summary.Severity.Low++
		default:
			report.Summary.Severity.Unknown++
		}
		report.Findings = append(report.Findings, rf)
	}
	report.Summary.TotalFindings = len(report.Findings)

	slices.SortFunc(report.Findings, func(a, b ReportFinding) int {
		aKEV := a.Intelligence != nil && a.Intelligence.KEVExploited
		bKEV := b.Intelligence != nil && b.Intelligence.KEVExploited
		if aKEV != bKEV {
			if aKEV {
				return -1
			}
			return 1
		}
		var aEPSS, bEPSS float64
		var aHasEPSS, bHasEPSS bool
		if a.Intelligence != nil && a.Intelligence.MaxEPSS != nil {
			aEPSS = *a.Intelligence.MaxEPSS
			aHasEPSS = true
		}
		if b.Intelligence != nil && b.Intelligence.MaxEPSS != nil {
			bEPSS = *b.Intelligence.MaxEPSS
			bHasEPSS = true
		}
		if aHasEPSS != bHasEPSS {
			if aHasEPSS {
				return -1
			}
			return 1
		}
		if aHasEPSS && aEPSS != bEPSS {
			if aEPSS > bEPSS {
				return -1
			}
			return 1
		}
		if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
			if ra > rb {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.VulnerabilityID, b.VulnerabilityID); c != 0 {
			return c
		}
		if c := strings.Compare(a.PackagePURL, b.PackagePURL); c != 0 {
			return c
		}
		return strings.Compare(a.SourcePath, b.SourcePath)
	})

	return report
}

// NeutralizeCSVCell neutralizes spreadsheet formula triggers on free-text CSV cells
// without mutating safe identifiers when exporting findings or compliance reports.
func NeutralizeCSVCell(value string) string {
	if value == "" {
		return ""
	}
	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	default:
		return value
	}
}

// ProjectReportCSV exports findings of a ProjectReport as deterministic UTF-8 CSV,
// neutralizing spreadsheet formula triggers on free-text summary cells without
// mutating structured fields like scoped npm @pkg names or PURLs.
func ProjectReportCSV(report ProjectReport) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	header := []string{
		"project",
		"commit_sha",
		"scan_request_id",
		"vulnerability_id",
		"severity",
		"package_name",
		"package_version",
		"ecosystem",
		"package_purl",
		"source_path",
		"fixed_versions",
		"range_evaluation",
		"kev_exploited",
		"max_epss",
		"matched_sources",
		"vex_state",
		"vex_justification",
		"vex_expires_at",
		"summary",
	}
	if err := w.Write(header); err != nil {
		return nil, err
	}

	commitSHA := ""
	scanRequestID := ""
	if report.DependencyScan != nil {
		commitSHA = report.DependencyScan.CommitSHA
		scanRequestID = report.DependencyScan.ScanRequestID.String()
	} else if report.LatestSnapshot != nil {
		commitSHA = report.LatestSnapshot.CommitSHA
	}

	for _, f := range report.Findings {
		kevExploited := "false"
		maxEPSS := ""
		matchedSources := ""
		if f.Intelligence != nil {
			kevExploited = strconv.FormatBool(f.Intelligence.KEVExploited)
			if f.Intelligence.MaxEPSS != nil {
				maxEPSS = strconv.FormatFloat(*f.Intelligence.MaxEPSS, 'f', 6, 64)
			}
			matchedSources = strings.Join(f.Intelligence.MatchedSources, ";")
		}
		vexState := ""
		vexJustification := ""
		vexExpiresAt := ""
		if f.Assessment != nil {
			vexState = f.Assessment.State
			vexJustification = f.Assessment.Justification
			if f.Assessment.ExpiresAt != nil {
				vexExpiresAt = f.Assessment.ExpiresAt.UTC().Format(time.RFC3339)
			}
		}
		record := []string{
			report.Project.RepoFullName,
			commitSHA,
			scanRequestID,
			f.VulnerabilityID,
			f.Severity,
			f.PackageName,
			f.PackageVersion,
			f.Ecosystem,
			f.PackagePURL,
			f.SourcePath,
			strings.Join(f.FixedVersions, ";"),
			f.RangeEvaluation,
			kevExploited,
			maxEPSS,
			matchedSources,
			vexState,
			vexJustification,
			vexExpiresAt,
			NeutralizeCSVCell(f.Summary),
		}
		if err := w.Write(record); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
