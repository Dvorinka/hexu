package trivyscanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

// RedactedMisconfigRawSchema identifies persisted Trivy misconfiguration
// output after worker-side removal of file content embedded in cause evidence.
const RedactedMisconfigRawSchema = "trivy-json/v2-misconfig-redacted"

// MisconfigSourceCommand plans an offline Trivy IaC misconfiguration scan.
// The scanner uses built-in policies and needs no database cache.
func MisconfigSourceCommand(work scancontract.WorkEnvelope, sourceDir, rawOutputPath string) ([]string, error) {
	if err := work.Validate(); err != nil {
		return nil, fmt.Errorf("invalid work envelope: %w", err)
	}
	if work.ScanType != scancontract.ScanMisconfiguration {
		return nil, fmt.Errorf("trivy misconfiguration adapter does not implement scan type %q", work.ScanType)
	}
	if work.Engine.Name != "trivy" {
		return nil, fmt.Errorf("engine %q is not trivy", work.Engine.Name)
	}
	if work.Target.Kind != scancontract.TargetRepositorySnapshot && work.Target.Kind != scancontract.TargetFilesystemArchive {
		return nil, fmt.Errorf("trivy misconfiguration adapter requires repository-snapshot or filesystem-archive target")
	}
	if work.Isolation.NetworkPolicy != "artifact-only" && work.Isolation.NetworkPolicy != "none" {
		return nil, fmt.Errorf("trivy misconfiguration scans require artifact-only or none network policy")
	}
	if strings.TrimSpace(sourceDir) == "" || strings.Contains(sourceDir, "\x00") || strings.TrimSpace(rawOutputPath) == "" || strings.Contains(rawOutputPath, "\x00") {
		return nil, fmt.Errorf("source and output paths must be non-empty NUL-free paths")
	}
	return []string{
		"trivy", "fs",
		"--scanners", "misconfig",
		"--offline-scan",
		"--skip-db-update",
		"--skip-java-db-update",
		"--skip-check-update",
		"--format", "json",
		"--output", rawOutputPath,
		"--quiet",
		sourceDir,
	}, nil
}

// MisconfigScannerEnvironment pins offline scanning. Built-in Rego policies
// ship in the pinned Trivy binary, so no engine-data directory is required.
func MisconfigScannerEnvironment() []string { return []string{"TRIVY_OFFLINE_SCAN=true"} }

type rawMisconfiguration struct {
	Type          string `json:"Type"`
	ID            string `json:"ID"`
	Title         string `json:"Title"`
	Severity      string `json:"Severity"`
	Status        string `json:"Status"`
	CauseMetadata struct {
		Provider  string `json:"Provider"`
		Service   string `json:"Service"`
		StartLine int    `json:"StartLine"`
		EndLine   int    `json:"EndLine"`
	} `json:"CauseMetadata"`
}

type rawMisconfigResult struct {
	Target            string                `json:"Target"`
	Class             string                `json:"Class"`
	Type              string                `json:"Type"`
	Misconfigurations []rawMisconfiguration `json:"Misconfigurations"`
}

type rawMisconfigOutput struct {
	SchemaVersion int                  `json:"SchemaVersion"`
	Results       []rawMisconfigResult `json:"Results"`
}

// RedactMisconfigOutput removes verbatim Dockerfile content before artifact
// persistence. Trivy embeds cause lines and sometimes embeds fragments of those
// lines in Message; Dockerfile commands can carry credentials even when the
// scanner is evaluating an unrelated policy. Rule metadata and locations remain
// intact, while evidence excerpts become explicit redaction markers.
func RedactMisconfigOutput(raw []byte) ([]byte, error) {
	var decoded map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode trivy misconfiguration json for redaction: %w", err)
	}
	if version, ok := decoded["SchemaVersion"].(float64); !ok || int(version) != 2 {
		return nil, fmt.Errorf("trivy misconfiguration json schema version is not supported")
	}
	results, _ := decoded["Results"].([]any)
	for _, resultValue := range results {
		result, _ := resultValue.(map[string]any)
		rows, _ := result["Misconfigurations"].([]any)
		for _, rowValue := range rows {
			row, _ := rowValue.(map[string]any)
			row["Message"] = "[redacted]"
			if cause, ok := row["CauseMetadata"].(map[string]any); ok {
				if _, hasCode := cause["Code"]; hasCode {
					cause["Code"] = map[string]any{"redacted": true, "redaction": "hexu.misconfig-evidence.v1"}
				}
			}
		}
	}
	encoded, err := json.Marshal(decoded)
	if err != nil {
		return nil, fmt.Errorf("encode redacted trivy misconfiguration json: %w", err)
	}
	return append(encoded, '\n'), nil
}

// NormalizeMisconfigurations converts failing Trivy IaC policy rows under the
// narrow recognized IaC input scope.
func NormalizeMisconfigurations(raw []byte) (evidence.NormalizedObservations, scancontract.ScanSummary, error) {
	return NormalizeMisconfigurationsWithScope(raw, evidence.InputScopeIaCConfiguration)
}

// NormalizeMisconfigurationsWithScope converts failing Trivy IaC policy rows
// to deterministic non-package observations with explicit inputScope provenance.
func NormalizeMisconfigurationsWithScope(raw []byte, inputScope string) (evidence.NormalizedObservations, scancontract.ScanSummary, error) {
	if inputScope == "" {
		inputScope = evidence.InputScopeIaCConfiguration
	}
	if inputScope != evidence.InputScopeIaCConfiguration && inputScope != evidence.InputScopeFullRepository {
		return evidence.NormalizedObservations{}, scancontract.ScanSummary{}, fmt.Errorf("unsupported misconfiguration input scope %q", inputScope)
	}
	var decoded rawMisconfigOutput
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&decoded); err != nil {
		return evidence.NormalizedObservations{}, scancontract.ScanSummary{}, fmt.Errorf("decode trivy misconfiguration json: %w", err)
	}
	if decoded.SchemaVersion != 2 {
		return evidence.NormalizedObservations{}, scancontract.ScanSummary{}, fmt.Errorf("trivy json schema version %d is not the pinned adapter's supported version 2", decoded.SchemaVersion)
	}
	warnings := []string{}
	if inputScope != evidence.InputScopeFullRepository {
		warnings = append(warnings, "misconfiguration scan coverage is limited to recognized Dockerfile, Terraform, Kubernetes, and CloudFormation inputs materialized by HEXU; it is not whole-repository IaC coverage")
	}
	out := evidence.NormalizedObservations{
		Schema: evidence.ObservationsSchema, ScanType: string(scancontract.ScanMisconfiguration),
		InputScope: inputScope, Observations: []evidence.NormalizedObservation{},
		Warnings: warnings,
	}
	seen := map[string]evidence.NormalizedObservation{}
	for _, result := range decoded.Results {
		if len(result.Misconfigurations) == 0 {
			continue
		}
		stablePath, ok := stableTargetPath(result.Target)
		if !ok {
			out.Warnings = append(out.Warnings, "trivy misconfiguration result target is not a usable file location: "+result.Target)
			continue
		}
		for _, row := range result.Misconfigurations {
			if row.Status != "FAIL" {
				continue
			}
			if row.ID == "" {
				out.Warnings = append(out.Warnings, "trivy misconfiguration row omitted rule identity")
				continue
			}
			start, end := row.CauseMetadata.StartLine, row.CauseMetadata.EndLine
			if start < 0 || end < 0 || (start == 0 && end != 0) || (start > 0 && end < start) {
				out.Warnings = append(out.Warnings, "trivy misconfiguration row has invalid line evidence")
				continue
			}
			if start == 0 {
				end = 0
			}
			title := row.Title
			if title == "" {
				title = row.ID
			}
			category := row.Type
			if category == "" {
				category = result.Type
			}
			observation := evidence.NormalizedObservation{
				ID: row.ID, Kind: "misconfiguration", Category: category, Title: title,
				Severity: row.Severity, SourcePath: stablePath, StartLine: start, EndLine: end,
				Offset: 0, RedactedMatch: "[redacted]",
			}
			key := fmt.Sprintf("%s\x00%s\x00%d\x00%d", observation.ID, observation.SourcePath, observation.StartLine, observation.EndLine)
			seen[key] = observation
		}
	}
	for _, observation := range seen {
		out.Observations = append(out.Observations, observation)
	}
	sort.Slice(out.Observations, func(i, j int) bool {
		a, b := out.Observations[i], out.Observations[j]
		if a.SourcePath != b.SourcePath {
			return a.SourcePath < b.SourcePath
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		return a.ID < b.ID
	})
	out.Warnings = cleanStrings(out.Warnings)
	summaryWarnings := append([]string(nil), out.Warnings...)
	truncated := false
	if len(summaryWarnings) > 32 {
		summaryWarnings = summaryWarnings[:32]
		truncated = true
	}
	summary := scancontract.ScanSummary{PackageCount: 0, FindingCount: len(out.Observations), WarningCount: len(out.Warnings), Truncated: truncated, Warnings: summaryWarnings}
	return out, summary, nil
}
