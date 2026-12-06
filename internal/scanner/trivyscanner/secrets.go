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

// RedactedSecretRawSchema identifies persisted Trivy secret output after
// worker-side removal of line content and canonical match redaction.
const RedactedSecretRawSchema = "trivy-json/v2-secret-redacted"

// SecretSourceCommand plans an offline Trivy secret scan of the same
// dependency manifest/lockfile materialization used by dependency scanning.
// Trivy's secret scanner needs no vulnerability database, so this adapter
// deliberately mounts no engine data even though vulnerability scanning does.
func SecretSourceCommand(work scancontract.WorkEnvelope, sourceDir, rawOutputPath string) ([]string, error) {
	if err := work.Validate(); err != nil {
		return nil, fmt.Errorf("invalid work envelope: %w", err)
	}
	if work.ScanType != scancontract.ScanSecretDetection {
		return nil, fmt.Errorf("trivy secret adapter does not implement scan type %q", work.ScanType)
	}
	if work.Engine.Name != "trivy" {
		return nil, fmt.Errorf("engine %q is not trivy", work.Engine.Name)
	}
	if work.Target.Kind != scancontract.TargetRepositorySnapshot && work.Target.Kind != scancontract.TargetFilesystemArchive {
		return nil, fmt.Errorf("trivy secret adapter requires repository-snapshot or filesystem-archive target")
	}
	if work.Isolation.NetworkPolicy != "artifact-only" && work.Isolation.NetworkPolicy != "none" {
		return nil, fmt.Errorf("trivy secret scans require artifact-only or none network policy")
	}
	if strings.TrimSpace(sourceDir) == "" || strings.Contains(sourceDir, "\x00") || strings.TrimSpace(rawOutputPath) == "" || strings.Contains(rawOutputPath, "\x00") {
		return nil, fmt.Errorf("source and output paths must be non-empty NUL-free paths")
	}
	return []string{
		"trivy", "fs",
		"--scanners", "secret",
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

// SecretScannerEnvironment pins offline secret scanning. Unlike vulnerability
// scanning, secret detection uses no database cache and therefore needs no
// engine-data provisioning at all.
func SecretScannerEnvironment() []string {
	return []string{"TRIVY_OFFLINE_SCAN=true"}
}

type rawSecret struct {
	RuleID    string `json:"RuleID"`
	Category  string `json:"Category"`
	Severity  string `json:"Severity"`
	Title     string `json:"Title"`
	StartLine int    `json:"StartLine"`
	EndLine   int    `json:"EndLine"`
	Match     string `json:"Match"`
	Offset    int64  `json:"Offset"`
}

type rawSecretResult struct {
	Target  string      `json:"Target"`
	Class   string      `json:"Class"`
	Secrets []rawSecret `json:"Secrets"`
}

type rawSecretOutput struct {
	SchemaVersion int               `json:"SchemaVersion"`
	Results       []rawSecretResult `json:"Results"`
}

// safeRedactedMatch intentionally preserves no scanner match text. Trivy masks
// the causing secret with asterisks, but the rest of the matched line is
// verbatim file content and can contain a second, different secret. There is no
// reliable way to distinguish such a secret from harmless assignment syntax, so
// persisted evidence uses one canonical redaction marker. Rule, file, line, and
// offset remain the useful location evidence.
func safeRedactedMatch(match string) string {
	return "[redacted]"
}

// RedactSecretOutput removes secret-bearing evidence before artifact
// persistence. Trivy's cause line is masked, but context lines are verbatim
// file content and can expose other secrets adjacent to the match. Persisting
// raw bytes unchanged would therefore disclose secrets to any operator allowed
// to download artifacts. The preserved evidence keeps identity, rule metadata,
// location, and engine version; line content is replaced with an explicit
// redaction marker.
func RedactSecretOutput(raw []byte) ([]byte, error) {
	var decoded map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode trivy secret json for redaction: %w", err)
	}
	if version, ok := decoded["SchemaVersion"].(float64); !ok || int(version) != 2 {
		return nil, fmt.Errorf("trivy secret json schema version is not supported")
	}
	results, _ := decoded["Results"].([]any)
	for _, resultValue := range results {
		result, _ := resultValue.(map[string]any)
		secrets, _ := result["Secrets"].([]any)
		for _, secretValue := range secrets {
			secret, _ := secretValue.(map[string]any)
			secret["Match"] = safeRedactedMatch(stringValue(secret["Match"]))
			secret["Code"] = map[string]any{"redacted": true, "redaction": "hexu.secret-evidence.v1"}
		}
	}
	encoded, err := json.Marshal(decoded)
	if err != nil {
		return nil, fmt.Errorf("encode redacted trivy secret json: %w", err)
	}
	return append(encoded, '\n'), nil
}

func stringValue(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	return ""
}

// NormalizeSecrets converts Trivy secret output under the default manifest
// and recognized-config input scope.
func NormalizeSecrets(raw []byte) (evidence.NormalizedObservations, scancontract.ScanSummary, error) {
	return NormalizeSecretsWithScope(raw, evidence.InputScopeDependencyAndRecognizedConfig)
}

// NormalizeSecretsWithScope converts Trivy secret output into deterministic
// redacted observation evidence carrying the explicit inputScope boundary.
func NormalizeSecretsWithScope(raw []byte, inputScope string) (evidence.NormalizedObservations, scancontract.ScanSummary, error) {
	if inputScope == "" {
		inputScope = evidence.InputScopeDependencyAndRecognizedConfig
	}
	if inputScope != evidence.InputScopeDependencyAndRecognizedConfig && inputScope != evidence.InputScopeFullRepository {
		return evidence.NormalizedObservations{}, scancontract.ScanSummary{}, fmt.Errorf("unsupported secret input scope %q", inputScope)
	}
	var decoded rawSecretOutput
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&decoded); err != nil {
		return evidence.NormalizedObservations{}, scancontract.ScanSummary{}, fmt.Errorf("decode trivy secret json: %w", err)
	}
	if decoded.SchemaVersion != 2 {
		return evidence.NormalizedObservations{}, scancontract.ScanSummary{}, fmt.Errorf("trivy json schema version %d is not the pinned adapter's supported version 2", decoded.SchemaVersion)
	}
	warnings := []string{}
	if inputScope != evidence.InputScopeFullRepository {
		warnings = append(warnings, "secret scan coverage is limited to dependency manifests, lockfiles, Dockerfiles, Terraform, Kubernetes, and CloudFormation inputs materialized by HEXU; it is not a whole-repository secret scan")
	}
	out := evidence.NormalizedObservations{
		Schema: evidence.ObservationsSchema, ScanType: string(scancontract.ScanSecretDetection),
		InputScope:   inputScope,
		Observations: []evidence.NormalizedObservation{},
		Warnings:     warnings,
	}
	seen := map[string]evidence.NormalizedObservation{}
	for _, result := range decoded.Results {
		if result.Class != "secret" && len(result.Secrets) == 0 {
			continue
		}
		stablePath, ok := stableTargetPath(result.Target)
		if !ok {
			if len(result.Secrets) > 0 {
				out.Warnings = append(out.Warnings, "trivy secret result target is not a usable file location: "+result.Target)
			}
			continue
		}
		for _, secret := range result.Secrets {
			if secret.RuleID == "" || secret.StartLine <= 0 || secret.EndLine < secret.StartLine {
				out.Warnings = append(out.Warnings, "trivy secret row omitted identity or has invalid line evidence")
				continue
			}
			title := secret.Title
			if title == "" {
				title = secret.RuleID
			}
			observation := evidence.NormalizedObservation{
				ID: secret.RuleID, Kind: "secret", Category: secret.Category, Title: title,
				Severity: secret.Severity, SourcePath: stablePath, StartLine: secret.StartLine,
				EndLine: secret.EndLine, Offset: secret.Offset, RedactedMatch: safeRedactedMatch(secret.Match),
			}
			key := fmt.Sprintf("%s\x00%s\x00%d\x00%d\x00%d", observation.ID, observation.SourcePath, observation.StartLine, observation.EndLine, observation.Offset)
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
		if a.Offset != b.Offset {
			return a.Offset < b.Offset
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
