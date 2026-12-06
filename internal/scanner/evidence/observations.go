package evidence

// ObservationsSchema is the normalized evidence schema for non-package scan
// output such as secret detection. Observations are deliberately separate
// from vulnerability findings: they have a location and rule identity, but no
// package version, affected range, or remediation version semantics.
const ObservationsSchema = "hexu.scan.observations.v1"

// InputScopeDependencyAndRecognizedConfig is the current honest secret-scan
// input boundary. Repository materialization reconstructs dependency manifests,
// lockfiles, Dockerfiles, Terraform, and content-confirmed Kubernetes or
// CloudFormation input; secret evidence must never be presented as a
// whole-repository scan.
const InputScopeDependencyAndRecognizedConfig = "dependency-manifest-lockfiles-dockerfiles-terraform-kubernetes-cloudformation"

// InputScopeIaCConfiguration is the current misconfiguration input boundary.
// Dockerfile and Terraform names are path-confirmed; Kubernetes and
// CloudFormation YAML/JSON are content-confirmed before materialization. This
// is still not arbitrary full-repository or full-IaC coverage.
const InputScopeIaCConfiguration = "dockerfiles-terraform-kubernetes-cloudformation"

// InputScopeFullRepository marks scans executed against a sanitized canonical
// archive of the full repository tree without manifest-only filtering.
const InputScopeFullRepository = "full-repository"

type NormalizedObservations struct {
	Schema       string                  `json:"schema"`
	ScanType     string                  `json:"scan_type"`
	InputScope   string                  `json:"input_scope"`
	Observations []NormalizedObservation `json:"observations"`
	Warnings     []string                `json:"warnings,omitempty"`
	Truncated    bool                    `json:"truncated"`
}

type NormalizedObservation struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"`
	Category      string `json:"category,omitempty"`
	Title         string `json:"title"`
	Severity      string `json:"severity,omitempty"`
	SourcePath    string `json:"source_path"`
	StartLine     int    `json:"start_line"`
	EndLine       int    `json:"end_line"`
	Offset        int64  `json:"offset"`
	RedactedMatch string `json:"redacted_match"`
}
