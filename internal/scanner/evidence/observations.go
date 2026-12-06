package evidence

// ObservationsSchema is the normalized evidence schema for non-package scan
// output such as secret detection. Observations are deliberately separate
// from vulnerability findings: they have a location and rule identity, but no
// package version, affected range, or remediation version semantics.
const ObservationsSchema = "hexu.scan.observations.v1"

// InputScopeDependencyManifestLockfilesAndDockerfiles is the current honest
// secret-scan input boundary. Repository materialization reconstructs detected
// dependency manifests, lockfiles, and Dockerfiles only; secret evidence must
// never be presented as a whole-repository scan.
const InputScopeDependencyManifestLockfilesAndDockerfiles = "dependency-manifest-lockfiles-and-dockerfiles"

// InputScopeDockerfiles is the first misconfiguration input boundary. It is
// deliberately narrow rather than pretending arbitrary IaC coverage exists.
const InputScopeDockerfiles = "dockerfiles"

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
