// Package evidence defines HEXU's shared normalized scan-evidence document.
// Scanner adapters produce this stable package/finding shape while raw scanner
// output remains the immutable authoritative evidence artifact.
package evidence

const NormalizedSchema = "hexu.scan.normalized.v1"

type NormalizedOutput struct {
	Schema    string              `json:"schema"`
	ScanType  string              `json:"scan_type"`
	Packages  []NormalizedPackage `json:"packages"`
	Findings  []NormalizedFinding `json:"findings"`
	Warnings  []string            `json:"warnings,omitempty"`
	Truncated bool                `json:"truncated"`
}

type NormalizedPackage struct {
	Ecosystem        string   `json:"ecosystem"`
	Name             string   `json:"name"`
	Version          string   `json:"version"`
	PURL             string   `json:"purl"`
	SourcePath       string   `json:"source_path"`
	SourceType       string   `json:"source_type"`
	DependencyGroups []string `json:"dependency_groups,omitempty"`
}

type NormalizedFinding struct {
	ID              string          `json:"id"`
	Aliases         []string        `json:"aliases,omitempty"`
	Summary         string          `json:"summary"`
	Severity        string          `json:"severity,omitempty"`
	Published       string          `json:"published,omitempty"`
	Modified        string          `json:"modified,omitempty"`
	FixedVersions   []string        `json:"fixed_versions,omitempty"`
	GroupIDs        []string        `json:"group_ids,omitempty"`
	Called          *bool           `json:"called,omitempty"`
	AffectedRanges  []AffectedRange `json:"affected_ranges,omitempty"`
	RangeEvaluation string          `json:"range_evaluation,omitempty"`
	PackagePURL     string          `json:"package_purl"`
	PackageName     string          `json:"package_name"`
	PackageVersion  string          `json:"package_version"`
	Ecosystem       string          `json:"ecosystem"`
	SourcePath      string          `json:"source_path"`
}

// RangeEvent is the subset of OSV range events needed to reproduce HEXU's
// independent version evaluation. Unsupported range types remain visible as
// evidence but are never treated as confirmation.
type RangeEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// AffectedRange preserves the exact SEMVER/ECOSYSTEM/GIT range evidence that
// produced RangeEvaluation. The enumerated affected-versions list is not copied;
// a positive exact hit is represented by confirmed_declared_version.
type AffectedRange struct {
	Type   string       `json:"type"`
	Events []RangeEvent `json:"events"`
}

const (
	RangeConfirmedDeclaredVersion = "confirmed_declared_version"
	RangeConfirmedSemver          = "confirmed_semver_range"
	RangeNotAffectedSemver        = "not_affected_semver_range"
	RangeConfirmedEcosystem       = "confirmed_ecosystem_range"
	RangeNotAffectedEcosystem     = "not_affected_ecosystem_range"
	RangeUnauditedNoEvidence      = "unaudited_no_range_evidence"
	RangeUnauditedUnsupported     = "unaudited_unsupported_range"
	RangeUnauditedVersion         = "unaudited_unsupported_version"
)

// ValidRangeEvaluation reports whether value is a supported machine-readable
// independent range verdict. Empty is accepted only for legacy normalized
// artifacts produced before range evaluation existed.
func ValidRangeEvaluation(value string) bool {
	switch value {
	case "", RangeConfirmedDeclaredVersion, RangeConfirmedSemver, RangeNotAffectedSemver,
		RangeConfirmedEcosystem, RangeNotAffectedEcosystem,
		RangeUnauditedNoEvidence, RangeUnauditedUnsupported, RangeUnauditedVersion:
		return true
	default:
		return false
	}
}
