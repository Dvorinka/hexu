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
	ID                 string          `json:"id"`
	Aliases            []string        `json:"aliases,omitempty"`
	Summary            string          `json:"summary"`
	Severity           string          `json:"severity,omitempty"`
	SeveritySource     string          `json:"severity_source,omitempty"`
	Published          string          `json:"published,omitempty"`
	Modified           string          `json:"modified,omitempty"`
	FixedVersions      []string        `json:"fixed_versions,omitempty"`
	GroupIDs           []string        `json:"group_ids,omitempty"`
	Called             *bool           `json:"called,omitempty"`
	Reachability       string          `json:"reachability,omitempty"`
	ReachabilitySource string          `json:"reachability_source,omitempty"`
	AffectedRanges     []AffectedRange `json:"affected_ranges,omitempty"`
	RangeEvaluation    string          `json:"range_evaluation,omitempty"`
	PackagePURL        string          `json:"package_purl"`
	PackageName        string          `json:"package_name"`
	PackageVersion     string          `json:"package_version"`
	Ecosystem          string          `json:"ecosystem"`
	SourcePath         string          `json:"source_path"`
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

// Severity sources say where a finding's severity came from. Every source
// except SeverityEstimatedCategory and SeverityMaliciousPackage is a rating
// published upstream.
const (
	// SeverityAdvisory is the advisory database's own rating, such as a
	// reviewed GHSA severity.
	SeverityAdvisory = "advisory"
	// SeverityCVSS is computed from a CVSS vector in the advisory.
	SeverityCVSS = "cvss"
	// SeverityAffected is a per-package rating inside the advisory.
	SeverityAffected = "affected"
	// SeverityAlias is a rating taken from an alias record (GHSA, PYSEC, BIT).
	SeverityAlias = "alias"
	// SeverityInformational marks informational notices (unmaintained,
	// unsound) that HEXU ranks LOW.
	SeverityInformational = "informational"
	// SeverityEstimatedCategory is HEXU's estimate from the advisory's
	// RustSec category when no upstream rating exists.
	SeverityEstimatedCategory = "estimated_category"
	// SeverityMaliciousPackage is HEXU's rule for OSV malicious-package
	// reports (MAL-), which carry no rating: installing one is already a
	// compromise, so they are CRITICAL.
	SeverityMaliciousPackage = "malicious_package"
)

// ValidSeveritySource reports whether value is a known severity source.
// Empty means the source was not recorded or no rating exists.
func ValidSeveritySource(value string) bool {
	switch value {
	case "", SeverityAdvisory, SeverityCVSS, SeverityAffected, SeverityAlias,
		SeverityInformational, SeverityEstimatedCategory, SeverityMaliciousPackage:
		return true
	default:
		return false
	}
}

// Reachability values classify whether a finding's vulnerable package/function
// is actually exercised by the scanned code. Empty is treated as unknown for
// legacy artifacts; only "reachable" asserts call evidence exists.
const (
	ReachabilityReachable   = "reachable"
	ReachabilityImported    = "imported"
	ReachabilityUnreachable = "unreachable"
	ReachabilityUnknown     = "unknown"
)

// ValidReachability reports whether value is a known reachability class.
func ValidReachability(value string) bool {
	switch value {
	case "", ReachabilityReachable, ReachabilityImported, ReachabilityUnreachable, ReachabilityUnknown:
		return true
	default:
		return false
	}
}

// NormalizeReachability maps legacy/empty values onto the stored vocabulary,
// deriving from Called when callgraph evidence is the only signal present.
func NormalizeReachability(value string, called *bool) string {
	switch value {
	case ReachabilityReachable, ReachabilityImported, ReachabilityUnreachable, ReachabilityUnknown:
		return value
	}
	if called != nil {
		if *called {
			return ReachabilityReachable
		}
		return ReachabilityUnreachable
	}
	return ReachabilityUnknown
}

// SeverityEstimated reports whether a source is a HEXU estimate rather than
// an upstream rating.
func SeverityEstimated(source string) bool {
	return source == SeverityEstimatedCategory
}
