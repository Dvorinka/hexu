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
	ID             string   `json:"id"`
	Aliases        []string `json:"aliases,omitempty"`
	Summary        string   `json:"summary"`
	Severity       string   `json:"severity,omitempty"`
	Published      string   `json:"published,omitempty"`
	Modified       string   `json:"modified,omitempty"`
	FixedVersions  []string `json:"fixed_versions,omitempty"`
	GroupIDs       []string `json:"group_ids,omitempty"`
	Called         *bool    `json:"called,omitempty"`
	PackagePURL    string   `json:"package_purl"`
	PackageName    string   `json:"package_name"`
	PackageVersion string   `json:"package_version"`
	Ecosystem      string   `json:"ecosystem"`
	SourcePath     string   `json:"source_path"`
}
