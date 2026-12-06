package sbom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	pathpkg "path"
	"slices"
	"strings"

	packageurl "github.com/package-url/packageurl-go"

	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/store"
)

const (
	// MaxImportBytes bounds uploaded CycloneDX/SPDX JSON payloads.
	MaxImportBytes = 16 << 20
	// MaxImportedPackages caps distinct normalized package rows extracted per upload.
	MaxImportedPackages = 50000
	// ImportEngineName identifies uploaded SBOM provenance in scan_requests.
	ImportEngineName = "sbom-import"
	// ImportConfigSHA256 is the sha256 digest of canonical `{}` for imported SBOMs.
	ImportConfigSHA256 = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"

	maxImportComponentDepth = 16
	maxImportWarnings       = 32
	defaultImportSourcePath = "imported-sbom"
)

// ImportedSBOM contains the normalized, digest-verified result of an uploaded
// CycloneDX 1.4-1.7 or SPDX 2.2-2.3 JSON document.
type ImportedSBOM struct {
	Format           string
	SpecVersion      string
	MediaType        string
	RawSchema        string
	EngineVersion    string
	RawSHA256        string
	NormalizedJSON   []byte
	NormalizedSHA256 string
	Packages         []store.ScanPackage
	Warnings         []string
}

type cdxImportProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxImportComponent struct {
	Type       string               `json:"type"`
	Name       string               `json:"name"`
	Version    string               `json:"version"`
	PURL       string               `json:"purl"`
	Properties []cdxImportProperty  `json:"properties"`
	Components []cdxImportComponent `json:"components"`
}

type cdxImportDocument struct {
	BOMFormat   string               `json:"bomFormat"`
	SpecVersion string               `json:"specVersion"`
	Components  []cdxImportComponent `json:"components"`
}

type spdxImportExternalRef struct {
	ReferenceType    string `json:"referenceType"`
	ReferenceLocator string `json:"referenceLocator"`
}

type spdxImportPackage struct {
	Name         string                  `json:"name"`
	VersionInfo  string                  `json:"versionInfo"`
	ExternalRefs []spdxImportExternalRef `json:"externalRefs"`
	Comment      string                  `json:"comment"`
}

type spdxImportDocument struct {
	SPDXVersion string              `json:"spdxVersion"`
	Packages    []spdxImportPackage `json:"packages"`
}

// ParseImport strictly validates and normalizes an uploaded CycloneDX (1.4-1.7)
// or SPDX (2.2-2.3) JSON SBOM into HEXU's scan evidence schema without
// fabricating vulnerabilities or unverified metadata.
func ParseImport(raw []byte) (ImportedSBOM, error) {
	if len(raw) == 0 {
		return ImportedSBOM{}, fmt.Errorf("SBOM payload is empty")
	}
	if len(raw) > MaxImportBytes {
		return ImportedSBOM{}, fmt.Errorf("SBOM payload exceeds the %d byte limit", MaxImportBytes)
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return ImportedSBOM{}, fmt.Errorf("SBOM payload contains NUL bytes")
	}

	var probe struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		SPDXVersion string `json:"spdxVersion"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&probe); err != nil {
		return ImportedSBOM{}, fmt.Errorf("SBOM payload is not valid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return ImportedSBOM{}, fmt.Errorf("SBOM payload contains trailing data after JSON document")
	}

	var (
		out      ImportedSBOM
		warnings []string
		pkgs     []store.ScanPackage
		err      error
	)
	switch {
	case probe.BOMFormat == "CycloneDX":
		switch probe.SpecVersion {
		case "1.4", "1.5", "1.6", "1.7":
		default:
			return ImportedSBOM{}, fmt.Errorf("unsupported CycloneDX specVersion %q (supported: 1.4-1.7)", probe.SpecVersion)
		}
		var doc cdxImportDocument
		if err = json.Unmarshal(raw, &doc); err != nil {
			return ImportedSBOM{}, fmt.Errorf("decode CycloneDX document: %w", err)
		}
		pkgs, warnings, err = extractCycloneDXPackages(doc)
		if err != nil {
			return ImportedSBOM{}, err
		}
		out.Format = "cyclonedx"
		out.SpecVersion = doc.SpecVersion
		out.MediaType = "application/vnd.cyclonedx+json"
		out.RawSchema = "cyclonedx-json/v" + doc.SpecVersion
		out.EngineVersion = "cyclonedx-" + doc.SpecVersion

	case probe.SPDXVersion == "SPDX-2.2" || probe.SPDXVersion == "SPDX-2.3":
		var doc spdxImportDocument
		if err = json.Unmarshal(raw, &doc); err != nil {
			return ImportedSBOM{}, fmt.Errorf("decode SPDX document: %w", err)
		}
		pkgs, warnings = extractSPDXPackages(doc)
		out.Format = "spdx"
		out.SpecVersion = doc.SPDXVersion
		out.MediaType = "application/spdx+json"
		out.RawSchema = strings.ToLower(doc.SPDXVersion)
		out.EngineVersion = strings.ToLower(doc.SPDXVersion)

	default:
		return ImportedSBOM{}, fmt.Errorf("unrecognized SBOM format: expected CycloneDX 1.4-1.7 or SPDX 2.2-2.3 JSON")
	}

	deduped := dedupeAndSortImportPackages(pkgs)
	if len(deduped) == 0 {
		return ImportedSBOM{}, fmt.Errorf("imported SBOM contains zero valid packages with Package URLs")
	}
	if len(deduped) > MaxImportedPackages {
		return ImportedSBOM{}, fmt.Errorf("imported SBOM contains %d package entries, exceeding the %d package limit", len(deduped), MaxImportedPackages)
	}
	if warnings == nil {
		warnings = []string{}
	}

	norm := evidence.NormalizedOutput{
		Schema:   evidence.NormalizedSchema,
		ScanType: "sbom-analysis",
		Packages: make([]evidence.NormalizedPackage, 0, len(deduped)),
		Findings: []evidence.NormalizedFinding{},
		Warnings: warnings,
	}
	for _, pkg := range deduped {
		norm.Packages = append(norm.Packages, evidence.NormalizedPackage{
			Ecosystem:        pkg.Ecosystem,
			Name:             pkg.Name,
			Version:          pkg.Version,
			PURL:             pkg.PURL,
			SourcePath:       pkg.SourcePath,
			SourceType:       pkg.SourceType,
			DependencyGroups: pkg.DependencyGroups,
		})
	}
	normalizedJSON, err := json.Marshal(norm)
	if err != nil {
		return ImportedSBOM{}, fmt.Errorf("encode normalized SBOM evidence: %w", err)
	}

	rawSum := sha256.Sum256(raw)
	normSum := sha256.Sum256(normalizedJSON)
	out.RawSHA256 = hex.EncodeToString(rawSum[:])
	out.NormalizedJSON = normalizedJSON
	out.NormalizedSHA256 = hex.EncodeToString(normSum[:])
	out.Packages = deduped
	out.Warnings = warnings
	return out, nil
}

func appendImportWarning(warnings *[]string, msg string) {
	if len(*warnings) >= maxImportWarnings {
		return
	}
	*warnings = append(*warnings, msg)
}

func normalizePURLPackageIdentity(rawPURL, fallbackName, fallbackVersion string) (eco, name, version, purl string, ok bool) {
	purl = strings.TrimSpace(rawPURL)
	if !strings.HasPrefix(purl, "pkg:") || strings.ContainsRune(purl, 0) {
		return "", "", "", "", false
	}
	parsed, err := packageurl.FromString(purl)
	if err != nil || strings.TrimSpace(parsed.Type) == "" || strings.TrimSpace(parsed.Name) == "" {
		return "", "", "", "", false
	}
	eco = strings.ToLower(strings.TrimSpace(parsed.Type))
	name = strings.TrimSpace(fallbackName)
	if name == "" {
		if parsed.Namespace != "" {
			name = parsed.Namespace + "/" + parsed.Name
		} else {
			name = parsed.Name
		}
	}
	version = strings.TrimSpace(fallbackVersion)
	if version == "" {
		version = strings.TrimSpace(parsed.Version)
	}
	if version == "" || len(name) > 512 || len(version) > 256 || len(purl) > 1024 {
		return "", "", "", "", false
	}
	return eco, name, version, purl, true
}

func sanitizeImportSourcePath(raw string) string {
	clean := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || strings.ContainsRune(clean, 0) {
		return ""
	}
	clean = pathpkg.Clean(clean)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || pathpkg.IsAbs(clean) || len(clean) > 512 {
		return ""
	}
	return clean
}

func extractCycloneDXPackages(doc cdxImportDocument) ([]store.ScanPackage, []string, error) {
	var pkgs []store.ScanPackage
	var warnings []string
	var walk func(items []cdxImportComponent, depth int) error
	walk = func(items []cdxImportComponent, depth int) error {
		if depth > maxImportComponentDepth {
			return fmt.Errorf("CycloneDX component nesting exceeds maximum depth of %d", maxImportComponentDepth)
		}
		for _, comp := range items {
			if strings.TrimSpace(comp.PURL) == "" && comp.Type == "file" {
				if err := walk(comp.Components, depth+1); err != nil {
					return err
				}
				continue
			}
			eco, name, version, purl, ok := normalizePURLPackageIdentity(comp.PURL, comp.Name, comp.Version)
			if !ok {
				appendImportWarning(&warnings, "skipped CycloneDX component without valid PURL and version")
				if err := walk(comp.Components, depth+1); err != nil {
					return err
				}
				continue
			}
			var paths []string
			var groups []string
			for _, prop := range comp.Properties {
				switch prop.Name {
				case "hexu:source_path", "syft:location:0:path":
					if p := sanitizeImportSourcePath(prop.Value); p != "" {
						paths = append(paths, p)
					}
				case "hexu:dependency_group":
					if g := strings.TrimSpace(prop.Value); g != "" && len(g) <= 256 && !strings.ContainsRune(g, 0) {
						groups = append(groups, g)
					}
				}
			}
			if len(paths) == 0 {
				paths = []string{defaultImportSourcePath}
			}
			if groups == nil {
				groups = []string{}
			}
			for _, sp := range paths {
				pkgs = append(pkgs, store.ScanPackage{
					Ecosystem:        eco,
					Name:             name,
					Version:          version,
					PURL:             purl,
					SourcePath:       sp,
					SourceType:       "imported-cyclonedx",
					DependencyGroups: slices.Clone(groups),
				})
			}
			if err := walk(comp.Components, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(doc.Components, 0); err != nil {
		return nil, nil, err
	}
	return pkgs, warnings, nil
}

func parseSPDXCommentMetadata(comment string) (paths, groups []string) {
	for _, segment := range strings.Split(comment, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(segment), "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		switch key {
		case "source_paths":
			for _, item := range strings.Split(v, ",") {
				if p := sanitizeImportSourcePath(item); p != "" {
					paths = append(paths, p)
				}
			}
		case "dependency_groups":
			for _, item := range strings.Split(v, ",") {
				g := strings.TrimSpace(item)
				if g != "" && len(g) <= 256 && !strings.ContainsRune(g, 0) {
					groups = append(groups, g)
				}
			}
		}
	}
	return paths, groups
}

func extractSPDXPackages(doc spdxImportDocument) ([]store.ScanPackage, []string) {
	var pkgs []store.ScanPackage
	var warnings []string
	for _, pkg := range doc.Packages {
		var rawPURL string
		for _, ref := range pkg.ExternalRefs {
			if strings.EqualFold(strings.TrimSpace(ref.ReferenceType), "purl") && strings.HasPrefix(strings.TrimSpace(ref.ReferenceLocator), "pkg:") {
				rawPURL = ref.ReferenceLocator
				break
			}
		}
		eco, name, version, purl, ok := normalizePURLPackageIdentity(rawPURL, pkg.Name, pkg.VersionInfo)
		if !ok {
			appendImportWarning(&warnings, "skipped SPDX package without valid PURL and version")
			continue
		}
		paths, groups := parseSPDXCommentMetadata(pkg.Comment)
		if len(paths) == 0 {
			paths = []string{defaultImportSourcePath}
		}
		if groups == nil {
			groups = []string{}
		}
		for _, sp := range paths {
			pkgs = append(pkgs, store.ScanPackage{
				Ecosystem:        eco,
				Name:             name,
				Version:          version,
				PURL:             purl,
				SourcePath:       sp,
				SourceType:       "imported-spdx",
				DependencyGroups: slices.Clone(groups),
			})
		}
	}
	return pkgs, warnings
}

func dedupeAndSortImportPackages(in []store.ScanPackage) []store.ScanPackage {
	type key struct {
		purl string
		path string
	}
	index := make(map[key]int, len(in))
	out := make([]store.ScanPackage, 0, len(in))
	for _, item := range in {
		k := key{purl: item.PURL, path: item.SourcePath}
		if pos, exists := index[k]; exists {
			seenGroup := make(map[string]bool, len(out[pos].DependencyGroups))
			for _, g := range out[pos].DependencyGroups {
				seenGroup[g] = true
			}
			for _, g := range item.DependencyGroups {
				if !seenGroup[g] {
					out[pos].DependencyGroups = append(out[pos].DependencyGroups, g)
					seenGroup[g] = true
				}
			}
			slices.Sort(out[pos].DependencyGroups)
			continue
		}
		if item.DependencyGroups == nil {
			item.DependencyGroups = []string{}
		} else {
			slices.Sort(item.DependencyGroups)
		}
		index[k] = len(out)
		out = append(out, item)
	}
	slices.SortFunc(out, func(a, b store.ScanPackage) int {
		if c := strings.Compare(a.PURL, b.PURL); c != 0 {
			return c
		}
		return strings.Compare(a.SourcePath, b.SourcePath)
	})
	return out
}
