// Package sbom renders standards-based evidence from persisted scan rows.
package sbom

import (
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref"`
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	PURL       string     `json:"purl"`
	Properties []property `json:"properties,omitempty"`
}

type toolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type document struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Version      int    `json:"version"`
	Metadata     struct {
		Timestamp string `json:"timestamp"`
		Tools     struct {
			Components []toolComponent `json:"components"`
		} `json:"tools"`
		Properties []property `json:"properties"`
	} `json:"metadata"`
	Components []component `json:"components"`
}

type groupedEvidence struct {
	engineName    string
	engineVersion string
	purls         []string
	byPURL        map[string][]store.ScanPackage
}

func validateAndGroupPackages(evidence store.ScanEvidence, request store.ScanRequest, packages []store.ScanPackage) (groupedEvidence, error) {
	if (evidence.ScanType != "dependency-vulnerabilities" && evidence.ScanType != "sbom-analysis") || evidence.Schema != "hexu.scan.normalized.v1" {
		return groupedEvidence{}, fmt.Errorf("unsupported evidence schema %q for scan type %q", evidence.Schema, evidence.ScanType)
	}
	if evidence.Truncated {
		return groupedEvidence{}, fmt.Errorf("cannot export truncated scan evidence as an SBOM")
	}
	if len(packages) != evidence.PackageCount {
		return groupedEvidence{}, fmt.Errorf("persisted package rows %d differ from evidence count %d", len(packages), evidence.PackageCount)
	}
	byPURL := map[string][]store.ScanPackage{}
	for _, pkg := range packages {
		if pkg.PURL == "" || pkg.Name == "" || pkg.Version == "" || pkg.SourcePath == "" {
			return groupedEvidence{}, fmt.Errorf("persisted package row is missing export identity")
		}
		byPURL[pkg.PURL] = append(byPURL[pkg.PURL], pkg)
	}
	purls := make([]string, 0, len(byPURL))
	for purl := range byPURL {
		purls = append(purls, purl)
	}
	sort.Strings(purls)
	var engine struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(request.Engine, &engine); err != nil {
		return groupedEvidence{}, fmt.Errorf("scan request engine provenance is malformed: %w", err)
	}
	if engine.Name == "" || engine.Version == "" {
		return groupedEvidence{}, fmt.Errorf("scan request lacks engine provenance")
	}
	return groupedEvidence{
		engineName:    engine.Name,
		engineVersion: engine.Version,
		purls:         purls,
		byPURL:        byPURL,
	}, nil
}

func collectPackageMetadata(rows []store.ScanPackage) (paths, types, groups []string) {
	pathSet := map[string]bool{}
	typeSet := map[string]bool{}
	groupSet := map[string]bool{}
	for _, row := range rows {
		pathSet[row.SourcePath] = true
		typeSet[row.SourceType] = true
		for _, group := range row.DependencyGroups {
			if group != "" {
				groupSet[group] = true
			}
		}
	}
	return sorted(pathSet), sorted(typeSet), sorted(groupSet)
}

// CycloneDX renders one CycloneDX 1.6 JSON document from immutable persisted
// scan evidence. It deliberately contains no licenses, hashes, dependency
// edges, or vulnerability assertions that were not persisted by the scanner.
func CycloneDX(evidence store.ScanEvidence, request store.ScanRequest, packages []store.ScanPackage) ([]byte, error) {
	grouped, err := validateAndGroupPackages(evidence, request, packages)
	if err != nil {
		return nil, err
	}
	var doc document
	doc.BOMFormat = "CycloneDX"
	doc.SpecVersion = "1.6"
	doc.Version = 1
	serial := uuid.NewHash(sha1.New(), uuid.NameSpaceURL, []byte("hexu-scan-sbom/"+evidence.NormalizedSHA256), 5)
	doc.SerialNumber = "urn:uuid:" + serial.String()
	doc.Metadata.Timestamp = evidence.FinishedAt.UTC().Format("2006-01-02T15:04:05Z")
	doc.Metadata.Tools.Components = []toolComponent{{Type: "application", Name: grouped.engineName, Version: grouped.engineVersion}}
	doc.Metadata.Properties = []property{
		{Name: "hexu:scan_request_id", Value: evidence.ScanRequestID.String()},
		{Name: "hexu:scan_run_id", Value: evidence.ScanRunID.String()},
		{Name: "hexu:normalized_sha256", Value: evidence.NormalizedSHA256},
		{Name: "hexu:evidence_schema", Value: evidence.Schema},
	}
	doc.Components = make([]component, 0, len(grouped.purls))
	for _, purl := range grouped.purls {
		rows := grouped.byPURL[purl]
		first := rows[0]
		properties := []property{{Name: "hexu:ecosystem", Value: first.Ecosystem}}
		paths, types, groups := collectPackageMetadata(rows)
		for _, key := range paths {
			properties = append(properties, property{Name: "hexu:source_path", Value: key})
		}
		for _, key := range types {
			properties = append(properties, property{Name: "hexu:source_type", Value: key})
		}
		for _, key := range groups {
			properties = append(properties, property{Name: "hexu:dependency_group", Value: key})
		}
		doc.Components = append(doc.Components, component{
			Type: "library", BOMRef: purl, Name: first.Name, Version: first.Version, PURL: purl, Properties: properties,
		})
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	if !strings.Contains(string(encoded), `"bomFormat": "CycloneDX"`) {
		return nil, fmt.Errorf("generated SBOM failed internal sanity check")
	}
	return append(encoded, '\n'), nil
}

func sorted(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
