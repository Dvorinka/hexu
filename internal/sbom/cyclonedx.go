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

// CycloneDX renders one CycloneDX 1.6 JSON document from immutable persisted
// scan evidence. It deliberately contains no licenses, hashes, dependency
// edges, or vulnerability assertions that were not persisted by the scanner.
func CycloneDX(evidence store.ScanEvidence, request store.ScanRequest, packages []store.ScanPackage) ([]byte, error) {
	if (evidence.ScanType != "dependency-vulnerabilities" && evidence.ScanType != "sbom-analysis") || evidence.Schema != "hexu.scan.normalized.v1" {
		return nil, fmt.Errorf("unsupported evidence schema %q for scan type %q", evidence.Schema, evidence.ScanType)
	}
	if evidence.Truncated {
		return nil, fmt.Errorf("cannot export truncated scan evidence as an SBOM")
	}
	if len(packages) != evidence.PackageCount {
		return nil, fmt.Errorf("persisted package rows %d differ from evidence count %d", len(packages), evidence.PackageCount)
	}
	byPURL := map[string][]store.ScanPackage{}
	for _, pkg := range packages {
		if pkg.PURL == "" || pkg.Name == "" || pkg.Version == "" || pkg.SourcePath == "" {
			return nil, fmt.Errorf("persisted package row is missing export identity")
		}
		byPURL[pkg.PURL] = append(byPURL[pkg.PURL], pkg)
	}
	purls := make([]string, 0, len(byPURL))
	for purl := range byPURL {
		purls = append(purls, purl)
	}
	sort.Strings(purls)
	var doc document
	doc.BOMFormat = "CycloneDX"
	doc.SpecVersion = "1.6"
	doc.Version = 1
	serial := uuid.NewHash(sha1.New(), uuid.NameSpaceURL, []byte("hexu-scan-sbom/"+evidence.NormalizedSHA256), 5)
	doc.SerialNumber = "urn:uuid:" + serial.String()
	doc.Metadata.Timestamp = evidence.FinishedAt.UTC().Format("2006-01-02T15:04:05Z")
	var engine struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(request.Engine, &engine); err != nil {
		return nil, fmt.Errorf("scan request engine provenance is malformed: %w", err)
	}
	engineName, engineVersion := engine.Name, engine.Version
	if engineName == "" || engineVersion == "" {
		return nil, fmt.Errorf("scan request lacks engine provenance")
	}
	doc.Metadata.Tools.Components = []toolComponent{{Type: "application", Name: engineName, Version: engineVersion}}
	doc.Metadata.Properties = []property{
		{Name: "hexu:scan_request_id", Value: evidence.ScanRequestID.String()},
		{Name: "hexu:scan_run_id", Value: evidence.ScanRunID.String()},
		{Name: "hexu:normalized_sha256", Value: evidence.NormalizedSHA256},
		{Name: "hexu:evidence_schema", Value: evidence.Schema},
	}
	for _, purl := range purls {
		rows := byPURL[purl]
		first := rows[0]
		properties := []property{{Name: "hexu:ecosystem", Value: first.Ecosystem}}
		paths := map[string]bool{}
		types := map[string]bool{}
		groups := map[string]bool{}
		for _, row := range rows {
			paths[row.SourcePath] = true
			types[row.SourceType] = true
			for _, group := range row.DependencyGroups {
				if group != "" {
					groups[group] = true
				}
			}
		}
		for _, key := range sorted(paths) {
			properties = append(properties, property{Name: "hexu:source_path", Value: key})
		}
		for _, key := range sorted(types) {
			properties = append(properties, property{Name: "hexu:source_type", Value: key})
		}
		for _, key := range sorted(groups) {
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
