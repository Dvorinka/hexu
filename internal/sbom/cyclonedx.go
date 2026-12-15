// Package sbom renders standards-based evidence from persisted scan rows.
package sbom

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/deps"
	"github.com/dvorinka/hexu/internal/store"
)

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type component struct {
	Type       string       `json:"type"`
	BOMRef     string       `json:"bom-ref"`
	Name       string       `json:"name"`
	Version    string       `json:"version"`
	PURL       string       `json:"purl"`
	Licenses   []cdxLicense `json:"licenses,omitempty"`
	Hashes     []cdxHash    `json:"hashes,omitempty"`
	Properties []property   `json:"properties,omitempty"`
}

type cdxLicense struct {
	License    *cdxLicenseID `json:"license,omitempty"`
	Expression string        `json:"expression,omitempty"`
}

type cdxLicenseID struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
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
	Components   []component     `json:"components"`
	Dependencies []cdxDependency `json:"dependencies,omitempty"`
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
	locatorToPURL := locatorToPURLMap(packages)
	doc.Components = make([]component, 0, len(grouped.purls))
	edgeSet := map[string]map[string]bool{}
	for _, purl := range grouped.purls {
		rows := grouped.byPURL[purl]
		first := rows[0]
		enrichment := enrichmentForRows(rows, locatorToPURL)
		for _, parent := range enrichment.Parents {
			if parent == purl {
				continue
			}
			if edgeSet[parent] == nil {
				edgeSet[parent] = map[string]bool{}
			}
			edgeSet[parent][purl] = true
		}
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
			Type: "library", BOMRef: purl, Name: first.Name, Version: first.Version, PURL: purl,
			Licenses: cdxLicensesFor(enrichment.Licenses), Hashes: enrichment.Hashes, Properties: properties,
		})
	}
	if len(edgeSet) > 0 {
		parents := make([]string, 0, len(edgeSet))
		for p := range edgeSet {
			parents = append(parents, p)
		}
		sort.Strings(parents)
		for _, parent := range parents {
			children := make([]string, 0, len(edgeSet[parent]))
			for c := range edgeSet[parent] {
				children = append(children, c)
			}
			sort.Strings(children)
			doc.Dependencies = append(doc.Dependencies, cdxDependency{Ref: parent, DependsOn: children})
		}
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

// locatorToPURLMap resolves persisted parent locators to component PURLs
// when rows carry a Locator field.
func locatorToPURLMap(packages []store.ScanPackage) map[string]string {
	out := map[string]string{}
	for _, pkg := range packages {
		for _, loc := range stringFieldValues(reflect.ValueOf(pkg), "Locator") {
			if loc != "" && pkg.PURL != "" {
				out[loc] = pkg.PURL
			}
		}
	}
	return out
}

// scanPackageEnrichment carries optional persisted license, integrity, and
// parent-graph declarations for one package. ScanPackage does not currently
// declare these fields, so they are read reflectively by name: when a future
// (or parallel) persistence shape adds License/Integrity/ParentPURL fields,
// exports enrich from them automatically, and otherwise emit nothing rather
// than fabricating data.
type scanPackageEnrichment struct {
	Licenses []string
	Hashes   []cdxHash
	Parents  []string // parent PURLs (or locators resolvable to a PURL)
}

func enrichmentForRows(rows []store.ScanPackage, purlByLocator map[string]string) scanPackageEnrichment {
	var out scanPackageEnrichment
	seenLic := map[string]bool{}
	seenHash := map[string]bool{}
	seenParent := map[string]bool{}
	addLic := func(raw string) {
		if lic := deps.NormalizeSPDXLicense(raw); lic != "" && !seenLic[lic] {
			seenLic[lic] = true
			out.Licenses = append(out.Licenses, lic)
		}
	}
	addHash := func(raw string) {
		if h, ok := normalizeIntegrityHash(raw); ok {
			key := h.Alg + ":" + h.Content
			if !seenHash[key] {
				seenHash[key] = true
				out.Hashes = append(out.Hashes, h)
			}
		}
	}
	addParent := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if purl, ok := purlByLocator[raw]; ok {
			raw = purl
		}
		if !seenParent[raw] {
			seenParent[raw] = true
			out.Parents = append(out.Parents, raw)
		}
	}
	for _, row := range rows {
		v := reflect.ValueOf(row)
		for _, field := range []string{"License", "Licenses", "LicenseDeclared", "DeclaredLicense"} {
			for _, s := range stringFieldValues(v, field) {
				addLic(s)
			}
		}
		for _, field := range []string{"Integrity", "IntegrityHash", "Hash", "Checksum", "Checksums"} {
			for _, s := range stringFieldValues(v, field) {
				addHash(s)
			}
		}
		for _, field := range []string{"ParentPURL", "ParentLocator", "Parent", "Parents"} {
			for _, s := range stringFieldValues(v, field) {
				addParent(s)
			}
		}
		if ev := v.FieldByName("Evidence"); ev.IsValid() && ev.Kind() == reflect.Map {
			iter := ev.MapRange()
			for iter.Next() {
				k, _ := iter.Key().Interface().(string)
				if strings.EqualFold(k, "license") {
					if s, ok := iter.Value().Interface().(string); ok {
						addLic(s)
					}
				}
				if strings.EqualFold(k, "integrity") {
					if s, ok := iter.Value().Interface().(string); ok {
						addHash(s)
					}
				}
			}
		}
	}
	sort.Strings(out.Licenses)
	sort.Strings(out.Parents)
	sort.Slice(out.Hashes, func(i, j int) bool {
		if out.Hashes[i].Alg != out.Hashes[j].Alg {
			return out.Hashes[i].Alg < out.Hashes[j].Alg
		}
		return out.Hashes[i].Content < out.Hashes[j].Content
	})
	return out
}

func stringFieldValues(v reflect.Value, name string) []string {
	f := v.FieldByName(name)
	if !f.IsValid() {
		return nil
	}
	switch f.Kind() {
	case reflect.String:
		if s := f.String(); strings.TrimSpace(s) != "" {
			return []string{s}
		}
	case reflect.Slice, reflect.Array:
		out := []string{}
		for i := 0; i < f.Len(); i++ {
			if f.Index(i).Kind() == reflect.String {
				out = append(out, f.Index(i).String())
			}
		}
		return out
	}
	return nil
}

// normalizeIntegrityHash converts persisted integrity strings (SRI
// "sha512-<base64>", "sha256:<hex>", or bare hex) into a named-algorithm
// digest. Unrecognizable values are dropped rather than mislabeled.
func normalizeIntegrityHash(raw string) (cdxHash, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return cdxHash{}, false
	}
	algOf := func(prefix string) (string, bool) {
		switch strings.ToLower(prefix) {
		case "sha1", "sha-1":
			return "SHA-1", true
		case "sha256", "sha-256":
			return "SHA-256", true
		case "sha384", "sha-384":
			return "SHA-384", true
		case "sha512", "sha-512":
			return "SHA-512", true
		case "md5":
			return "MD5", true
		}
		return "", false
	}
	if prefix, rest, ok := strings.Cut(s, ":"); ok {
		if alg, yes := algOf(prefix); yes {
			if _, err := hex.DecodeString(rest); err == nil && rest != "" {
				return cdxHash{Alg: alg, Content: strings.ToLower(rest)}, true
			}
			return cdxHash{}, false
		}
	}
	if prefix, rest, ok := strings.Cut(s, "-"); ok {
		if alg, yes := algOf(prefix); yes {
			if decoded, err := base64.StdEncoding.DecodeString(rest); err == nil && len(decoded) > 0 {
				return cdxHash{Alg: alg, Content: hex.EncodeToString(decoded)}, true
			}
			if _, err := hex.DecodeString(rest); err == nil && rest != "" {
				return cdxHash{Alg: alg, Content: strings.ToLower(rest)}, true
			}
			return cdxHash{}, false
		}
	}
	// Bare hex digest: algorithm implied by length.
	if _, err := hex.DecodeString(s); err == nil {
		switch len(s) {
		case 32:
			return cdxHash{Alg: "MD5", Content: strings.ToLower(s)}, true
		case 40:
			return cdxHash{Alg: "SHA-1", Content: strings.ToLower(s)}, true
		case 64:
			return cdxHash{Alg: "SHA-256", Content: strings.ToLower(s)}, true
		case 96:
			return cdxHash{Alg: "SHA-384", Content: strings.ToLower(s)}, true
		case 128:
			return cdxHash{Alg: "SHA-512", Content: strings.ToLower(s)}, true
		}
	}
	return cdxHash{}, false
}

func cdxLicensesFor(licenses []string) []cdxLicense {
	if len(licenses) == 0 {
		return nil
	}
	out := make([]cdxLicense, 0, len(licenses))
	for _, lic := range licenses {
		if strings.ContainsAny(lic, " \t()") || strings.Contains(lic, " AND ") || strings.Contains(lic, " OR ") {
			out = append(out, cdxLicense{Expression: lic})
			continue
		}
		if strings.ContainsAny(lic, " \t") {
			out = append(out, cdxLicense{License: &cdxLicenseID{Name: lic}})
			continue
		}
		out = append(out, cdxLicense{License: &cdxLicenseID{ID: lic}})
	}
	return out
}

func sorted(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
