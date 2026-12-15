package deps

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

// parseNuGetLockJSON parses packages.lock.json restore graphs.
func parseNuGetLockJSON(content []byte) (Result, error) {
	var lock struct {
		Version      int `json:"version"`
		Dependencies map[string]map[string]struct {
			Type            string `json:"type"`
			ResolvedVersion string `json:"resolvedVersion"`
			ContentHash     string `json:"contentHash"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(content, &lock); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse packages.lock.json: %w", err)
	}
	result := Result{Supported: true}
	if len(lock.Dependencies) == 0 {
		return result, fmt.Errorf("packages.lock.json contains no dependency frameworks")
	}
	frameworks := make([]string, 0, len(lock.Dependencies))
	for fw := range lock.Dependencies {
		frameworks = append(frameworks, fw)
	}
	sort.Strings(frameworks)
	seen := map[string]bool{}
	for _, fw := range frameworks {
		names := make([]string, 0, len(lock.Dependencies[fw]))
		for n := range lock.Dependencies[fw] {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			entry := lock.Dependencies[fw][name]
			version := strings.TrimSpace(entry.ResolvedVersion)
			if name == "" || version == "" {
				addWarning(&result.Warnings, "skipped packages.lock.json entry without a pinned resolved version")
				continue
			}
			key := strings.ToLower(name) + "@" + version
			if seen[key] {
				continue
			}
			seen[key] = true
			ev := stringMap("format", "nuget-packages-lock", "framework", fw)
			if t := strings.TrimSpace(entry.Type); t != "" {
				ev["type"] = t
			}
			result.Dependencies = append(result.Dependencies, ParsedDependency{
				Ecosystem:       packageurl.TypeNuget,
				Name:            name,
				Version:         version,
				ResolvedVersion: version,
				Relationship:    RelationshipUnknown,
				Scope:           ScopeRuntime,
				Integrity:       strings.TrimSpace(entry.ContentHash),
				Locator:         name + "@" + version,
				Evidence:        ev,
			})
		}
	}
	return result, nil
}

type nugetXMLElement struct {
	name    string
	attrs   map[string]string
	version string // child <Version> text, when present
}

// parseNuGetXML handles *.csproj, Directory.Packages.props, packages.config
// and .nuspec PackageReference/PackageVersion/package elements with a single
// streaming XML walk.
func parseNuGetXML(content []byte, format string) (Result, error) {
	dec := xml.NewDecoder(bytes.NewReader(content))
	result := Result{Supported: true}
	var pending *nugetXMLElement
	var sawRoot bool
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{Supported: true}, fmt.Errorf("parse %s: %w", format, err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			sawRoot = true
			local := el.Name.Local
			if pending != nil && strings.EqualFold(local, "Version") {
				var v string
				if err := dec.DecodeElement(&v, &el); err != nil {
					return Result{Supported: true}, fmt.Errorf("parse %s version: %w", format, err)
				}
				pending.version = strings.TrimSpace(v)
				continue
			}
			if isNuGetPackageElement(local) {
				attrs := map[string]string{}
				for _, a := range el.Attr {
					attrs[strings.ToLower(a.Name.Local)] = strings.TrimSpace(a.Value)
				}
				pending = &nugetXMLElement{name: local, attrs: attrs}
			}
		case xml.EndElement:
			if pending != nil && strings.EqualFold(el.Name.Local, pending.name) {
				appendNuGetElement(&result, pending, format)
				pending = nil
			}
		}
	}
	if !sawRoot {
		return Result{Supported: true}, fmt.Errorf("%s contains no XML root element", format)
	}
	return result, nil
}

func isNuGetPackageElement(local string) bool {
	switch strings.ToLower(local) {
	case "packagereference", "packageversion", "package", "packagedependency":
		return true
	default:
		return false
	}
}

func appendNuGetElement(result *Result, el *nugetXMLElement, format string) {
	name := firstNonEmpty(el.attrs["include"], el.attrs["update"], el.attrs["id"])
	if name == "" {
		addWarning(&result.Warnings, "skipped %s package element without Include/Update/id identity", format)
		return
	}
	version := firstNonEmpty(el.attrs["version"], el.attrs["versionoverride"], el.version)
	if strings.Contains(version, "$(") || strings.Contains(version, "${") {
		addWarning(&result.Warnings, "skipped NuGet package %s with dynamic version %q that cannot be resolved statically", name, version)
		return
	}
	locator := name
	if version != "" {
		locator = name + "@" + version
	}
	// Keep locators unique within the file when the same package is
	// declared more than once (for example per-target-framework).
	count := 0
	for _, dep := range result.Dependencies {
		if dep.Locator == locator || strings.HasPrefix(dep.Locator, locator+"#") {
			count++
		}
	}
	if count > 0 {
		locator = fmt.Sprintf("%s#%d", locator, count)
	}
	ev := stringMap("format", format)
	if id := el.attrs["id"]; id != "" && !strings.EqualFold(id, name) {
		ev["include"] = name
	}
	scope := ScopeRuntime
	if strings.EqualFold(el.attrs["includeassets"], "none") || strings.Contains(strings.ToLower(el.attrs["privateassets"]), "all") {
		scope = ScopeDevelopment
	}
	result.Dependencies = append(result.Dependencies, ParsedDependency{
		Ecosystem:       packageurl.TypeNuget,
		Name:            name,
		Version:         version,
		ResolvedVersion: version,
		Relationship:    RelationshipDirect,
		Scope:           scope,
		Requirement:     version,
		Locator:         locator,
		Depth:           intPointer(0),
		Evidence:        ev,
	})
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
