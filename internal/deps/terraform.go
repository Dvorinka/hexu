package deps

import (
	"fmt"
	"regexp"
	"strings"
)

// EcosystemTerraform is the Package URL type for Terraform providers.
const EcosystemTerraform = "terraform"

var (
	terraformProviderRegex = regexp.MustCompile(`(?m)^\s*provider\s+"([^"]+)"\s*\{`)
	terraformVersionRegex  = regexp.MustCompile(`(?m)^\s*version\s*=\s*"([^"]+)"`)
)

// parseTerraformLock extracts provider versions from .terraform.lock.hcl.
// The lockfile is HCL; a narrow block scan is sufficient because providers
// are declared as top-level `provider "addr" { version = "..." }` blocks.
func parseTerraformLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	text := string(content)
	locs := terraformProviderRegex.FindAllStringSubmatchIndex(text, -1)
	if len(locs) == 0 {
		return result, fmt.Errorf(".terraform.lock.hcl contains no provider blocks")
	}
	seen := map[string]bool{}
	for i, loc := range locs {
		addr := text[loc[2]:loc[3]]
		end := len(text)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		block := text[loc[0]:end]
		vm := terraformVersionRegex.FindStringSubmatch(block)
		if vm == nil || strings.TrimSpace(vm[1]) == "" {
			addWarning(&result.Warnings, "skipped Terraform provider %q without a pinned version", addr)
			continue
		}
		version := strings.TrimSpace(vm[1])
		parts := strings.Split(strings.Trim(addr, "/"), "/")
		if len(parts) < 2 {
			addWarning(&result.Warnings, "skipped Terraform provider %q without registry/namespace/type identity", addr)
			continue
		}
		name := parts[len(parts)-1]
		namespace := strings.Join(parts[:len(parts)-1], "/")
		key := namespace + "/" + name + "@" + version
		if seen[key] {
			continue
		}
		seen[key] = true
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       EcosystemTerraform,
			Namespace:       namespace,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipDirect,
			Scope:           ScopeRuntime,
			Locator:         addr + "@" + version,
			Depth:           intPointer(0),
			Evidence:        stringMap("format", "terraform-lock", "provider", addr, "registry", parts[0]),
		})
	}
	return result, nil
}
