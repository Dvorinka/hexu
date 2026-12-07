// Package remediation selects non-downgrading security fix versions and
// applies minimal, deterministic manifest patches across supported ecosystems.
package remediation

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/mod/semver"
)

func toSemver(v string) (string, bool) {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return "", false
	}
	if !strings.HasPrefix(trimmed, "v") && !strings.HasPrefix(trimmed, "V") {
		trimmed = "v" + trimmed
	} else if strings.HasPrefix(trimmed, "V") {
		trimmed = "v" + trimmed[1:]
	}
	if !semver.IsValid(trimmed) {
		return "", false
	}
	return trimmed, true
}

// SelectSafeFixedVersion chooses the safest upgrade version from fixedVersions
// strictly greater than current, preferring same-major bumps when available and
// never downgrading to an older major/minor patch branch.
func SelectSafeFixedVersion(current string, fixedVersions []string) string {
	type candidate struct {
		raw string
		sem string
		ok  bool
	}
	var cleaned []candidate
	seen := map[string]bool{}
	for _, fv := range fixedVersions {
		raw := strings.TrimSpace(fv)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		sem, ok := toSemver(raw)
		cleaned = append(cleaned, candidate{raw: raw, sem: sem, ok: ok})
	}
	if len(cleaned) == 0 {
		return ""
	}

	curSem, curOK := toSemver(current)
	var sameMajor, higherOther, validAll []candidate
	for _, c := range cleaned {
		if !c.ok {
			continue
		}
		validAll = append(validAll, c)
		if !curOK {
			continue
		}
		if semver.Compare(c.sem, curSem) > 0 {
			if semver.Major(c.sem) == semver.Major(curSem) {
				sameMajor = append(sameMajor, c)
			} else {
				higherOther = append(higherOther, c)
			}
		}
	}

	sortAsc := func(list []candidate) {
		sort.Slice(list, func(i, j int) bool {
			return semver.Compare(list[i].sem, list[j].sem) < 0
		})
	}
	pickSmallestPreferStable := func(list []candidate) string {
		if len(list) == 0 {
			return ""
		}
		var stable []candidate
		for _, c := range list {
			if semver.Prerelease(c.sem) == "" {
				stable = append(stable, c)
			}
		}
		pool := list
		if len(stable) > 0 {
			pool = stable
		}
		sortAsc(pool)
		return pool[0].raw
	}
	if len(sameMajor) > 0 {
		return pickSmallestPreferStable(sameMajor)
	}
	if len(higherOther) > 0 {
		return pickSmallestPreferStable(higherOther)
	}
	if len(validAll) > 0 {
		sortAsc(validAll)
		return validAll[len(validAll)-1].raw
	}
	return cleaned[0].raw
}

// SelectSafeFixedVersionForGroup chooses the minimum version that resolves all
// advisories in perFindingFixed while preserving the single-finding upgrade safety rules.
func SelectSafeFixedVersionForGroup(current string, perFindingFixed [][]string) string {
	var winners []string
	seen := map[string]bool{}
	for _, list := range perFindingFixed {
		best := strings.TrimSpace(SelectSafeFixedVersion(current, list))
		if best == "" || seen[best] {
			continue
		}
		seen[best] = true
		winners = append(winners, best)
	}
	if len(winners) == 0 {
		return ""
	}
	bestRaw := ""
	bestSem := ""
	bestOK := false
	for _, w := range winners {
		sem, ok := toSemver(w)
		if !bestOK {
			if ok || bestRaw == "" {
				bestRaw = w
				bestSem = sem
				bestOK = ok
			} else {
				bestRaw = w
			}
			continue
		}
		if ok && semver.Compare(sem, bestSem) > 0 {
			bestRaw = w
			bestSem = sem
		}
	}
	return bestRaw
}

// ResolvePatchCandidates returns ordered candidate repository manifest paths
// that control dependencies reported at sourcePath.
func ResolvePatchCandidates(ecosystem, sourcePath string) []string {
	clean := path.Clean(strings.TrimPrefix(strings.TrimSpace(sourcePath), "/"))
	if clean == "" || clean == "." {
		return nil
	}
	dir := path.Dir(clean)
	base := strings.ToLower(path.Base(clean))
	joinDir := func(name string) string {
		if dir == "." {
			return name
		}
		return dir + "/" + name
	}

	switch base {
	case "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb":
		return []string{joinDir("package.json")}
	case "cargo.lock":
		return []string{joinDir("Cargo.toml")}
	case "go.sum", "go.work.sum":
		return []string{joinDir("go.mod")}
	case "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock":
		return []string{joinDir("pyproject.toml"), joinDir("requirements.txt")}
	case "gradle.lockfile":
		return []string{joinDir("gradle/libs.versions.toml"), joinDir("libs.versions.toml"), joinDir("build.gradle.kts"), joinDir("build.gradle")}
	default:
		return []string{clean}
	}
}

// ResolvePatchTarget returns the primary repository manifest path for sourcePath.
func ResolvePatchTarget(ecosystem, sourcePath string) string {
	cands := ResolvePatchCandidates(ecosystem, sourcePath)
	if len(cands) == 0 {
		return ""
	}
	return cands[0]
}

// PatchManifest applies a deterministic, minimal dependency version bump in content.
func PatchManifest(filePath, content, packageName, currentVersion, targetVersion, lockfileHint string) (string, bool, string, error) {
	pkg := strings.TrimSpace(packageName)
	target := strings.TrimSpace(targetVersion)
	if pkg == "" || target == "" {
		return content, false, "package name and target version are required", nil
	}
	base := strings.ToLower(path.Base(strings.TrimSpace(filePath)))
	switch {
	case base == "go.mod":
		return patchGoMod(content, pkg, currentVersion, target)
	case base == "package.json":
		return patchPackageJSON(content, pkg, currentVersion, target, lockfileHint)
	case base == "cargo.toml":
		return patchCargoTOML(content, pkg, currentVersion, target)
	case base == "requirements.txt" || base == "requirements.in" || (strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")):
		return patchRequirementsTxt(content, pkg, target)
	case base == "pyproject.toml":
		return patchPyProjectTOML(content, pkg, target)
	case base == "pom.xml":
		return patchPomXML(content, pkg, target)
	case base == "libs.versions.toml":
		return patchGradleCatalog(content, pkg, target)
	case base == "build.gradle" || base == "build.gradle.kts":
		return patchGradleBuild(content, pkg, target)
	default:
		return content, false, fmt.Sprintf("automated manifest patching does not support %s yet", base), nil
	}
}

func patchGoMod(content, pkg, currentVersion, target string) (string, bool, string, error) {
	targetV := target
	if !strings.HasPrefix(targetV, "v") {
		targetV = "v" + targetV
	}
	lines := strings.Split(content, "\n")
	changed := false
	matched := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		commentIdx := strings.Index(line, "//")
		codePart := line
		commentPart := ""
		if commentIdx >= 0 {
			codePart = line[:commentIdx]
			commentPart = line[commentIdx:]
		}
		fields := strings.Fields(codePart)
		modIdx := -1
		if len(fields) >= 2 && strings.Trim(fields[0], `"`) == pkg {
			modIdx = 0
		} else if len(fields) >= 3 && fields[0] == "require" && strings.Trim(fields[1], `"`) == pkg {
			modIdx = 1
		}
		if modIdx < 0 {
			continue
		}
		matched = true
		existingVer := fields[modIdx+1]
		if existingVer == targetV {
			continue
		}
		if eSem, eOK := toSemver(existingVer); eOK {
			if tSem, tOK := toSemver(targetV); tOK && semver.Compare(eSem, tSem) >= 0 {
				continue
			}
		}
		verPos := strings.Index(codePart, existingVer)
		if verPos < 0 {
			continue
		}
		lines[i] = codePart[:verPos] + targetV + codePart[verPos+len(existingVer):] + commentPart
		changed = true
	}
	if !matched {
		return content, false, fmt.Sprintf("module %s was not found as a require line in go.mod (direct or indirect); run `go get %s@%s`", pkg, pkg, targetV), nil
	}
	if !changed {
		return content, false, fmt.Sprintf("go.mod already satisfies %s@%s", pkg, targetV), nil
	}
	return strings.Join(lines, "\n"), true, fmt.Sprintf("updated %s -> %s in go.mod", pkg, targetV), nil
}

func patchPackageJSON(content, pkg, currentVersion, target, lockfileHint string) (string, bool, string, error) {
	var parsed map[string]any
	if err := json.Unmarshal([]byte(content), &parsed); err != nil {
		return content, false, "", fmt.Errorf("parse package.json: %w", err)
	}
	cleanTarget := strings.TrimPrefix(target, "v")

	sections := []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}
	for _, secName := range sections {
		sec, ok := parsed[secName].(map[string]any)
		if !ok {
			continue
		}
		rawReq, exists := sec[pkg]
		if !exists {
			continue
		}
		curReq, ok := rawReq.(string)
		if !ok {
			continue
		}
		nextReq := formatNPMRequirement(curReq, cleanTarget)
		if nextReq == curReq {
			return content, false, fmt.Sprintf("%s already satisfies %s in %s", pkg, nextReq, secName), nil
		}
		re := regexp.MustCompile(`("` + regexp.QuoteMeta(pkg) + `"\s*:\s*")` + regexp.QuoteMeta(curReq) + `(")`)
		loc := re.FindStringSubmatchIndex(content)
		if loc == nil {
			return content, false, fmt.Sprintf("could not cleanly rewrite %s in %s", pkg, secName), nil
		}
		updated := content[:loc[3]] + nextReq + content[loc[4]:]
		if updated == content || !json.Valid([]byte(updated)) {
			return content, false, fmt.Sprintf("could not cleanly rewrite %s in %s", pkg, secName), nil
		}
		return updated, true, fmt.Sprintf("updated %s %q -> %q in %s", pkg, curReq, nextReq, secName), nil
	}

	// Transitive dependency absent from direct dependencies -> add override/resolution.
	hint := strings.ToLower(strings.TrimSpace(lockfileHint))
	overrideKey := "overrides"
	if strings.HasSuffix(hint, "yarn.lock") {
		overrideKey = "resolutions"
	}

	indent := detectJSONIndent(content)
	if strings.HasSuffix(hint, "pnpm-lock.yaml") {
		pnpmLoc := regexp.MustCompile(`"pnpm"\s*:\s*\{`).FindStringIndex(content)
		if pnpmObj, hasPNPM := parsed["pnpm"].(map[string]any); hasPNPM && pnpmLoc != nil {
			if ovObj, hasOv := pnpmObj["overrides"].(map[string]any); hasOv {
				return upsertNestedJSONPropertyFrom(content, pnpmLoc[0], "overrides", ovObj, pkg, cleanTarget, "pnpm.overrides")
			}
			entry := fmt.Sprintf("\n%s%s\"overrides\": {\n%s%s%s\"%s\": \"%s\"\n%s%s}",
				indent, indent, indent, indent, indent, pkg, cleanTarget, indent, indent)
			if len(pnpmObj) > 0 {
				entry += ","
			}
			updated := content[:pnpmLoc[1]] + entry + content[pnpmLoc[1]:]
			if !json.Valid([]byte(updated)) {
				return content, false, "failed to produce valid JSON adding pnpm.overrides", nil
			}
			return updated, true, fmt.Sprintf("added pnpm.overrides pin %s@%s (from %s)", pkg, cleanTarget, currentVersion), nil
		}
		trailingNewline := strings.HasSuffix(content, "\n")
		trimmed := strings.TrimRight(content, " \t\r\n")
		if !strings.HasSuffix(trimmed, "}") {
			return content, false, "package.json does not end with '}'", nil
		}
		body := strings.TrimRight(trimmed[:len(trimmed)-1], " \t\r\n")
		comma := ","
		if strings.HasSuffix(body, "{") {
			comma = ""
		}
		updated := fmt.Sprintf("%s%s\n%s\"pnpm\": {\n%s%s\"overrides\": {\n%s%s%s\"%s\": \"%s\"\n%s%s}\n%s}\n}",
			body, comma, indent, indent, indent, indent, indent, indent, pkg, cleanTarget, indent, indent, indent)
		if trailingNewline {
			updated += "\n"
		}
		if !json.Valid([]byte(updated)) {
			return content, false, "failed to produce valid JSON adding pnpm.overrides", nil
		}
		return updated, true, fmt.Sprintf("added pnpm.overrides pin %s@%s (from %s)", pkg, cleanTarget, currentVersion), nil
	}
	if existingObj, ok := parsed[overrideKey].(map[string]any); ok {
		return upsertNestedJSONPropertyFrom(content, 0, overrideKey, existingObj, pkg, cleanTarget, overrideKey)
	}

	trailingNewline := strings.HasSuffix(content, "\n")
	trimmed := strings.TrimRight(content, " \t\r\n")
	if !strings.HasSuffix(trimmed, "}") {
		return content, false, "package.json does not end with '}'", nil
	}
	body := strings.TrimRight(trimmed[:len(trimmed)-1], " \t\r\n")
	if strings.HasSuffix(body, "{") {
		updated := fmt.Sprintf("%s\n%s\"%s\": {\n%s%s\"%s\": \"%s\"\n%s}\n}",
			body, indent, overrideKey, indent, indent, pkg, cleanTarget, indent)
		if trailingNewline {
			updated += "\n"
		}
		if !json.Valid([]byte(updated)) {
			return content, false, "failed to produce valid JSON adding " + overrideKey, nil
		}
		return updated, true, fmt.Sprintf("added %s entry %s@%s", overrideKey, pkg, cleanTarget), nil
	}
	updated := fmt.Sprintf("%s,\n%s\"%s\": {\n%s%s\"%s\": \"%s\"\n%s}\n}",
		body, indent, overrideKey, indent, indent, pkg, cleanTarget, indent)
	if trailingNewline {
		updated += "\n"
	}
	if !json.Valid([]byte(updated)) {
		return content, false, "failed to produce valid JSON adding " + overrideKey, nil
	}
	return updated, true, fmt.Sprintf("added transitive %s pin %s@%s (from %s)", overrideKey, pkg, cleanTarget, currentVersion), nil
}

func upsertNestedJSONPropertyFrom(content string, searchStart int, sectionKey string, existing map[string]any, pkg, target, label string) (string, bool, string, error) {
	if searchStart < 0 || searchStart > len(content) {
		searchStart = 0
	}
	tail := content[searchStart:]
	if curVal, exists := existing[pkg]; exists {
		if curStr, ok := curVal.(string); ok {
			if curStr == target {
				return content, false, fmt.Sprintf("%s already pins %s@%s", label, pkg, target), nil
			}
			secIdx := strings.Index(tail, `"`+sectionKey+`"`)
			if secIdx >= 0 {
				re := regexp.MustCompile(`("` + regexp.QuoteMeta(pkg) + `"\s*:\s*")` + regexp.QuoteMeta(curStr) + `(")`)
				secTail := tail[secIdx:]
				m := re.FindStringSubmatchIndex(secTail)
				if m != nil {
					replaced := secTail[:m[3]] + target + secTail[m[4]:]
					updated := content[:searchStart+secIdx] + replaced
					if json.Valid([]byte(updated)) {
						return updated, true, fmt.Sprintf("updated %s pin %s -> %s", label, pkg, target), nil
					}
				}
			}
		}
		return content, false, fmt.Sprintf("%s[%q] has non-string override", label, pkg), nil
	}
	secRe := regexp.MustCompile(`"` + regexp.QuoteMeta(sectionKey) + `"\s*:\s*\{`)
	loc := secRe.FindStringIndex(tail)
	if loc == nil {
		return content, false, "could not locate JSON object " + sectionKey, nil
	}
	indent := detectJSONIndent(content)
	baseIndent := indent
	if searchStart > 0 && label == "pnpm.overrides" {
		baseIndent = indent + indent
	}
	entryLine := fmt.Sprintf("\n%s%s\"%s\": \"%s\"", baseIndent, indent, pkg, target)
	if len(existing) > 0 {
		entryLine += ","
	}
	pos := searchStart + loc[1]
	updated := content[:pos] + entryLine + content[pos:]
	if !json.Valid([]byte(updated)) {
		return content, false, "failed to produce valid JSON updating " + sectionKey, nil
	}
	return updated, true, fmt.Sprintf("added %s pin %s@%s", label, pkg, target), nil
}

func detectJSONIndent(content string) string {
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "\t") {
			return "\t"
		}
		if strings.HasPrefix(line, "    ") {
			return "    "
		}
		if strings.HasPrefix(line, "  ") {
			return "  "
		}
	}
	return "  "
}

func formatNPMRequirement(cur, cleanTarget string) string {
	trimmed := strings.TrimSpace(cur)
	for _, prefix := range []string{">=", "<=", "^", "~", "="} {
		if strings.HasPrefix(trimmed, prefix) {
			return prefix + cleanTarget
		}
	}
	return cleanTarget
}

func patchCargoTOML(content, pkg, currentVersion, target string) (string, bool, string, error) {
	lines := strings.Split(content, "\n")
	section := ""
	inDepSection := false
	matched := false
	changed := false

	simpleRe := regexp.MustCompile(`^(\s*` + regexp.QuoteMeta(pkg) + `\s*=\s*")([^"]+)(".*)$`)
	inlineVerRe := regexp.MustCompile(`^(\s*` + regexp.QuoteMeta(pkg) + `\s*=\s*\{[^}]*\bversion\s*=\s*")([^"]+)(".*)$`)

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.Trim(trimmed, "[] "))
			inDepSection = section == "dependencies" || section == "dev-dependencies" || section == "build-dependencies" || section == "workspace.dependencies"
			continue
		}
		if !inDepSection || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := simpleRe.FindStringSubmatch(line); len(m) == 4 {
			matched = true
			if m[2] != target {
				lines[i] = m[1] + target + m[3]
				changed = true
			}
			continue
		}
		if m := inlineVerRe.FindStringSubmatch(line); len(m) == 4 {
			matched = true
			if m[2] != target {
				lines[i] = m[1] + target + m[3]
				changed = true
			}
		}
	}
	if !matched {
		return content, false, fmt.Sprintf("transitive Cargo crate %s@%s is not declared directly in Cargo.toml; run `cargo update -p %s --precise %s`", pkg, currentVersion, pkg, target), nil
	}
	if !changed {
		return content, false, fmt.Sprintf("Cargo.toml already pins %s at %s", pkg, target), nil
	}
	return strings.Join(lines, "\n"), true, fmt.Sprintf("updated %s -> %s in Cargo.toml", pkg, target), nil
}

func normalizePyName(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(strings.TrimSpace(name)))
}

var reqLinePattern = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]+\])?\s*(==|>=|~=)\s*([^\s;#]+)(.*)$`)

func patchRequirementsTxt(content, pkg, target string) (string, bool, string, error) {
	want := normalizePyName(pkg)
	lines := strings.Split(content, "\n")
	matched := false
	changed := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "-") {
			continue
		}
		m := reqLinePattern.FindStringSubmatch(trimmed)
		if len(m) != 6 || normalizePyName(m[1]) != want {
			continue
		}
		matched = true
		if m[4] == target {
			continue
		}
		op := m[3]
		lines[i] = m[1] + m[2] + op + target + m[5]
		changed = true
	}
	if !matched {
		return content, false, fmt.Sprintf("package %s was not pinned directly in requirements file", pkg), nil
	}
	if !changed {
		return content, false, fmt.Sprintf("requirements file already pins %s at %s", pkg, target), nil
	}
	return strings.Join(lines, "\n"), true, fmt.Sprintf("updated %s -> %s", pkg, target), nil
}

var (
	pep621QuotedReqPattern = regexp.MustCompile(`(["'])([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]+\])?\s*(==|>=|~=)\s*([^\s;"']+)(.*?)(["'])`)
	poetrySimpleDepPattern = regexp.MustCompile(`^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\s*=\s*")([^"]+)(".*)$`)
	poetryInlineDepPattern = regexp.MustCompile(`^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\s*=\s*\{[^}]*\bversion\s*=\s*")([^"]+)(".*)$`)
)

func patchPyProjectTOML(content, pkg, target string) (string, bool, string, error) {
	want := normalizePyName(pkg)
	lines := strings.Split(content, "\n")
	section := ""
	inPEP621Array := false
	matched := false
	changed := false

	cleanTarget := strings.TrimPrefix(strings.TrimSpace(target), "v")
	tSem, tOK := toSemver(cleanTarget)

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inPEP621Array && strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.Trim(trimmed, "[] "))
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		isPEP621Section := section == "project" || strings.HasPrefix(section, "project.optional-dependencies")
		if isPEP621Section {
			if !inPEP621Array && (section == "project" && strings.HasPrefix(trimmed, "dependencies") || strings.HasPrefix(section, "project.optional-dependencies")) && strings.Contains(trimmed, "[") {
				inPEP621Array = true
			}
			if inPEP621Array {
				updatedLine := pep621QuotedReqPattern.ReplaceAllStringFunc(line, func(tok string) string {
					m := pep621QuotedReqPattern.FindStringSubmatch(tok)
					if len(m) != 8 || m[1] != m[7] || normalizePyName(m[2]) != want {
						return tok
					}
					matched = true
					curVer := m[5]
					if curVer == cleanTarget {
						return tok
					}
					if cSem, cOK := toSemver(curVer); cOK && tOK && semver.Compare(cSem, tSem) >= 0 {
						return tok
					}
					changed = true
					return m[1] + m[2] + m[3] + m[4] + cleanTarget + m[6] + m[7]
				})
				lines[i] = updatedLine
				// Exit array only when a closing bracket outside quotes ends the array.
				codePart := stripTOMLComment(trimmed)
				if closesTOMLArray(codePart) {
					inPEP621Array = false
				}
				continue
			}
		}

		isPoetryDepSection := section == "tool.poetry.dependencies" ||
			(strings.HasPrefix(section, "tool.poetry.group.") && strings.HasSuffix(section, ".dependencies")) ||
			section == "tool.poetry.dev-dependencies"
		if !isPoetryDepSection {
			continue
		}
		if m := poetrySimpleDepPattern.FindStringSubmatch(line); len(m) == 6 && normalizePyName(m[2]) == want {
			matched = true
			nextReq := formatNPMRequirement(m[4], cleanTarget)
			if m[4] != nextReq {
				lines[i] = m[1] + m[2] + m[3] + nextReq + m[5]
				changed = true
			}
			continue
		}
		if m := poetryInlineDepPattern.FindStringSubmatch(line); len(m) == 6 && normalizePyName(m[2]) == want {
			matched = true
			nextReq := formatNPMRequirement(m[4], cleanTarget)
			if m[4] != nextReq {
				lines[i] = m[1] + m[2] + m[3] + nextReq + m[5]
				changed = true
			}
		}
	}

	if !matched {
		return content, false, fmt.Sprintf("package %s was not pinned directly in pyproject.toml", pkg), nil
	}
	if !changed {
		return content, false, fmt.Sprintf("pyproject.toml already satisfies %s@%s", pkg, cleanTarget), nil
	}
	return strings.Join(lines, "\n"), true, fmt.Sprintf("updated %s -> %s in pyproject.toml", pkg, cleanTarget), nil
}

func stripTOMLComment(line string) string {
	var quote rune
	escaped := false
	for i, r := range line {
		if escaped {
			escaped = false
			continue
		}
		if quote == '"' && r == '\\' {
			escaped = true
			continue
		}
		if r == '"' || r == '\'' {
			switch quote {
			case 0:
				quote = r
			case r:
				quote = 0
			}
			continue
		}
		if quote == 0 && r == '#' {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func closesTOMLArray(code string) bool {
	var quote rune
	escaped := false
	lastBracket := rune(0)
	for _, r := range code {
		if escaped {
			escaped = false
			continue
		}
		if quote == '"' && r == '\\' {
			escaped = true
			continue
		}
		if r == '"' || r == '\'' {
			switch quote {
			case 0:
				quote = r
			case r:
				quote = 0
			}
			continue
		}
		if quote == 0 && (r == '[' || r == ']') {
			lastBracket = r
		}
	}
	return lastBracket == ']'
}

var (
	pomDepBlockRe   = regexp.MustCompile(`(?s)<dependency\b[^>]*>.*?</dependency>`)
	pomExclusionsRe = regexp.MustCompile(`(?s)<exclusions\b[^>]*>.*?</exclusions>`)
	pomGroupIDRe    = regexp.MustCompile(`<groupId>\s*([^<\s]+)\s*</groupId>`)
	pomArtifactIDRe = regexp.MustCompile(`<artifactId>\s*([^<\s]+)\s*</artifactId>`)
	pomVersionRe    = regexp.MustCompile(`(<version>\s*)([^<\s]+)(\s*</version>)`)
	pomPropBlockRe  = regexp.MustCompile(`(?s)<properties\b[^>]*>.*?</properties>`)
)

func patchPomXML(content, pkg, target string) (string, bool, string, error) {
	coord := strings.ReplaceAll(strings.TrimSpace(pkg), "/", ":")
	groupID, artifactID, hasSep := strings.Cut(coord, ":")
	groupID = strings.TrimSpace(groupID)
	artifactID = strings.TrimSpace(artifactID)
	if !hasSep || groupID == "" || artifactID == "" {
		return content, false, fmt.Sprintf("Maven package %q must use groupId:artifactId or groupId/artifactId", pkg), nil
	}

	cleanTarget := strings.TrimSpace(target)
	matched := false
	changed := false
	propRefs := map[string]bool{}

	blocks := pomDepBlockRe.FindAllStringIndex(content, -1)
	if len(blocks) > 0 {
		var out strings.Builder
		last := 0
		for _, loc := range blocks {
			out.WriteString(content[last:loc[0]])
			block := content[loc[0]:loc[1]]
			last = loc[1]

			ownXML := pomExclusionsRe.ReplaceAllString(block, "")
			gm := pomGroupIDRe.FindStringSubmatch(ownXML)
			am := pomArtifactIDRe.FindStringSubmatch(ownXML)
			if len(gm) != 2 || len(am) != 2 ||
				!strings.EqualFold(strings.TrimSpace(gm[1]), groupID) ||
				!strings.EqualFold(strings.TrimSpace(am[1]), artifactID) {
				out.WriteString(block)
				continue
			}

			matched = true
			vm := pomVersionRe.FindStringSubmatchIndex(ownXML)
			if vm == nil {
				out.WriteString(block)
				continue
			}
			verVal := strings.TrimSpace(ownXML[vm[4]:vm[5]])
			if strings.HasPrefix(verVal, "${") && strings.HasSuffix(verVal, "}") {
				propName := strings.TrimSpace(verVal[2 : len(verVal)-1])
				if propName != "" {
					propRefs[propName] = true
				}
				out.WriteString(block)
				continue
			}
			if verVal == cleanTarget {
				out.WriteString(block)
				continue
			}
			// Locate exact <version> in original block outside <exclusions>.
			exclLoc := pomExclusionsRe.FindStringIndex(block)
			origVM := pomVersionRe.FindStringSubmatchIndex(block)
			if origVM != nil && (exclLoc == nil || origVM[0] < exclLoc[0]) {
				block = block[:origVM[4]] + cleanTarget + block[origVM[5]:]
				changed = true
			}
			out.WriteString(block)
		}
		out.WriteString(content[last:])
		content = out.String()
	}

	if len(propRefs) > 0 {
		propLoc := pomPropBlockRe.FindStringIndex(content)
		if propLoc != nil {
			propSection := content[propLoc[0]:propLoc[1]]
			for propName := range propRefs {
				propTagRe := regexp.MustCompile(`(<` + regexp.QuoteMeta(propName) + `>\s*)([^<\s]+)(\s*</` + regexp.QuoteMeta(propName) + `>)`)
				pm := propTagRe.FindStringSubmatchIndex(propSection)
				if pm != nil {
					curProp := strings.TrimSpace(propSection[pm[4]:pm[5]])
					if curProp != cleanTarget {
						propSection = propSection[:pm[4]] + cleanTarget + propSection[pm[5]:]
						changed = true
					}
				}
			}
			content = content[:propLoc[0]] + propSection + content[propLoc[1]:]
		}
	}

	if !matched {
		return content, false, fmt.Sprintf("coordinate %s:%s was not found in pom.xml", groupID, artifactID), nil
	}
	if !changed {
		return content, false, fmt.Sprintf("pom.xml already targets %s:%s@%s", groupID, artifactID, cleanTarget), nil
	}
	return content, true, fmt.Sprintf("updated %s:%s -> %s in pom.xml", groupID, artifactID, cleanTarget), nil
}

func patchGradleCatalog(content, pkg, target string) (string, bool, string, error) {
	coord := strings.ReplaceAll(strings.TrimSpace(pkg), "/", ":")
	var doc struct {
		Versions  map[string]any `toml:"versions"`
		Libraries map[string]any `toml:"libraries"`
	}
	if err := toml.Unmarshal([]byte(content), &doc); err != nil {
		return content, false, "", fmt.Errorf("parse libs.versions.toml: %w", err)
	}

	versionRefs := map[string]bool{}
	inlineAliases := map[string]bool{}
	for alias, raw := range doc.Libraries {
		switch val := raw.(type) {
		case string:
			if strings.HasPrefix(strings.ToLower(val), strings.ToLower(coord+":")) {
				inlineAliases[alias] = true
			}
		case map[string]any:
			var libCoord string
			if mod, ok := val["module"].(string); ok {
				libCoord = strings.TrimSpace(mod)
			} else if g, ok := val["group"].(string); ok {
				if n, ok := val["name"].(string); ok {
					libCoord = strings.TrimSpace(g) + ":" + strings.TrimSpace(n)
				}
			}
			if !strings.EqualFold(libCoord, coord) {
				continue
			}
			if vm, ok := val["version"].(map[string]any); ok {
				if ref, ok := vm["ref"].(string); ok && strings.TrimSpace(ref) != "" {
					versionRefs[strings.TrimSpace(ref)] = true
					continue
				}
			}
			inlineAliases[alias] = true
		}
	}

	if len(versionRefs) == 0 && len(inlineAliases) == 0 {
		return content, false, fmt.Sprintf("coordinate %s was not found in libs.versions.toml", coord), nil
	}

	lines := strings.Split(content, "\n")
	section := ""
	changed := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.Trim(trimmed, "[] "))
			continue
		}
		if section == "versions" {
			for ref := range versionRefs {
				re := regexp.MustCompile(`^(\s*` + regexp.QuoteMeta(ref) + `\s*=\s*")([^"]+)(".*)$`)
				if m := re.FindStringSubmatch(line); len(m) == 4 && m[2] != target {
					lines[i] = m[1] + target + m[3]
					changed = true
				}
			}
		} else if section == "libraries" {
			for alias := range inlineAliases {
				shorthandRe := regexp.MustCompile(`^(\s*` + regexp.QuoteMeta(alias) + `\s*=\s*"` + regexp.QuoteMeta(coord) + `:)([^"]+)(".*)$`)
				if m := shorthandRe.FindStringSubmatch(line); len(m) == 4 && m[2] != target {
					lines[i] = m[1] + target + m[3]
					changed = true
					continue
				}
				inlineRe := regexp.MustCompile(`^(\s*` + regexp.QuoteMeta(alias) + `\s*=\s*\{[^}]*\bversion\s*=\s*")([^"]+)(".*)$`)
				if m := inlineRe.FindStringSubmatch(line); len(m) == 4 && m[2] != target {
					lines[i] = m[1] + target + m[3]
					changed = true
				}
			}
		}
	}
	if !changed {
		return content, false, fmt.Sprintf("libs.versions.toml already targets %s@%s", coord, target), nil
	}
	return strings.Join(lines, "\n"), true, fmt.Sprintf("updated %s -> %s in libs.versions.toml", coord, target), nil
}

func patchGradleBuild(content, pkg, target string) (string, bool, string, error) {
	coord := strings.ReplaceAll(strings.TrimSpace(pkg), "/", ":")
	re := regexp.MustCompile(`(["']` + regexp.QuoteMeta(coord) + `:)([^"'\s)]+)(["'])`)
	updated := re.ReplaceAllStringFunc(content, func(m string) string {
		parts := re.FindStringSubmatch(m)
		if len(parts) != 4 {
			return m
		}
		if strings.Contains(parts[2], "$") || parts[2] == target {
			return m
		}
		return parts[1] + target + parts[3]
	})
	if updated == content {
		return content, false, fmt.Sprintf("coordinate %s was not modified in Gradle build script", coord), nil
	}
	return updated, true, fmt.Sprintf("updated %s -> %s in Gradle build script", coord, target), nil
}
