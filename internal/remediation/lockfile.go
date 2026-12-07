package remediation

import (
	"path"
	"strings"

	"golang.org/x/mod/semver"
)

// LockfileGate reports the lockfile that a manifest-only bump of a dependency
// found at sourcePath would leave stale, and the command that regenerates it.
// HEXU cannot run package managers in the control plane, so a pull request
// that edits only the manifest either fails frozen installs (npm ci, pnpm,
// yarn --immutable, go build -mod=readonly, cargo --locked) or keeps the
// vulnerable version installed.
func LockfileGate(sourcePath string) (lockfile, regenerate string, stale bool) {
	clean := path.Clean(strings.TrimPrefix(strings.TrimSpace(sourcePath), "/"))
	if clean == "" || clean == "." {
		return "", "", false
	}
	dir := path.Dir(clean)
	sibling := func(name string) string {
		if dir == "." {
			return name
		}
		return dir + "/" + name
	}
	switch strings.ToLower(path.Base(clean)) {
	case "package-lock.json", "npm-shrinkwrap.json":
		return clean, "npm install", true
	case "pnpm-lock.yaml":
		return clean, "pnpm install", true
	case "yarn.lock":
		return clean, "yarn install", true
	case "bun.lock", "bun.lockb":
		return clean, "bun install", true
	case "go.mod", "go.sum", "go.work.sum":
		return sibling("go.sum"), "go get <module>@<version> && go mod tidy", true
	case "cargo.lock":
		return clean, "cargo update -p <crate> --precise <version>", true
	case "poetry.lock":
		return clean, "poetry lock", true
	case "uv.lock":
		return clean, "uv lock", true
	case "pdm.lock":
		return clean, "pdm lock", true
	case "pipfile.lock":
		return clean, "pipenv lock", true
	case "gradle.lockfile":
		return clean, "gradle dependencies --write-locks", true
	}
	return "", "", false
}

// IsGoModuleSource reports whether sourcePath is a Go module manifest or
// checksum file, where go.sum may already hold the target's hashes.
func IsGoModuleSource(sourcePath string) bool {
	switch strings.ToLower(path.Base(strings.TrimSpace(sourcePath))) {
	case "go.mod", "go.sum", "go.work.sum":
		return true
	}
	return false
}

// GoSumHasVersion reports whether goSum already records both checksums that a
// go.mod bump of module to version needs: the module zip and its go.mod.
func GoSumHasVersion(goSum, module, version string) bool {
	module = strings.TrimSpace(module)
	version = strings.TrimSpace(version)
	if module == "" || version == "" {
		return false
	}
	if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	var hasZip, hasMod bool
	for _, line := range strings.Split(goSum, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != module || !strings.HasPrefix(fields[2], "h1:") {
			continue
		}
		switch fields[1] {
		case version:
			hasZip = true
		case version + "/go.mod":
			hasMod = true
		}
	}
	return hasZip && hasMod
}

// PURLWithVersion returns purl with its version replaced by version, keeping
// qualifiers and subpath. Go module versions keep their "v" prefix.
func PURLWithVersion(purl, version string) string {
	base, suffix := purl, ""
	if i := strings.IndexAny(base, "?#"); i >= 0 {
		base, suffix = base[:i], base[i:]
	}
	at := strings.LastIndex(base, "@")
	if at < 0 || at < strings.LastIndex(base, "/") {
		return base + "@" + version + suffix
	}
	if strings.HasPrefix(base, "pkg:golang/") && strings.HasPrefix(base[at+1:], "v") && !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	return base[:at+1] + version + suffix
}

// InstalledMajor returns the semver major of version ("v1"), or "" when the
// version is not semver.
func InstalledMajor(version string) string {
	sem, ok := toSemver(version)
	if !ok {
		return ""
	}
	return semver.Major(sem)
}

// VersionGreater reports whether a is a strictly greater semver than b.
func VersionGreater(a, b string) bool {
	aSem, aOK := toSemver(a)
	bSem, bOK := toSemver(b)
	return aOK && bOK && semver.Compare(aSem, bSem) > 0
}
