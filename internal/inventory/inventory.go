// Package inventory classifies dependency files and normalizes repository tree metadata.
package inventory

import (
	"fmt"
	"path"
	"strings"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/store"
)

// Classification describes whether a path is a dependency manifest, lockfile,
// both, or a security-relevant configuration file. Ecosystem uses the package
// ecosystem name where one exists.
type Classification struct {
	Ecosystem string
	Manifest  bool
	Lockfile  bool
	Config    bool
}

// Kind collapses the classification into the persisted inventory vocabulary.
func (c Classification) Kind() string {
	switch {
	case c.Manifest && c.Lockfile:
		return "both"
	case c.Manifest:
		return "manifest"
	case c.Lockfile:
		return "lockfile"
	case c.Config:
		return "config"
	default:
		return "other"
	}
}

var exactClassifications = map[string]Classification{
	// JavaScript package managers share the npm package ecosystem.
	"package.json":        {Ecosystem: "npm", Manifest: true},
	"package-lock.json":   {Ecosystem: "npm", Lockfile: true},
	"npm-shrinkwrap.json": {Ecosystem: "npm", Lockfile: true},
	"pnpm-lock.yaml":      {Ecosystem: "npm", Lockfile: true},
	"yarn.lock":           {Ecosystem: "npm", Lockfile: true},
	"bun.lock":            {Ecosystem: "npm", Lockfile: true},
	"bun.lockb":           {Ecosystem: "npm", Lockfile: true},

	"go.mod":      {Ecosystem: "go", Manifest: true},
	"go.sum":      {Ecosystem: "go", Lockfile: true},
	"go.work":     {Ecosystem: "go", Manifest: true},
	"go.work.sum": {Ecosystem: "go", Lockfile: true},

	"cargo.toml": {Ecosystem: "cargo", Manifest: true},
	"cargo.lock": {Ecosystem: "cargo", Lockfile: true},

	"requirements.txt": {Ecosystem: "pypi", Manifest: true},
	"requirements.in":  {Ecosystem: "pypi", Manifest: true},
	"pipfile":          {Ecosystem: "pypi", Manifest: true},
	"pipfile.lock":     {Ecosystem: "pypi", Lockfile: true},
	"pyproject.toml":   {Ecosystem: "pypi", Manifest: true},
	"poetry.lock":      {Ecosystem: "pypi", Lockfile: true},
	"pdm.lock":         {Ecosystem: "pypi", Lockfile: true},
	"uv.lock":          {Ecosystem: "pypi", Lockfile: true},
	"setup.py":         {Ecosystem: "pypi", Manifest: true},
	"setup.cfg":        {Ecosystem: "pypi", Manifest: true},

	"pubspec.yaml": {Ecosystem: "pub", Manifest: true},
	"pubspec.lock": {Ecosystem: "pub", Lockfile: true},

	"pom.xml":            {Ecosystem: "maven", Manifest: true},
	"build.gradle":       {Ecosystem: "maven", Manifest: true},
	"build.gradle.kts":   {Ecosystem: "maven", Manifest: true},
	"build.sbt":          {Ecosystem: "maven", Manifest: true},
	"libs.versions.toml": {Ecosystem: "maven", Manifest: true},
	"gradle.lockfile":    {Ecosystem: "maven", Lockfile: true},

	"gemfile":      {Ecosystem: "rubygems", Manifest: true},
	"gemfile.lock": {Ecosystem: "rubygems", Lockfile: true},

	"composer.json": {Ecosystem: "composer", Manifest: true},
	"composer.lock": {Ecosystem: "composer", Lockfile: true},

	"packages.config":          {Ecosystem: "nuget", Manifest: true},
	"directory.packages.props": {Ecosystem: "nuget", Manifest: true},
	"paket.dependencies":       {Ecosystem: "nuget", Manifest: true},
	"paket.lock":               {Ecosystem: "nuget", Lockfile: true},
	"packages.lock.json":       {Ecosystem: "nuget", Lockfile: true},
	"project.json":             {Ecosystem: "nuget", Manifest: true},
}

// ClassifyPath classifies a repository path by its final filename. Directory
// names do not affect classification; dependency tools key off these filenames.
func ClassifyPath(filePath string) Classification {
	name := strings.ToLower(path.Base(filePath))
	if c, ok := exactClassifications[name]; ok {
		return c
	}
	if strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt") {
		return Classification{Ecosystem: "pypi", Manifest: true}
	}
	if strings.HasSuffix(name, ".gemspec") {
		return Classification{Ecosystem: "rubygems", Manifest: true}
	}
	if strings.HasSuffix(name, ".csproj") || strings.HasSuffix(name, ".fsproj") || strings.HasSuffix(name, ".vbproj") || strings.HasSuffix(name, ".nuspec") {
		return Classification{Ecosystem: "nuget", Manifest: true}
	}
	if name == "dockerfile" || strings.HasPrefix(name, "dockerfile.") {
		return Classification{Config: true}
	}
	return Classification{}
}

// NormalizeTreeEntries validates GitHub tree metadata and converts it to the
// persisted inventory shape. Only blobs receive blob SHAs or dependency-file
// classifications; trees and submodule commits remain metadata-only entries.
func NormalizeTreeEntries(entries []github.GitTreeEntry) ([]store.RepositoryFileEntry, error) {
	out := make([]store.RepositoryFileEntry, 0, len(entries))
	for i, entry := range entries {
		if err := ValidateRepositoryPath(entry.Path); err != nil {
			return nil, fmt.Errorf("tree entry %d: %w", i, err)
		}
		if entry.Type != "blob" && entry.Type != "tree" && entry.Type != "commit" {
			return nil, fmt.Errorf("tree entry %d path %q has unsupported type %q", i, entry.Path, entry.Type)
		}
		normalized := store.RepositoryFileEntry{
			Path:      entry.Path,
			EntryType: entry.Type,
			Mode:      entry.Mode,
			SizeBytes: entry.Size,
		}
		if entry.Type == "blob" {
			normalized.BlobSHA = entry.SHA
			classification := ClassifyPath(entry.Path)
			normalized.Ecosystem = classification.Ecosystem
			normalized.FileKind = classification.Kind()
		} else {
			normalized.FileKind = "other"
		}
		out = append(out, normalized)
	}
	return out, nil
}

// ValidateRepositoryPath rejects absolute, empty, NUL-bearing, and dot-segment repository paths.
func ValidateRepositoryPath(filePath string) error {
	if filePath == "" {
		return fmt.Errorf("repository path is empty")
	}
	if strings.ContainsRune(filePath, '\x00') {
		return fmt.Errorf("repository path %q contains NUL", filePath)
	}
	if strings.HasPrefix(filePath, "/") {
		return fmt.Errorf("repository path %q is absolute", filePath)
	}
	for _, segment := range strings.Split(filePath, "/") {
		if segment == "." || segment == ".." {
			return fmt.Errorf("repository path %q contains unsafe segment %q", filePath, segment)
		}
	}
	return nil
}
