package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

func TestParseImportRoundTripsCycloneDXAndSPDX(t *testing.T) {
	packages := []store.ScanPackage{
		{
			Ecosystem:        "golang",
			Name:             "github.com/gin-gonic/gin",
			Version:          "v1.7.7",
			PURL:             "pkg:golang/github.com/gin-gonic/gin@v1.7.7",
			SourcePath:       "go.mod",
			SourceType:       "lockfile",
			DependencyGroups: []string{"runtime"},
		},
		{
			Ecosystem:        "golang",
			Name:             "github.com/gin-gonic/gin",
			Version:          "v1.7.7",
			PURL:             "pkg:golang/github.com/gin-gonic/gin@v1.7.7",
			SourcePath:       "go.sum",
			SourceType:       "lockfile",
			DependencyGroups: []string{},
		},
	}
	ev := store.ScanEvidence{
		ScanRunID:        uuid.New(),
		ScanRequestID:    uuid.New(),
		ProjectID:        uuid.New(),
		ScanType:         "sbom-analysis",
		Schema:           "hexu.scan.normalized.v1",
		NormalizedSHA256: strings.Repeat("a", 64),
		PackageCount:     len(packages),
		FinishedAt:       time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
	}
	req := store.ScanRequest{
		Engine: []byte(`{"name":"syft","version":"1.57.2"}`),
	}

	cdxBytes, err := CycloneDX(ev, req, packages)
	if err != nil {
		t.Fatalf("CycloneDX export: %v", err)
	}
	importedCDX, err := ParseImport(cdxBytes)
	if err != nil {
		t.Fatalf("ParseImport CycloneDX: %v", err)
	}
	if importedCDX.Format != "cyclonedx" || importedCDX.SpecVersion != "1.6" || importedCDX.EngineVersion != "cyclonedx-1.6" || len(importedCDX.Packages) != 2 {
		t.Fatalf("unexpected CycloneDX import: format=%s ver=%s pkgs=%+v", importedCDX.Format, importedCDX.SpecVersion, importedCDX.Packages)
	}

	spdxBytes, err := SPDX(ev, req, packages)
	if err != nil {
		t.Fatalf("SPDX export: %v", err)
	}
	importedSPDX, err := ParseImport(spdxBytes)
	if err != nil {
		t.Fatalf("ParseImport SPDX: %v", err)
	}
	if importedSPDX.Format != "spdx" || importedSPDX.EngineVersion != "spdx-2.3" || len(importedSPDX.Packages) != 2 {
		t.Fatalf("unexpected SPDX import: format=%s engine=%s pkgs=%+v", importedSPDX.Format, importedSPDX.EngineVersion, importedSPDX.Packages)
	}
	if importedSPDX.Packages[0].SourcePath != "go.mod" || importedSPDX.Packages[1].SourcePath != "go.sum" {
		t.Fatalf("SPDX source paths not preserved: %+v", importedSPDX.Packages)
	}

	// Verify RawSHA256 matches actual raw upload bytes.
	rawSum := sha256.Sum256(spdxBytes)
	if importedSPDX.RawSHA256 != hex.EncodeToString(rawSum[:]) {
		t.Fatalf("RawSHA256 mismatch: got %s, want %x", importedSPDX.RawSHA256, rawSum)
	}
}

func TestParseImportWarningsAndFailClosedRejections(t *testing.T) {
	partialCDX := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [
			{"type": "library", "name": "no-purl", "version": "1.0.0"},
			{"type": "file", "name": "go.mod"},
			{
				"type": "application",
				"name": "nested-app",
				"version": "1.0.0",
				"purl": "pkg:npm/%40acme/web@1.0.0",
				"components": [
					{"type": "library", "name": "child", "version": "2.1.0", "purl": "pkg:npm/child@2.1.0"}
				]
			}
		]
	}`)
	imported, err := ParseImport(partialCDX)
	if err != nil {
		t.Fatalf("ParseImport partialCDX: %v", err)
	}
	if len(imported.Packages) != 2 {
		t.Fatalf("expected 2 nested/root packages, got %d: %+v", len(imported.Packages), imported.Packages)
	}
	if len(imported.Warnings) != 1 {
		t.Fatalf("expected 1 warning for missing PURL (excluding file component), got %+v", imported.Warnings)
	}
	if imported.Packages[0].SourcePath != defaultImportSourcePath {
		t.Fatalf("fallback source_path = %q, want %q", imported.Packages[0].SourcePath, defaultImportSourcePath)
	}

	cases := []struct {
		name string
		raw  []byte
	}{
		{"empty", []byte{}},
		{"nul byte", []byte("{\"bomFormat\":\"CycloneDX\",\x00}")},
		{"trailing garbage", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}{}`)},
		{"unsupported cyclonedx version", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.2","components":[]}`)},
		{"unknown format", []byte(`{"foo":"bar"}`)},
		{"zero valid packages", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"x","version":"1.0"}]}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseImport(tc.raw); err == nil {
				t.Fatalf("expected failure for %s", tc.name)
			}
		})
	}
}
