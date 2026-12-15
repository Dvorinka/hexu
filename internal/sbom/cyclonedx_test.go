package sbom

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

func fixture() (store.ScanEvidence, store.ScanRequest, []store.ScanPackage) {
	evidence := store.ScanEvidence{
		ScanRunID: uuid.New(), ScanRequestID: uuid.New(), ProjectID: uuid.New(),
		ScanType: "dependency-vulnerabilities", Schema: "hexu.scan.normalized.v1",
		NormalizedSHA256: strings.Repeat("a", 64), PackageCount: 2, FinishedAt: time.Date(2026, 12, 4, 1, 2, 3, 0, time.UTC),
	}
	engine, _ := json.Marshal(map[string]string{"name": "osv-scanner", "version": "2.3.1"})
	request := store.ScanRequest{Engine: engine}
	packages := []store.ScanPackage{
		{Ecosystem: "npm", Name: "one", Version: "1.0.0", PURL: "pkg:npm/one@1.0.0", SourcePath: "a/package-lock.json", SourceType: "lockfile", DependencyGroups: []string{"prod"}},
		{Ecosystem: "npm", Name: "one", Version: "1.0.0", PURL: "pkg:npm/one@1.0.0", SourcePath: "b/package-lock.json", SourceType: "lockfile"},
		{Ecosystem: "golang", Name: "two", Version: "2.0.0", PURL: "pkg:golang/two@2.0.0", SourcePath: "go.mod", SourceType: "manifest"},
	}
	evidence.PackageCount = len(packages)
	return evidence, request, packages
}

func TestCycloneDX(t *testing.T) {
	evidence, request, packages := fixture()
	encoded, err := CycloneDX(evidence, request, packages)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		BOMFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Components   []struct {
			PURL       string                         `json:"purl"`
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(encoded, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") || len(doc.Components) != 2 {
		t.Fatalf("invalid SBOM document: %+v", doc)
	}
	count := 0
	for _, component := range doc.Components {
		for _, property := range component.Properties {
			if property.Name == "hexu:source_path" {
				count++
			}
		}
	}
	if count != 3 {
		t.Fatalf("source-path evidence was not preserved across manifests: %d", count)
	}
	again, err := CycloneDX(evidence, request, packages)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != string(again) {
		t.Fatal("SBOM export is not deterministic")
	}
}

func TestNormalizeIntegrityHash(t *testing.T) {
	cases := []struct {
		in      string
		alg     string
		content string
		ok      bool
	}{
		{"sha256:" + strings.Repeat("AB", 32), "SHA-256", strings.Repeat("ab", 32), true},
		{strings.Repeat("a", 64), "SHA-256", strings.Repeat("a", 64), true},
		{strings.Repeat("b", 40), "SHA-1", strings.Repeat("b", 40), true},
		{"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", "SHA-512", strings.Repeat("00", 64), true},
		{"not-a-hash", "", "", false},
		{"sha256:xyz", "", "", false},
		{"", "", "", false},
	}
	for _, tc := range cases {
		got, ok := normalizeIntegrityHash(tc.in)
		if ok != tc.ok || (ok && (got.Alg != tc.alg || got.Content != tc.content)) {
			t.Errorf("normalizeIntegrityHash(%q)=%+v,%v want %s:%s,%v", tc.in, got, ok, tc.alg, tc.content, tc.ok)
		}
	}
}

func TestCycloneDXRejectsIncompleteEvidence(t *testing.T) {
	evidence, request, packages := fixture()
	evidence.PackageCount++
	if _, err := CycloneDX(evidence, request, packages); err == nil {
		t.Fatal("count mismatch accepted")
	}
	evidence, request, packages = fixture()
	evidence.Truncated = true
	if _, err := CycloneDX(evidence, request, packages); err == nil {
		t.Fatal("truncated evidence accepted")
	}
}

func TestCycloneDXAcceptsSBOMGenerationEvidence(t *testing.T) {
	evidence, request, packages := fixture()
	evidence.ScanType = "sbom-analysis"
	if _, err := CycloneDX(evidence, request, packages); err != nil {
		t.Fatalf("sbom-generation package evidence rejected: %v", err)
	}
}
