package sbom

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/dvorinka/hexu/internal/buildinfo"
	"github.com/dvorinka/hexu/internal/store"
)

var validSPDXIDPattern = regexp.MustCompile(`^SPDXRef-[a-zA-Z0-9.-]+$`)

func TestSPDXDeterminismAndDedupe(t *testing.T) {
	evidence, request, packages := fixture()
	encoded, err := SPDX(evidence, request, packages)
	if err != nil {
		t.Fatalf("SPDX: %v", err)
	}

	var doc struct {
		SPDXVersion       string   `json:"spdxVersion"`
		DataLicense       string   `json:"dataLicense"`
		SPDXID            string   `json:"SPDXID"`
		Name              string   `json:"name"`
		DocumentNamespace string   `json:"documentNamespace"`
		DocumentDescribes []string `json:"documentDescribes"`
		CreationInfo      struct {
			Created  string   `json:"created"`
			Creators []string `json:"creators"`
			Comment  string   `json:"comment"`
		} `json:"creationInfo"`
		Packages []struct {
			SPDXID           string `json:"SPDXID"`
			Name             string `json:"name"`
			VersionInfo      string `json:"versionInfo"`
			DownloadLocation string `json:"downloadLocation"`
			FilesAnalyzed    bool   `json:"filesAnalyzed"`
			LicenseConcluded string `json:"licenseConcluded"`
			LicenseDeclared  string `json:"licenseDeclared"`
			CopyrightText    string `json:"copyrightText"`
			Comment          string `json:"comment"`
			ExternalRefs     []struct {
				ReferenceCategory string `json:"referenceCategory"`
				ReferenceType     string `json:"referenceType"`
				ReferenceLocator  string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Relationships []struct {
			SPDXElementID      string `json:"spdxElementId"`
			RelationshipType   string `json:"relationshipType"`
			RelatedSPDXElement string `json:"relatedSpdxElement"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(encoded, &doc); err != nil {
		t.Fatalf("unmarshal SPDX: %v", err)
	}
	if doc.SPDXVersion != "SPDX-2.3" || doc.DataLicense != "CC0-1.0" || doc.SPDXID != "SPDXRef-DOCUMENT" {
		t.Fatalf("invalid SPDX document header: %+v", doc)
	}
	if !strings.HasPrefix(doc.DocumentNamespace, "https://hexu.local/spdx/") {
		t.Fatalf("invalid SPDX namespace: %q", doc.DocumentNamespace)
	}
	if !slices.Equal(doc.CreationInfo.Creators, []string{"Tool: HEXU-" + buildinfo.Current().Version, "Tool: osv-scanner-2.3.1"}) {
		t.Fatalf("unexpected creators: %v", doc.CreationInfo.Creators)
	}
	if len(doc.Packages) != 2 || len(doc.DocumentDescribes) != 2 || len(doc.Relationships) != 2 {
		t.Fatalf("unexpected package/relationship counts: pkgs=%d describes=%d rels=%d",
			len(doc.Packages), len(doc.DocumentDescribes), len(doc.Relationships))
	}
	for _, pkg := range doc.Packages {
		if !validSPDXIDPattern.MatchString(pkg.SPDXID) {
			t.Fatalf("invalid SPDXID %q", pkg.SPDXID)
		}
		if pkg.LicenseConcluded != "NOASSERTION" || pkg.LicenseDeclared != "NOASSERTION" ||
			pkg.DownloadLocation != "NOASSERTION" || pkg.CopyrightText != "NOASSERTION" || pkg.FilesAnalyzed {
			t.Fatalf("SPDX package fabricated unverified assertions: %+v", pkg)
		}
		if pkg.Name == "one" {
			if !strings.Contains(pkg.Comment, "source_paths=a/package-lock.json,b/package-lock.json") ||
				!strings.Contains(pkg.Comment, "dependency_groups=prod") {
				t.Fatalf("deduplicated package comment lost evidence: %q", pkg.Comment)
			}
		}
	}

	// Repeated invocation and reversed package slice must remain byte-identical.
	again, err := SPDX(evidence, request, packages)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(encoded) {
		t.Fatal("SPDX export is not deterministic across repeated calls")
	}
	reversed := []store.ScanPackage{packages[2], packages[1], packages[0]}
	fromReversed, err := SPDX(evidence, request, reversed)
	if err != nil {
		t.Fatal(err)
	}
	if string(fromReversed) != string(encoded) {
		t.Fatal("SPDX export is not order-independent")
	}
}

func TestSPDXRejectsInvalidEvidence(t *testing.T) {
	ev, req, pkgs := fixture()
	ev.Truncated = true
	if _, err := SPDX(ev, req, pkgs); err == nil {
		t.Fatal("truncated evidence accepted")
	}

	ev, req, pkgs = fixture()
	ev.PackageCount++
	if _, err := SPDX(ev, req, pkgs); err == nil {
		t.Fatal("package count mismatch accepted")
	}

	ev, req, pkgs = fixture()
	pkgs[0].PURL = ""
	if _, err := SPDX(ev, req, pkgs); err == nil {
		t.Fatal("missing PURL accepted")
	}

	ev, req, pkgs = fixture()
	ev.ScanType = "license-risks"
	if _, err := SPDX(ev, req, pkgs); err == nil {
		t.Fatal("unsupported scan type accepted")
	}

	ev, req, pkgs = fixture()
	req.Engine = json.RawMessage(`{}`)
	if _, err := SPDX(ev, req, pkgs); err == nil {
		t.Fatal("missing engine provenance accepted")
	}
}
