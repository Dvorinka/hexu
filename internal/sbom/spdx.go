package sbom

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/buildinfo"
	"github.com/dvorinka/hexu/internal/store"
)

type spdxCreationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
	Comment  string   `json:"comment,omitempty"`
}

type spdxExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type spdxPackage struct {
	SPDXID           string            `json:"SPDXID"`
	Name             string            `json:"name"`
	VersionInfo      string            `json:"versionInfo"`
	DownloadLocation string            `json:"downloadLocation"`
	FilesAnalyzed    bool              `json:"filesAnalyzed"`
	LicenseConcluded string            `json:"licenseConcluded"`
	LicenseDeclared  string            `json:"licenseDeclared"`
	CopyrightText    string            `json:"copyrightText"`
	Checksums        []spdxChecksum    `json:"checksums,omitempty"`
	ExternalRefs     []spdxExternalRef `json:"externalRefs,omitempty"`
	Comment          string            `json:"comment,omitempty"`
}

type spdxChecksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

type spdxRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

type spdxDocument struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      spdxCreationInfo   `json:"creationInfo"`
	DocumentDescribes []string           `json:"documentDescribes"`
	Packages          []spdxPackage      `json:"packages"`
	Relationships     []spdxRelationship `json:"relationships"`
}

// SPDX renders one deterministic SPDX 2.3 JSON document from immutable
// persisted scan evidence. Like CycloneDX exports, it uses NOASSERTION rather
// than fabricating licenses, download URLs, copyright holders, or edges.
func SPDX(evidence store.ScanEvidence, request store.ScanRequest, packages []store.ScanPackage) ([]byte, error) {
	grouped, err := validateAndGroupPackages(evidence, request, packages)
	if err != nil {
		return nil, err
	}
	serial := uuid.NewHash(sha1.New(), uuid.NameSpaceURL, []byte("hexu-scan-spdx/"+evidence.NormalizedSHA256), 5)
	doc := spdxDocument{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              "hexu-scan-" + evidence.ScanRequestID.String(),
		DocumentNamespace: "https://hexu.local/spdx/" + serial.String(),
		CreationInfo: spdxCreationInfo{
			Created:  evidence.FinishedAt.UTC().Format("2006-01-02T15:04:05Z"),
			Creators: []string{"Tool: HEXU-" + buildinfo.Current().Version, "Tool: " + grouped.engineName + "-" + grouped.engineVersion},
			Comment: fmt.Sprintf("scan_request_id=%s scan_run_id=%s normalized_sha256=%s evidence_schema=%s",
				evidence.ScanRequestID, evidence.ScanRunID, evidence.NormalizedSHA256, evidence.Schema),
		},
		DocumentDescribes: make([]string, 0, len(grouped.purls)),
		Packages:          make([]spdxPackage, 0, len(grouped.purls)),
		Relationships:     make([]spdxRelationship, 0, len(grouped.purls)),
	}
	locatorToPURL := locatorToPURLMap(packages)
	purlToID := map[string]string{}
	type parentEdge struct{ parentPURL, childPURL string }
	var parentEdges []parentEdge
	for _, purl := range grouped.purls {
		rows := grouped.byPURL[purl]
		first := rows[0]
		sum := sha256.Sum256([]byte(purl))
		spdxID := "SPDXRef-Package-" + hex.EncodeToString(sum[:8])
		purlToID[purl] = spdxID
		enrichment := enrichmentForRows(rows, locatorToPURL)
		for _, parent := range enrichment.Parents {
			if parent != purl {
				parentEdges = append(parentEdges, parentEdge{parentPURL: parent, childPURL: purl})
			}
		}
		licenseDeclared := "NOASSERTION"
		if len(enrichment.Licenses) > 0 {
			licenseDeclared = enrichment.Licenses[0]
		}
		var checksums []spdxChecksum
		for _, h := range enrichment.Hashes {
			alg := strings.NewReplacer("-", "").Replace(h.Alg)
			checksums = append(checksums, spdxChecksum{Algorithm: alg, Value: h.Content})
		}
		paths, types, groups := collectPackageMetadata(rows)
		parts := []string{
			"ecosystem=" + first.Ecosystem,
			"source_paths=" + strings.Join(paths, ","),
			"source_types=" + strings.Join(types, ","),
		}
		if len(groups) > 0 {
			parts = append(parts, "dependency_groups="+strings.Join(groups, ","))
		}
		doc.DocumentDescribes = append(doc.DocumentDescribes, spdxID)
		doc.Packages = append(doc.Packages, spdxPackage{
			SPDXID:           spdxID,
			Name:             first.Name,
			VersionInfo:      first.Version,
			DownloadLocation: "NOASSERTION",
			FilesAnalyzed:    false,
			LicenseConcluded: licenseDeclared,
			LicenseDeclared:  licenseDeclared,
			CopyrightText:    "NOASSERTION",
			Checksums:        checksums,
			ExternalRefs: []spdxExternalRef{{
				ReferenceCategory: "PACKAGE-MANAGER",
				ReferenceType:     "purl",
				ReferenceLocator:  purl,
			}},
			Comment: strings.Join(parts, "; "),
		})
		doc.Relationships = append(doc.Relationships, spdxRelationship{
			SPDXElementID:      "SPDXRef-DOCUMENT",
			RelationshipType:   "DESCRIBES",
			RelatedSPDXElement: spdxID,
		})
	}
	seenEdges := map[string]bool{}
	for _, e := range parentEdges {
		parentID, ok := purlToID[e.parentPURL]
		if !ok {
			continue
		}
		childID := purlToID[e.childPURL]
		key := parentID + "->" + childID
		if seenEdges[key] {
			continue
		}
		seenEdges[key] = true
		doc.Relationships = append(doc.Relationships, spdxRelationship{
			SPDXElementID:      parentID,
			RelationshipType:   "DEPENDS_ON",
			RelatedSPDXElement: childID,
		})
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}
