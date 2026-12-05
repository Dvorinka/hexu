package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/scanner/evidence"
	"github.com/dvorinka/hexu/internal/scanner/osvscanner"
	"github.com/dvorinka/hexu/internal/store"
)

const (
	maxIndexedNormalizedBytes = 64 << 20
	maxIndexedRows            = 200000
	maxEvidenceFieldBytes     = 4096
	maxEvidenceSummaryBytes   = 65536
)

var errInvalidNormalizedOutput = errors.New("invalid normalized output")

func invalidEvidence(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errInvalidNormalizedOutput, fmt.Sprintf(format, args...))
}

func checkText(name, value string, limit int, required bool) error {
	if required && strings.TrimSpace(value) == "" {
		return invalidEvidence("%s is required", name)
	}
	if len(value) > limit || strings.ContainsRune(value, 0) {
		return invalidEvidence("%s is oversized or contains NUL", name)
	}
	return nil
}

func checkTexts(name string, values []string) error {
	if len(values) > 1024 {
		return invalidEvidence("%s has too many entries", name)
	}
	for _, v := range values {
		if err := checkText(name, v, maxEvidenceFieldBytes, false); err != nil {
			return err
		}
	}
	return nil
}

// parseNormalizedEvidence strictly decodes a digest-verified normalized-output
// artifact and proves it is internally consistent and agrees with the terminal
// result summary. Nothing is repaired or invented: any inconsistency rejects it.
func parseNormalizedEvidence(data []byte, sha string, scanType scancontract.ScanType, summary scancontract.ScanSummary) (*store.ScanEvidenceInput, error) {
	var doc osvscanner.NormalizedOutput
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return nil, invalidEvidence("decode: %v", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalidEvidence("trailing data after document")
	}
	if doc.Schema != osvscanner.NormalizedSchema {
		return nil, invalidEvidence("unsupported schema %q", doc.Schema)
	}
	if doc.ScanType != string(scanType) {
		return nil, invalidEvidence("scan_type %q does not match leased scan type %q", doc.ScanType, scanType)
	}
	if doc.Packages == nil || doc.Findings == nil {
		return nil, invalidEvidence("packages and findings must be arrays")
	}
	if len(doc.Packages) > maxIndexedRows || len(doc.Findings) > maxIndexedRows {
		return nil, invalidEvidence("more than %d rows", maxIndexedRows)
	}
	if len(doc.Packages) != summary.PackageCount || len(doc.Findings) != summary.FindingCount || len(doc.Warnings) != summary.WarningCount {
		return nil, invalidEvidence("document counts (%d packages, %d findings, %d warnings) do not match the result summary (%d, %d, %d)",
			len(doc.Packages), len(doc.Findings), len(doc.Warnings), summary.PackageCount, summary.FindingCount, summary.WarningCount)
	}
	if err := checkTexts("warning", doc.Warnings); err != nil {
		return nil, err
	}
	out := &store.ScanEvidenceInput{
		ScanType: doc.ScanType, Schema: doc.Schema, NormalizedSHA256: sha, Truncated: doc.Truncated,
		Warnings: append([]string{}, doc.Warnings...),
		Packages: make([]store.ScanPackage, 0, len(doc.Packages)), Findings: make([]store.ScanFinding, 0, len(doc.Findings)),
	}
	packages := make(map[string]bool, len(doc.Packages))
	for _, p := range doc.Packages {
		for name, value := range map[string]string{"package ecosystem": p.Ecosystem, "package name": p.Name, "package version": p.Version, "package purl": p.PURL, "package source_path": p.SourcePath} {
			if err := checkText(name, value, maxEvidenceFieldBytes, true); err != nil {
				return nil, err
			}
		}
		if err := checkText("package source_type", p.SourceType, maxEvidenceFieldBytes, false); err != nil {
			return nil, err
		}
		if err := checkTexts("dependency_groups", p.DependencyGroups); err != nil {
			return nil, err
		}
		key := p.PURL + "\x00" + p.SourcePath
		if packages[key] {
			return nil, invalidEvidence("duplicate package %s in %s", p.PURL, p.SourcePath)
		}
		packages[key] = true
		out.Packages = append(out.Packages, store.ScanPackage{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, PURL: p.PURL, SourcePath: p.SourcePath, SourceType: p.SourceType, DependencyGroups: p.DependencyGroups})
	}
	findings := make(map[string]bool, len(doc.Findings))
	for _, f := range doc.Findings {
		for name, value := range map[string]string{"finding id": f.ID, "finding package_purl": f.PackagePURL, "finding package_name": f.PackageName, "finding package_version": f.PackageVersion, "finding ecosystem": f.Ecosystem, "finding source_path": f.SourcePath} {
			if err := checkText(name, value, maxEvidenceFieldBytes, true); err != nil {
				return nil, err
			}
		}
		for name, value := range map[string]string{"finding severity": f.Severity, "finding published": f.Published, "finding modified": f.Modified} {
			if err := checkText(name, value, maxEvidenceFieldBytes, false); err != nil {
				return nil, err
			}
		}
		if err := checkText("finding summary", f.Summary, maxEvidenceSummaryBytes, false); err != nil {
			return nil, err
		}
		for name, values := range map[string][]string{"aliases": f.Aliases, "fixed_versions": f.FixedVersions, "group_ids": f.GroupIDs} {
			if err := checkTexts(name, values); err != nil {
				return nil, err
			}
		}
		if !evidence.ValidRangeEvaluation(f.RangeEvaluation) {
			return nil, invalidEvidence("range_evaluation %q is unsupported", f.RangeEvaluation)
		}
		if len(f.AffectedRanges) > 128 {
			return nil, invalidEvidence("affected_ranges has too many entries")
		}
		for _, affectedRange := range f.AffectedRanges {
			if err := checkText("affected range type", affectedRange.Type, 64, false); err != nil {
				return nil, err
			}
			if len(affectedRange.Events) > 256 {
				return nil, invalidEvidence("affected range has too many events")
			}
			for _, event := range affectedRange.Events {
				for _, value := range []string{event.Introduced, event.Fixed, event.LastAffected, event.Limit} {
					if err := checkText("affected range event", value, 256, false); err != nil {
						return nil, err
					}
				}
			}
		}
		if !packages[f.PackagePURL+"\x00"+f.SourcePath] {
			return nil, invalidEvidence("finding %s references package %s in %s that is not in the package list", f.ID, f.PackagePURL, f.SourcePath)
		}
		key := f.PackagePURL + "\x00" + f.ID + "\x00" + f.SourcePath
		if findings[key] {
			return nil, invalidEvidence("duplicate finding %s for %s in %s", f.ID, f.PackagePURL, f.SourcePath)
		}
		findings[key] = true
		out.Findings = append(out.Findings, store.ScanFinding{
			VulnerabilityID: f.ID, Aliases: f.Aliases, Summary: f.Summary, Severity: f.Severity, Published: f.Published, Modified: f.Modified,
			FixedVersions: f.FixedVersions, GroupIDs: f.GroupIDs, Called: f.Called, AffectedRanges: f.AffectedRanges, RangeEvaluation: f.RangeEvaluation,
			PackagePURL: f.PackagePURL, PackageName: f.PackageName, PackageVersion: f.PackageVersion, Ecosystem: f.Ecosystem, SourcePath: f.SourcePath,
		})
	}
	return out, nil
}

// loadResultEvidence reads the normalized-output artifact exactly once, proves
// its SHA-256 against the contract reference, and parses it. It returns a nil
// evidence pointer for non-succeeded results.
func (s *Server) loadResultEvidence(c *gin.Context, runID uuid.UUID, scanType scancontract.ScanType, result scancontract.ResultEnvelope) (*store.ScanEvidenceInput, error) {
	if result.Status != scancontract.ResultSucceeded {
		return nil, nil
	}
	ref := *result.NormalizedOutput
	if ref.SizeBytes > maxIndexedNormalizedBytes {
		return nil, invalidEvidence("normalized output of %d bytes exceeds the %d byte indexing limit", ref.SizeBytes, maxIndexedNormalizedBytes)
	}
	reader, err := s.Artifacts.Open(c.Request.Context(), ref)
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, ref.SizeBytes+1))
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(data)
	if int64(len(data)) != ref.SizeBytes || hex.EncodeToString(digest[:]) != ref.SHA256 {
		return nil, invalidEvidence("normalized output bytes changed after verification")
	}
	return parseNormalizedEvidence(data, ref.SHA256, scanType, result.Summary)
}
