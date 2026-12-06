package api

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/sbom"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/store"
)

func (s *Server) importProjectSBOM(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	if _, err := s.Store.ProjectByID(ctx, user.OrgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
		return
	}

	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, sbom.MaxImportBytes+1))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return
	}
	if len(raw) > sbom.MaxImportBytes {
		fail(c, http.StatusRequestEntityTooLarge, "payload_too_large", "uploaded SBOM exceeds maximum size limit")
		return
	}

	imported, err := sbom.ParseImport(raw)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_sbom", err.Error())
		return
	}

	requestID := uuid.New()
	runID := uuid.New()
	prefix := artifacts.RunKeyPrefix(user.OrgID, runID)
	rawExt := "cdx.json"
	if imported.Format == "spdx" {
		rawExt = "spdx.json"
	}

	target := scancontract.ScanTarget{Kind: scancontract.TargetSBOM, Reference: imported.RawSHA256}
	engine := scancontract.EngineSpec{
		Name:         sbom.ImportEngineName,
		Version:      imported.EngineVersion,
		ConfigSHA256: sbom.ImportConfigSHA256,
	}
	isolation := scancontract.IsolationPolicy{
		DisposableWorkspace:    true,
		NetworkPolicy:          "artifact-only",
		CredentialMode:         "none",
		ReadOnlyRootFilesystem: true,
		NoNewPrivileges:        true,
		MaxOutputBytes:         sbom.MaxImportBytes,
		MaxArtifactBytes:       sbom.MaxImportBytes,
		MaxMemoryMiB:           128,
		MaxPIDs:                16,
		MaxCPUMillicores:       1000,
		MaxDiskMiB:             64,
	}
	digest, err := scancontract.WorkEnvelope{
		Contract:  scancontract.Version,
		OrgID:     user.OrgID,
		ProjectID: projectID,
		ScanType:  scancontract.ScanSBOM,
		Engine:    engine,
		Target:    target,
		Isolation: isolation,
	}.ComputeInputDigest()
	if err != nil {
		s.internalError(c, err)
		return
	}

	storage := s.Artifacts.DefaultStorage()
	rawRef := scancontract.ArtifactRef{
		Kind:      scancontract.ArtifactRawOutput,
		Storage:   storage,
		Key:       prefix + "raw/imported." + rawExt,
		SHA256:    imported.RawSHA256,
		SizeBytes: int64(len(raw)),
		MediaType: imported.MediaType,
		Schema:    imported.RawSchema,
	}
	normalizedRef := scancontract.ArtifactRef{
		Kind:      scancontract.ArtifactNormalizedOutput,
		Storage:   storage,
		Key:       prefix + "normalized/imported-normalized.json",
		SHA256:    imported.NormalizedSHA256,
		SizeBytes: int64(len(imported.NormalizedJSON)),
		MediaType: "application/json",
		Schema:    "hexu.scan.normalized.v1",
	}

	if _, _, err := s.Artifacts.Put(ctx, rawRef, bytes.NewReader(raw)); err != nil {
		writeArtifactError(c, err)
		return
	}
	if _, _, err := s.Artifacts.Put(ctx, normalizedRef, bytes.NewReader(imported.NormalizedJSON)); err != nil {
		writeArtifactError(c, err)
		return
	}

	req, ev, err := s.Store.PersistImportedSBOM(ctx, store.ImportSBOMParams{
		OrgID:              user.OrgID,
		ProjectID:          projectID,
		RequestedBy:        user.ID,
		ScanRequestID:      requestID,
		ScanRunID:          runID,
		Target:             target,
		Engine:             engine,
		Isolation:          isolation,
		InputDigest:        digest,
		IdempotencyKey:     "import-" + projectID.String() + "-" + imported.RawSHA256,
		RawArtifact:        rawRef,
		NormalizedArtifact: normalizedRef,
		Evidence: store.ScanEvidenceInput{
			ScanType:         string(scancontract.ScanSBOM),
			Schema:           "hexu.scan.normalized.v1",
			NormalizedSHA256: imported.NormalizedSHA256,
			Truncated:        false,
			Warnings:         imported.Warnings,
			Packages:         imported.Packages,
			Findings:         []store.ScanFinding{},
		},
		FinishedAt: time.Now().UTC(),
	})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "sbom_already_imported", "an identical SBOM has already been imported for this project")
			return
		}
		s.internalError(c, err)
		return
	}

	s.Store.Audit(ctx, user.OrgID, &user.ID, "sbom.import", req.ID.String())
	c.JSON(http.StatusCreated, gin.H{"scan_request": req, "evidence": ev})
}
