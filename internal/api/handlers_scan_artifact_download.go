package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/store"
)

// downloadScanArtifact streams one persisted artifact of a scan request to an
// authenticated operator. The bytes are re-verified (size and SHA-256) before
// the first byte is sent, the response is always an attachment, and the
// content type comes from an allowlist rather than from worker-declared
// metadata, so scanner output can never render as active content.
func (s *Server) downloadScanArtifact(c *gin.Context) {
	user, _ := currentUser(c)
	requestID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan request id must be a uuid")
		return
	}
	artifactID, err := uuid.Parse(c.Param("artifact_id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "artifact id must be a uuid")
		return
	}
	if s.Artifacts == nil {
		fail(c, http.StatusServiceUnavailable, "artifact_storage_unavailable", "control-plane artifact storage is not configured")
		return
	}
	req, err := s.Store.ScanRequestByID(c.Request.Context(), user.OrgID, requestID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "artifact not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, req.ProjectID, "read") {
		return
	}
	list, err := s.Store.ScanArtifacts(c.Request.Context(), user.OrgID, requestID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "artifact not found")
			return
		}
		s.internalError(c, err)
		return
	}
	var found *store.ScanArtifact
	for i := range list {
		if list[i].ID == artifactID {
			found = &list[i]
			break
		}
	}
	if found == nil {
		fail(c, http.StatusNotFound, "not_found", "artifact not found")
		return
	}
	ref := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactKind(found.Kind), Storage: found.Storage, Key: found.Key,
		SHA256: found.SHA256, SizeBytes: found.SizeBytes, MediaType: found.MediaType, Schema: found.Schema,
	}
	if err := s.Artifacts.Verify(c.Request.Context(), ref); err != nil {
		writeArtifactError(c, err)
		return
	}
	reader, err := s.Artifacts.Open(c.Request.Context(), ref)
	if err != nil {
		writeArtifactError(c, err)
		return
	}
	defer func() { _ = reader.Close() }()
	contentType, ext := "application/octet-stream", "bin"
	switch found.MediaType {
	case "application/json":
		contentType, ext = "application/json", "json"
	case "text/plain", "text/plain; charset=utf-8":
		contentType, ext = "text/plain; charset=utf-8", "log"
	}
	c.Header("Content-Type", contentType)
	c.Header("Content-Length", strconv.FormatInt(found.SizeBytes, 10))
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="hexu-%s-%s.%s"`, found.Kind, found.SHA256[:12], ext))
	c.Header("X-HEXU-Artifact-SHA256", found.SHA256)
	c.Header("Cache-Control", "private, no-store")
	c.Status(http.StatusOK)
	_, _ = io.Copy(c.Writer, io.LimitReader(reader, found.SizeBytes))
}
