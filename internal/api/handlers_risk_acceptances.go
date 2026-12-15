package api

import (
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

const (
	maxRiskAcceptanceItems  = 100
	maxRiskAcceptanceWindow = 365 * 24 * time.Hour
)

type createRiskAcceptanceBody struct {
	Title           string                          `json:"title"`
	Kind            string                          `json:"kind"`
	State           string                          `json:"state"`
	Justification   string                          `json:"justification"`
	Reason          string                          `json:"reason"`
	ImpactStatement string                          `json:"impact_statement"`
	ActionStatement string                          `json:"action_statement"`
	ExpiresAt       *time.Time                      `json:"expires_at"`
	Items           []store.RiskAcceptanceItemInput `json:"items"`
}

type approveRiskAcceptanceBody struct {
	RequestDigest string `json:"request_digest"`
	DecisionNote  string `json:"decision_note"`
}

type decisionNoteBody struct {
	DecisionNote string `json:"decision_note"`
}

type revokeRiskAcceptanceBody struct {
	RevocationNote string `json:"revocation_note"`
}

func validateRiskAcceptanceNote(note string) string {
	if len(note) > 1000 || strings.ContainsRune(note, 0) {
		return "note contains NUL or exceeds 1000 characters"
	}
	return ""
}

func isValidSHA256Hex(v string) bool {
	if len(v) != 64 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

func (s *Server) listRiskAcceptances(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	rows, err := s.Store.RiskAcceptances(c.Request.Context(), user.OrgID, projectID, status, limit)
	if err != nil {
		if strings.Contains(err.Error(), "unsupported risk acceptance status") {
			fail(c, http.StatusBadRequest, "invalid_status", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"risk_acceptances": rows})
}

func (s *Server) getRiskAcceptance(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "risk acceptance id must be a uuid")
		return
	}
	req, items, err := s.Store.RiskAcceptanceByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "risk acceptance request not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, req.ProjectID, "read") {
		return
	}
	c.JSON(http.StatusOK, gin.H{"risk_acceptance": req, "items": items})
}

func (s *Server) createRiskAcceptance(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseProjectAssessmentTarget(c, user.OrgID)
	if !ok {
		return
	}
	var body createRiskAcceptanceBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "risk acceptance body must be valid json")
		return
	}

	title := strings.TrimSpace(body.Title)
	kind := strings.TrimSpace(body.Kind)
	state := strings.TrimSpace(body.State)
	justification := strings.TrimSpace(body.Justification)
	reason := strings.TrimSpace(body.Reason)
	impact := strings.TrimSpace(body.ImpactStatement)
	action := strings.TrimSpace(body.ActionStatement)

	if title == "" || len(title) > 200 || strings.ContainsAny(title, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_title", "title must be 1-200 single-line characters")
		return
	}
	if kind != "risk_acceptance" && kind != "false_positive" && kind != "bulk_triage" {
		fail(c, http.StatusBadRequest, "invalid_kind", "kind must be risk_acceptance, false_positive, or bulk_triage")
		return
	}
	if reason == "" || len(reason) > 4000 || strings.ContainsRune(reason, 0) {
		fail(c, http.StatusBadRequest, "invalid_reason", "reason must be 1-4000 characters without NUL bytes")
		return
	}
	if msg := validateAssessmentInput(state, justification, reason, impact, action); msg != "" {
		fail(c, http.StatusBadRequest, "invalid_assessment", msg)
		return
	}

	now := time.Now().UTC()
	switch kind {
	case "risk_acceptance":
		if state != "affected" && state != "not_affected" {
			fail(c, http.StatusBadRequest, "invalid_workflow_state", "risk_acceptance requires state affected or not_affected")
			return
		}
		if body.ExpiresAt == nil || !body.ExpiresAt.After(now) || body.ExpiresAt.After(now.Add(maxRiskAcceptanceWindow)) {
			fail(c, http.StatusBadRequest, "invalid_expiry", "risk_acceptance requires expires_at strictly in the future and within 365 days")
			return
		}
	case "false_positive":
		if state != "not_affected" {
			fail(c, http.StatusBadRequest, "invalid_workflow_state", "false_positive requires state not_affected with an OpenVEX justification")
			return
		}
		if body.ExpiresAt != nil && !body.ExpiresAt.After(now) {
			fail(c, http.StatusBadRequest, "invalid_expiry", "expires_at must be in the future")
			return
		}
	case "bulk_triage":
		if body.ExpiresAt != nil && !body.ExpiresAt.After(now) {
			fail(c, http.StatusBadRequest, "invalid_expiry", "expires_at must be in the future")
			return
		}
	}

	if len(body.Items) == 0 || len(body.Items) > maxRiskAcceptanceItems {
		fail(c, http.StatusBadRequest, "invalid_items", "risk acceptance request requires 1-100 baseline findings")
		return
	}
	cleanItems := make([]store.RiskAcceptanceItemInput, 0, len(body.Items))
	seen := make(map[string]bool, len(body.Items))
	for _, raw := range body.Items {
		item := store.RiskAcceptanceItemInput{
			VulnerabilityID: strings.TrimSpace(raw.VulnerabilityID),
			PackagePURL:     strings.TrimSpace(raw.PackagePURL),
			SourcePath:      strings.TrimSpace(raw.SourcePath),
		}
		if item.VulnerabilityID == "" || len(item.VulnerabilityID) > 256 ||
			!strings.HasPrefix(item.PackagePURL, "pkg:") || len(item.PackagePURL) > 1024 ||
			item.SourcePath == "" || len(item.SourcePath) > 1024 ||
			strings.ContainsRune(item.VulnerabilityID+item.PackagePURL+item.SourcePath, 0) {
			fail(c, http.StatusBadRequest, "invalid_finding_identity", "each item must include valid vulnerability_id, package_purl, and source_path")
			return
		}
		fp := findingFingerprint(item.PackagePURL, item.VulnerabilityID, item.SourcePath)
		if seen[fp] {
			fail(c, http.StatusBadRequest, "duplicate_item", "risk acceptance request contains duplicate finding identity")
			return
		}
		seen[fp] = true
		cleanItems = append(cleanItems, item)
	}

	req, items, err := s.Store.CreateRiskAcceptance(c.Request.Context(), store.CreateRiskAcceptanceInput{
		OrgID:           user.OrgID,
		ProjectID:       projectID,
		RequestedBy:     &user.ID,
		Title:           title,
		Kind:            kind,
		State:           state,
		Justification:   justification,
		Reason:          reason,
		ImpactStatement: impact,
		ActionStatement: action,
		ExpiresAt:       body.ExpiresAt,
		Items:           cleanItems,
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			code := "finding_not_found"
			if strings.Contains(err.Error(), "project not found") {
				code = "not_found"
			}
			fail(c, http.StatusNotFound, code, err.Error())
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusBadRequest, "duplicate_item", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}

	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "risk_acceptance.created", req.ID.String()+":"+req.RequestDigest)
	c.JSON(http.StatusCreated, gin.H{"risk_acceptance": req, "items": items})
}

func (s *Server) approveRiskAcceptance(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "risk acceptance id must be a uuid")
		return
	}
	var body approveRiskAcceptanceBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "approval body must be valid json")
		return
	}
	digest := strings.TrimSpace(strings.ToLower(body.RequestDigest))
	note := strings.TrimSpace(body.DecisionNote)
	if digest != "" && !isValidSHA256Hex(digest) {
		fail(c, http.StatusBadRequest, "invalid_request_digest", "request_digest must be a 64-hex sha256 digest")
		return
	}
	if msg := validateRiskAcceptanceNote(note); msg != "" {
		fail(c, http.StatusBadRequest, "invalid_note", msg)
		return
	}

	updated, items, applied, err := s.Store.ApproveRiskAcceptance(c.Request.Context(), user.OrgID, id, user.ID, digest, note)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "risk acceptance request not found")
			return
		}
		if errors.Is(err, store.ErrIndependentApproval) {
			fail(c, http.StatusForbidden, "independent_approver_required", "an independent approver is required; the requester cannot approve this request")
			return
		}
		if errors.Is(err, store.ErrForbidden) {
			fail(c, http.StatusForbidden, "forbidden", err.Error())
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "approval_conflict", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}

	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "risk_acceptance.approved", id.String()+":"+updated.RequestDigest, map[string]any{"applied_assessments": applied, "request_digest": updated.RequestDigest})
	c.JSON(http.StatusOK, gin.H{
		"risk_acceptance":     updated,
		"items":               items,
		"applied_assessments": applied,
	})
}

func (s *Server) rejectRiskAcceptance(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "risk acceptance id must be a uuid")
		return
	}
	var body decisionNoteBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "rejection body must be valid json")
		return
	}
	note := strings.TrimSpace(body.DecisionNote)
	if msg := validateRiskAcceptanceNote(note); msg != "" {
		fail(c, http.StatusBadRequest, "invalid_note", msg)
		return
	}

	updated, err := s.Store.RejectRiskAcceptance(c.Request.Context(), user.OrgID, id, user.ID, note)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "risk acceptance request not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}

	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "risk_acceptance.rejected", id.String())
	c.JSON(http.StatusOK, gin.H{"risk_acceptance": updated})
}

func (s *Server) cancelRiskAcceptance(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "risk acceptance id must be a uuid")
		return
	}
	var body decisionNoteBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "cancellation body must be valid json")
		return
	}
	note := strings.TrimSpace(body.DecisionNote)
	if msg := validateRiskAcceptanceNote(note); msg != "" {
		fail(c, http.StatusBadRequest, "invalid_note", msg)
		return
	}

	isAdmin := roleRank(user.Role) >= roleRank("admin")
	updated, err := s.Store.CancelRiskAcceptance(c.Request.Context(), user.OrgID, id, user.ID, isAdmin, note)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "risk acceptance request not found")
			return
		}
		if errors.Is(err, store.ErrForbidden) {
			fail(c, http.StatusForbidden, "forbidden", err.Error())
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}

	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "risk_acceptance.cancelled", id.String())
	c.JSON(http.StatusOK, gin.H{"risk_acceptance": updated})
}

func (s *Server) revokeRiskAcceptance(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "risk acceptance id must be a uuid")
		return
	}
	var body revokeRiskAcceptanceBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "revocation body must be valid json")
		return
	}
	note := strings.TrimSpace(body.RevocationNote)
	if msg := validateRiskAcceptanceNote(note); msg != "" {
		fail(c, http.StatusBadRequest, "invalid_note", msg)
		return
	}

	updated, revokedCount, err := s.Store.RevokeRiskAcceptance(c.Request.Context(), user.OrgID, id, user.ID, note)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "risk acceptance request not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}

	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "risk_acceptance.revoked", id.String())
	c.JSON(http.StatusOK, gin.H{
		"risk_acceptance":     updated,
		"revoked_assessments": revokedCount,
	})
}
