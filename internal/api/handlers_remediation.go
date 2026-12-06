package api

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/store"
)

type createRemediationPlanBody struct {
	Title                 string                           `json:"title"`
	Summary               string                           `json:"summary"`
	BaselineScanRequestID string                           `json:"baseline_scan_request_id"`
	UpdateRequestID       string                           `json:"update_request_id"`
	Items                 []store.RemediationPlanItemInput `json:"items"`
}

type verifyRemediationPlanBody struct {
	Engine        string `json:"engine"`
	ScanRequestID string `json:"scan_request_id"`
}

func (s *Server) listRemediationPlans(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	status := strings.TrimSpace(c.Query("status"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	plans, err := s.Store.RemediationPlans(c.Request.Context(), user.OrgID, projectID, status, limit)
	if err != nil {
		if strings.Contains(err.Error(), "unsupported remediation status") {
			fail(c, http.StatusBadRequest, "invalid_status", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"remediation_plans": plans})
}

func (s *Server) getRemediationPlan(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "remediation plan id must be a uuid")
		return
	}
	plan, items, err := s.Store.RemediationPlanByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "remediation plan not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if !s.ensureProjectPermission(c, user, plan.ProjectID, "read") {
		return
	}
	c.JSON(http.StatusOK, gin.H{"remediation_plan": plan, "items": items})
}

func (s *Server) createRemediationPlan(c *gin.Context) {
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

	var body createRemediationPlanBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	title := strings.TrimSpace(body.Title)
	summary := strings.TrimSpace(body.Summary)
	if title == "" || len(title) > 200 || strings.ContainsAny(title, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_title", "title must be 1-200 single-line characters")
		return
	}
	if len(summary) > 4000 || strings.ContainsRune(summary, 0) {
		fail(c, http.StatusBadRequest, "invalid_summary", "summary contains NUL bytes or exceeds 4000 characters")
		return
	}
	if len(body.Items) == 0 || len(body.Items) > 100 {
		fail(c, http.StatusBadRequest, "invalid_items", "remediation plan requires 1-100 baseline findings")
		return
	}

	seen := make(map[string]bool, len(body.Items))
	cleanItems := make([]store.RemediationPlanItemInput, 0, len(body.Items))
	for _, raw := range body.Items {
		item := store.RemediationPlanItemInput{
			VulnerabilityID: strings.TrimSpace(raw.VulnerabilityID),
			PackagePURL:     strings.TrimSpace(raw.PackagePURL),
			SourcePath:      strings.TrimSpace(raw.SourcePath),
			TargetVersion:   strings.TrimSpace(raw.TargetVersion),
		}
		if item.VulnerabilityID == "" || len(item.VulnerabilityID) > 256 ||
			!strings.HasPrefix(item.PackagePURL, "pkg:") || len(item.PackagePURL) > 1024 ||
			item.SourcePath == "" || len(item.SourcePath) > 1024 ||
			len(item.TargetVersion) > 256 ||
			strings.ContainsRune(item.VulnerabilityID+item.PackagePURL+item.SourcePath+item.TargetVersion, 0) {
			fail(c, http.StatusBadRequest, "invalid_item", "each remediation item requires valid vulnerability_id, pkg: purl, source_path, and optional bounded target_version")
			return
		}
		fp := store.FindingFingerprint(item.PackagePURL, item.VulnerabilityID, item.SourcePath)
		if seen[fp] {
			fail(c, http.StatusBadRequest, "duplicate_item", "remediation plan contains duplicate baseline finding")
			return
		}
		seen[fp] = true
		cleanItems = append(cleanItems, item)
	}

	var baselineScanReqID uuid.UUID
	if trimmedBaseline := strings.TrimSpace(body.BaselineScanRequestID); trimmedBaseline != "" {
		parsed, parseErr := uuid.Parse(trimmedBaseline)
		if parseErr != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "baseline_scan_request_id must be a uuid")
			return
		}
		baselineScanReqID = parsed
	} else {
		ev, evErr := s.Store.LatestScanEvidence(ctx, user.OrgID, projectID, string(scancontract.ScanDependencyVulnerabilities))
		if errors.Is(evErr, store.ErrNotFound) {
			fail(c, http.StatusConflict, "no_baseline_scan", "no completed dependency-vulnerabilities scan exists for this project")
			return
		}
		if evErr != nil {
			s.internalError(c, evErr)
			return
		}
		baselineScanReqID = ev.ScanRequestID
	}

	var updateReqID *uuid.UUID
	if trimmedUpd := strings.TrimSpace(body.UpdateRequestID); trimmedUpd != "" {
		parsed, parseErr := uuid.Parse(trimmedUpd)
		if parseErr != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "update_request_id must be a uuid")
			return
		}
		updateReqID = &parsed
	}

	stored, items, err := s.Store.CreateRemediationPlan(ctx, store.RemediationPlan{
		OrgID:                 user.OrgID,
		ProjectID:             projectID,
		Title:                 title,
		Summary:               summary,
		BaselineScanRequestID: baselineScanReqID,
		UpdateRequestID:       updateReqID,
		CreatedBy:             &user.ID,
		UpdatedBy:             &user.ID,
	}, cleanItems)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", err.Error())
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "conflict", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "remediation.created", stored.ID.String())
	c.JSON(http.StatusCreated, gin.H{"remediation_plan": stored, "items": items})
}

func (s *Server) queueRemediationUpdate(c *gin.Context) {
	user, _ := currentUser(c)
	planID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "remediation plan id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	plan, _, err := s.Store.RemediationPlanByID(ctx, user.OrgID, planID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "remediation plan not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if plan.Status == "verified" || plan.Status == "cancelled" {
		fail(c, http.StatusConflict, "invalid_state", "remediation plan is already "+plan.Status)
		return
	}

	var body queueUpdatePlanBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	upd, warnings, err := s.enqueueUpdatePlan(ctx, user.OrgID, plan.ProjectID, updatePlanInput{
		EngineVersion:  body.EngineVersion,
		Policy:         body.Policy,
		Grouping:       body.Grouping,
		IdempotencyKey: "rem-upd-" + plan.ID.String() + "-" + uuid.NewString(),
		RequestedBy:    &user.ID,
	})
	if err != nil {
		var planErr *updatePlanError
		if errors.As(err, &planErr) {
			fail(c, planErr.status, planErr.code, planErr.message)
			return
		}
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "duplicate_update_request", "update request idempotency key already exists")
			return
		}
		s.internalError(c, err)
		return
	}

	updated, err := s.Store.AttachRemediationUpdateRequest(ctx, user.OrgID, plan.ID, upd.ID, &user.ID)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", err.Error())
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "remediation.update_queued", updated.ID.String()+":"+upd.ID.String())
	c.JSON(http.StatusCreated, gin.H{"remediation_plan": updated, "update_request": upd, "sanitization_warnings": warnings})
}

func (s *Server) verifyRemediationPlan(c *gin.Context) {
	user, _ := currentUser(c)
	planID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "remediation plan id must be a uuid")
		return
	}
	ctx := c.Request.Context()
	plan, _, err := s.Store.RemediationPlanByID(ctx, user.OrgID, planID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "remediation plan not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if plan.Status == "verified" || plan.Status == "cancelled" {
		fail(c, http.StatusConflict, "invalid_state", "cannot verify a "+plan.Status+" remediation plan")
		return
	}

	var body verifyRemediationPlanBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}

	if strings.TrimSpace(body.ScanRequestID) == "" {
		scanReq, startErr, qErr := s.queueProjectScanRequest(
			ctx, user, plan.ProjectID,
			scancontract.ScanDependencyVulnerabilities,
			body.Engine,
			"remediation-verify-"+plan.ID.String()+"-"+uuid.NewString(),
		)
		if startErr != nil {
			writeScanStartError(c, startErr)
			return
		}
		if qErr != nil {
			s.internalError(c, qErr)
			return
		}
		updated, items, attachErr := s.Store.AttachRemediationVerificationScan(ctx, user.OrgID, plan.ID, scanReq.ID, &user.ID)
		if attachErr != nil {
			if errors.Is(attachErr, store.ErrConflict) {
				fail(c, http.StatusConflict, "invalid_state", attachErr.Error())
				return
			}
			s.internalError(c, attachErr)
			return
		}
		s.Store.Audit(ctx, user.OrgID, &user.ID, "remediation.verification_queued", updated.ID.String()+":"+scanReq.ID.String())
		c.JSON(http.StatusAccepted, gin.H{"remediation_plan": updated, "items": items, "scan_request": scanReq})
		return
	}

	scanReqID, err := uuid.Parse(strings.TrimSpace(body.ScanRequestID))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "scan_request_id must be a uuid")
		return
	}
	updated, items, err := s.Store.AttachRemediationVerificationScan(ctx, user.OrgID, plan.ID, scanReqID, &user.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", err.Error())
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	scanReq, err := s.Store.ScanRequestByID(ctx, user.OrgID, scanReqID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	event := "remediation.verification_linked"
	status := http.StatusAccepted
	if updated.Status != "verifying" {
		status = http.StatusOK
		if updated.Status == "verified" {
			event = "remediation.verified"
		}
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, event, updated.ID.String()+":"+scanReq.ID.String())
	c.JSON(status, gin.H{"remediation_plan": updated, "items": items, "scan_request": scanReq})
}

func (s *Server) cancelRemediationPlan(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "remediation plan id must be a uuid")
		return
	}
	updated, err := s.Store.CancelRemediationPlan(c.Request.Context(), user.OrgID, id, &user.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "remediation plan not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "invalid_state", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "remediation.cancelled", id.String())
	c.JSON(http.StatusOK, gin.H{"remediation_plan": updated})
}
