package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/reports"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/store"
)

func safeFilenameSlug(slug string, fallback uuid.UUID) string {
	var b strings.Builder
	for _, r := range slug {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return fallback.String()
	}
	return out
}

func parseBoolQuery(c *gin.Context, key string) (bool, bool) {
	raw := strings.TrimSpace(strings.ToLower(c.Query(key)))
	switch raw {
	case "", "false", "0":
		return false, true
	case "true", "1":
		return true, true
	default:
		fail(c, http.StatusBadRequest, "invalid_param", key+" must be true or false")
		return false, false
	}
}

func parseOptionalBoolQuery(c *gin.Context, key string) (*bool, bool) {
	if strings.TrimSpace(c.Query(key)) == "" {
		return nil, true
	}
	val, ok := parseBoolQuery(c, key)
	if !ok {
		return nil, false
	}
	return &val, true
}

func (s *Server) downloadProjectVEX(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseProjectAssessmentTarget(c, user.OrgID)
	if !ok {
		return
	}
	includeExpired, ok := parseBoolQuery(c, "include_expired")
	if !ok {
		return
	}
	ctx := c.Request.Context()
	project, err := s.Store.ProjectByID(ctx, user.OrgID, projectID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	assessments, err := s.Store.FindingAssessments(ctx, user.OrgID, projectID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	doc, err := reports.OpenVEX(project, assessments, includeExpired, time.Now().UTC())
	if err != nil {
		fail(c, http.StatusUnprocessableEntity, "vex_evidence_invalid", err.Error())
		return
	}
	filename := "hexu-vex-" + safeFilenameSlug(project.Slug, project.ID) + ".openvex.json"
	c.Header("Content-Disposition", "attachment; filename="+strconv.Quote(filename))
	c.Header("X-Hexu-VEX-Schema", reports.OpenVEXContext)
	c.Header("Cache-Control", "private, no-store")
	c.Data(http.StatusOK, "application/vnd.openvex+json", doc)
}

func (s *Server) projectReport(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "json")))
	if format != "json" && format != "csv" {
		fail(c, http.StatusBadRequest, "invalid_format", "format must be json or csv")
		return
	}
	download, ok := parseBoolQuery(c, "download")
	if !ok {
		return
	}
	ctx := c.Request.Context()
	project, err := s.Store.ProjectByID(ctx, user.OrgID, projectID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}

	var snapshotPtr *store.RepositorySnapshot
	snapshot, err := s.Store.LatestRepositorySnapshot(ctx, user.OrgID, projectID)
	if err == nil {
		snapshotPtr = &snapshot
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internalError(c, err)
		return
	}

	var depEvPtr *store.ScanEvidence
	var depReqPtr *store.ScanRequest
	var findings []store.ScanFinding
	var assessments map[string]store.FindingAssessment
	var intel map[string]store.FindingIntelligenceSummary

	depEv, err := s.Store.LatestScanEvidence(ctx, user.OrgID, projectID, string(scancontract.ScanDependencyVulnerabilities))
	if err == nil {
		depEvPtr = &depEv
		req, reqErr := s.Store.ScanRequestByID(ctx, user.OrgID, depEv.ScanRequestID)
		if reqErr != nil {
			s.internalError(c, reqErr)
			return
		}
		depReqPtr = &req
		if depEv.FindingCount > 0 {
			findings, err = s.Store.ScanFindings(ctx, user.OrgID, depEv.ScanRunID, depEv.FindingCount, 0)
			if err != nil {
				s.internalError(c, err)
				return
			}
			assessments, err = s.Store.FindingAssessmentsByFingerprint(ctx, user.OrgID, projectID)
			if err != nil {
				s.internalError(c, err)
				return
			}
			intel, err = s.Store.ScanFindingIntelligence(ctx, user.OrgID, depEv.ScanRunID)
			if err != nil {
				s.internalError(c, err)
				return
			}
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internalError(c, err)
		return
	}

	var sbomEvPtr *store.ScanEvidence
	var sbomReqPtr *store.ScanRequest
	sbomEv, err := s.Store.LatestScanEvidence(ctx, user.OrgID, projectID, string(scancontract.ScanSBOM))
	if err == nil {
		sbomEvPtr = &sbomEv
		req, reqErr := s.Store.ScanRequestByID(ctx, user.OrgID, sbomEv.ScanRequestID)
		if reqErr != nil {
			s.internalError(c, reqErr)
			return
		}
		sbomReqPtr = &req
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internalError(c, err)
		return
	}

	report := reports.BuildProjectReport(project, snapshotPtr, depEvPtr, depReqPtr, sbomEvPtr, sbomReqPtr, findings, assessments, intel, time.Now().UTC())
	slug := safeFilenameSlug(project.Slug, project.ID)
	c.Header("X-Hexu-Report-Schema", reports.ProjectReportSchema)
	c.Header("Cache-Control", "private, no-store")
	if format == "csv" {
		csvBytes, err := reports.ProjectReportCSV(report)
		if err != nil {
			s.internalError(c, err)
			return
		}
		c.Header("Content-Disposition", "attachment; filename="+strconv.Quote("hexu-report-"+slug+".csv"))
		c.Data(http.StatusOK, "text/csv; charset=utf-8", csvBytes)
		return
	}
	if download {
		c.Header("Content-Disposition", "attachment; filename="+strconv.Quote("hexu-report-"+slug+".json"))
	}
	c.JSON(http.StatusOK, report)
}

func (s *Server) portfolioReport(c *gin.Context) {
	user, _ := currentUser(c)
	download, ok := parseBoolQuery(c, "download")
	if !ok {
		return
	}
	report, err := s.Store.PortfolioReport(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.Header("X-Hexu-Report-Schema", report.Schema)
	c.Header("Cache-Control", "private, no-store")
	if download {
		c.Header("Content-Disposition", `attachment; filename="hexu-portfolio-report.json"`)
	}
	c.JSON(http.StatusOK, report)
}

func (s *Server) complianceReport(c *gin.Context) {
	user, _ := currentUser(c)
	profile := strings.ToLower(strings.TrimSpace(c.DefaultQuery("profile", "cra")))
	report, err := s.Store.ComplianceReport(c.Request.Context(), user.OrgID, profile)
	if err != nil {
		if strings.Contains(err.Error(), "unsupported compliance profile") {
			fail(c, http.StatusBadRequest, "invalid_profile", "profile must be one of cra, nis2, soc2, iso27001, ntia")
			return
		}
		s.internalError(c, err)
		return
	}
	c.Header("X-Hexu-Report-Schema", report.Schema)
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, report)
}
