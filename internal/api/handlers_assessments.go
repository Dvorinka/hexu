package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

var assessmentStates = map[string]bool{
	"under_investigation": true,
	"affected":            true,
	"fixed":               true,
	"not_affected":        true,
}

var assessmentJustifications = map[string]bool{
	"":                                    true,
	"component_not_present":               true,
	"vulnerable_code_not_present":         true,
	"vulnerable_code_not_in_execute_path": true,
	"vulnerable_code_cannot_be_controlled_by_adversary": true,
	"inline_mitigations_already_exist":                  true,
}

// findingFingerprint addresses one immutable finding identity independent of a
// scan-run row. Length prefixes make concatenation unambiguous.
func findingFingerprint(packagePURL, vulnerabilityID, sourcePath string) string {
	canonical := fmt.Sprintf("%d:%s\n%d:%s\n%d:%s\n", len(packagePURL), packagePURL, len(vulnerabilityID), vulnerabilityID, len(sourcePath), sourcePath)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func validAssessmentText(value string, max int) bool {
	return len(value) <= max && !strings.ContainsRune(value, '\x00')
}

func validateAssessmentInput(state, justification, detail, impact, action string) string {
	if !assessmentStates[state] {
		return "state must be under_investigation, affected, fixed, or not_affected"
	}
	if !assessmentJustifications[justification] {
		return "justification is not an OpenVEX justification supported by HEXU"
	}
	if state == "not_affected" && justification == "" {
		return "not_affected requires an explicit OpenVEX justification"
	}
	if state != "not_affected" && justification != "" {
		return "justification is valid only for not_affected assessments"
	}
	for value, max := range map[string]int{detail: 8000, impact: 8000, action: 8000} {
		if !validAssessmentText(value, max) {
			return "assessment text contains NUL or exceeds its size limit"
		}
	}
	return ""
}

type upsertAssessmentBody struct {
	VulnerabilityID string     `json:"vulnerability_id"`
	PackagePURL     string     `json:"package_purl"`
	SourcePath      string     `json:"source_path"`
	State           string     `json:"state"`
	Justification   string     `json:"justification"`
	Detail          string     `json:"detail"`
	ImpactStatement string     `json:"impact_statement"`
	ActionStatement string     `json:"action_statement"`
	ExpiresAt       *time.Time `json:"expires_at"`
}

func parseProjectAssessmentTarget(c *gin.Context, orgID uuid.UUID) (uuid.UUID, bool) {
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return uuid.Nil, false
	}
	return projectID, true
}

func (s *Server) listFindingAssessments(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseProjectAssessmentTarget(c, user.OrgID)
	if !ok {
		return
	}
	if _, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	rows, err := s.Store.FindingAssessments(c.Request.Context(), user.OrgID, projectID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"project_id": projectID, "assessments": rows})
}

// upsertFindingAssessment records a governed VEX judgment. It validates that
// matching scan evidence exists or existed, but does not require the finding to
// remain in the latest scan; otherwise a fixed finding could never be marked fixed.
func (s *Server) upsertFindingAssessment(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseProjectAssessmentTarget(c, user.OrgID)
	if !ok {
		return
	}
	if _, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	var body upsertAssessmentBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "assessment body must be valid json")
		return
	}
	body.VulnerabilityID = strings.TrimSpace(body.VulnerabilityID)
	body.PackagePURL = strings.TrimSpace(body.PackagePURL)
	body.SourcePath = strings.TrimSpace(body.SourcePath)
	body.State = strings.TrimSpace(body.State)
	body.Justification = strings.TrimSpace(body.Justification)
	if body.VulnerabilityID == "" || len(body.VulnerabilityID) > 256 || !strings.HasPrefix(body.PackagePURL, "pkg:") || len(body.PackagePURL) > 1024 || body.SourcePath == "" || len(body.SourcePath) > 1024 || strings.ContainsRune(body.VulnerabilityID+body.PackagePURL+body.SourcePath, '\x00') {
		fail(c, http.StatusBadRequest, "invalid_finding_identity", "vulnerability_id, package_purl, and source_path must form a bounded finding identity")
		return
	}
	if msg := validateAssessmentInput(body.State, body.Justification, body.Detail, body.ImpactStatement, body.ActionStatement); msg != "" {
		fail(c, http.StatusBadRequest, "invalid_assessment", msg)
		return
	}
	if body.ExpiresAt != nil && !body.ExpiresAt.After(time.Now().UTC()) {
		fail(c, http.StatusBadRequest, "invalid_expiry", "expires_at must be in the future")
		return
	}
	exists, err := s.Store.FindingEvidenceExists(c.Request.Context(), user.OrgID, projectID, body.PackagePURL, body.VulnerabilityID, body.SourcePath)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if !exists {
		fail(c, http.StatusNotFound, "finding_not_found", "no persisted scan evidence for this finding identity exists in the project")
		return
	}
	assessment, err := s.Store.UpsertFindingAssessment(c.Request.Context(), store.FindingAssessment{
		OrgID: user.OrgID, ProjectID: projectID,
		Fingerprint:     findingFingerprint(body.PackagePURL, body.VulnerabilityID, body.SourcePath),
		VulnerabilityID: body.VulnerabilityID, PackagePURL: body.PackagePURL, SourcePath: body.SourcePath,
		State: body.State, Justification: body.Justification, Detail: strings.TrimSpace(body.Detail),
		ImpactStatement: strings.TrimSpace(body.ImpactStatement), ActionStatement: strings.TrimSpace(body.ActionStatement),
		ExpiresAt: body.ExpiresAt, CreatedBy: &user.ID, UpdatedBy: &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "finding_assessment.upsert", assessment.Fingerprint)
	c.JSON(http.StatusOK, gin.H{"assessment": assessment})
}
