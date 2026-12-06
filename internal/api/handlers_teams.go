package api

import (
	"errors"
	"net/http"
	"net/mail"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/store"
)

var teamSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

type createOrgMemberBody struct {
	Email    string `json:"email"`
	Name     string `json:"name"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

type updateOrgMemberRoleBody struct {
	Role string `json:"role"`
}

type createTeamBody struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
}

type upsertTeamMemberBody struct {
	Role string `json:"role"`
}

type upsertTeamProjectGrantBody struct {
	Permission string `json:"permission"`
}

func slugifyTeamName(name string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 63 {
			break
		}
	}
	return strings.TrimRight(b.String(), "-")
}

func (s *Server) listOrgMembers(c *gin.Context) {
	user, _ := currentUser(c)
	members, err := s.Store.OrgMembers(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"members": members})
}

func (s *Server) createOrgMember(c *gin.Context) {
	user, _ := currentUser(c)
	var body createOrgMemberBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "member body must be valid json")
		return
	}

	email := strings.ToLower(strings.TrimSpace(body.Email))
	name := strings.TrimSpace(body.Name)
	role := strings.TrimSpace(body.Role)
	if role == "" {
		role = "member"
	}
	if len(email) < 3 || len(email) > 254 || strings.ContainsAny(email, " \t\r\n\x00") || !strings.Contains(email, ".") {
		fail(c, http.StatusBadRequest, "invalid_email", "a valid email address is required")
		return
	}
	parsedMail, err := mail.ParseAddress(email)
	if err != nil || parsedMail.Address != email {
		fail(c, http.StatusBadRequest, "invalid_email", "a valid email address is required")
		return
	}
	if name == "" || len(name) > 120 || strings.ContainsAny(name, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_name", "name must be 1-120 single-line characters")
		return
	}
	if len(body.Password) < 8 || len(body.Password) > 128 || strings.ContainsRune(body.Password, 0) {
		fail(c, http.StatusBadRequest, "invalid_password", "password must be 8-128 characters without NUL bytes")
		return
	}
	if role != "member" && role != "admin" {
		fail(c, http.StatusBadRequest, "invalid_role", "role must be member or admin")
		return
	}

	pwHash, err := auth.HashPassword(body.Password)
	if err != nil {
		s.internalError(c, err)
		return
	}
	created, err := s.Store.CreateOrgMember(c.Request.Context(), user.OrgID, email, name, pwHash, role)
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "already_exists", "an account with that email already exists")
			return
		}
		s.internalError(c, err)
		return
	}

	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "org.member_created", created.UserID.String()+":"+created.Role)
	c.JSON(http.StatusCreated, gin.H{"member": created})
}

func (s *Server) updateOrgMemberRole(c *gin.Context) {
	user, _ := currentUser(c)
	targetID, err := uuid.Parse(c.Param("user_id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "user_id must be a uuid")
		return
	}
	var body updateOrgMemberRoleBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "role body must be valid json")
		return
	}
	role := strings.TrimSpace(body.Role)
	if role != "member" && role != "admin" && role != "owner" {
		fail(c, http.StatusBadRequest, "invalid_role", "role must be member, admin, or owner")
		return
	}

	updated, err := s.Store.UpdateOrgMemberRole(c.Request.Context(), user.OrgID, targetID, user.Role, role)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "organization member not found")
			return
		}
		if errors.Is(err, store.ErrForbidden) {
			fail(c, http.StatusForbidden, "forbidden", err.Error())
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "role_conflict", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}

	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "org.member_role_updated", updated.UserID.String()+":"+updated.Role)
	c.JSON(http.StatusOK, gin.H{"member": updated})
}

func (s *Server) listTeams(c *gin.Context) {
	user, _ := currentUser(c)
	teams, err := s.Store.Teams(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"teams": teams})
}

func (s *Server) createTeam(c *gin.Context) {
	user, _ := currentUser(c)
	var body createTeamBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "team body must be valid json")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" || len(name) > 120 || strings.ContainsAny(name, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_name", "team name must be 1-120 single-line characters")
		return
	}
	slug := strings.TrimSpace(body.Slug)
	if slug == "" {
		slug = slugifyTeamName(name)
	}
	if !teamSlugPattern.MatchString(slug) {
		fail(c, http.StatusBadRequest, "invalid_slug", "team slug must match lowercase alphanumeric/hyphen identifier rules (1-63 chars)")
		return
	}
	desc := strings.TrimSpace(body.Description)
	if len(desc) > 1000 || strings.ContainsRune(desc, 0) {
		fail(c, http.StatusBadRequest, "invalid_description", "description contains NUL or exceeds 1000 characters")
		return
	}

	team, err := s.Store.CreateTeam(c.Request.Context(), user.OrgID, slug, name, desc, &user.ID)
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "already_exists", "team slug already exists in this organization")
			return
		}
		s.internalError(c, err)
		return
	}

	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "team.created", team.ID.String()+":"+team.Slug)
	c.JSON(http.StatusCreated, gin.H{"team": team})
}

func (s *Server) getTeam(c *gin.Context) {
	user, _ := currentUser(c)
	teamID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "team id must be a uuid")
		return
	}
	team, members, grants, err := s.Store.TeamByID(c.Request.Context(), user.OrgID, teamID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "team not found")
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"team":           team,
		"members":        members,
		"project_grants": grants,
	})
}

func (s *Server) deleteTeam(c *gin.Context) {
	user, _ := currentUser(c)
	teamID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "team id must be a uuid")
		return
	}
	if err := s.Store.DeleteTeam(c.Request.Context(), user.OrgID, teamID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "team not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "team.deleted", teamID.String())
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (s *Server) upsertTeamMember(c *gin.Context) {
	user, _ := currentUser(c)
	teamID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "team id must be a uuid")
		return
	}
	targetUserID, err := uuid.Parse(c.Param("user_id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "user_id must be a uuid")
		return
	}
	var body upsertTeamMemberBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "team member body must be valid json")
		return
	}
	role := strings.TrimSpace(body.Role)
	if role == "" {
		role = "member"
	}
	if role != "member" && role != "maintainer" {
		fail(c, http.StatusBadRequest, "invalid_role", "team role must be member or maintainer")
		return
	}

	member, err := s.Store.UpsertTeamMember(c.Request.Context(), user.OrgID, teamID, targetUserID, role)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "team.member_upserted", teamID.String()+":"+targetUserID.String())
	c.JSON(http.StatusOK, gin.H{"member": member})
}

func (s *Server) removeTeamMember(c *gin.Context) {
	user, _ := currentUser(c)
	teamID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "team id must be a uuid")
		return
	}
	targetUserID, err := uuid.Parse(c.Param("user_id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "user_id must be a uuid")
		return
	}
	if err := s.Store.RemoveTeamMember(c.Request.Context(), user.OrgID, teamID, targetUserID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "team membership not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "team.member_removed", teamID.String()+":"+targetUserID.String())
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (s *Server) upsertTeamProjectGrant(c *gin.Context) {
	user, _ := currentUser(c)
	teamID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "team id must be a uuid")
		return
	}
	projectID, err := uuid.Parse(c.Param("project_id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project_id must be a uuid")
		return
	}
	var body upsertTeamProjectGrantBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "project grant body must be valid json")
		return
	}
	perm := strings.TrimSpace(body.Permission)
	if perm != "read" && perm != "triage" && perm != "maintain" {
		fail(c, http.StatusBadRequest, "invalid_permission", "permission must be read, triage, or maintain")
		return
	}

	grant, err := s.Store.UpsertTeamProjectGrant(c.Request.Context(), user.OrgID, teamID, projectID, perm, &user.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "team.project_grant_upserted", teamID.String()+":"+projectID.String()+":"+perm)
	c.JSON(http.StatusOK, gin.H{"grant": grant})
}

func (s *Server) deleteTeamProjectGrant(c *gin.Context) {
	user, _ := currentUser(c)
	teamID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "team id must be a uuid")
		return
	}
	projectID, err := uuid.Parse(c.Param("project_id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project_id must be a uuid")
		return
	}
	if err := s.Store.DeleteTeamProjectGrant(c.Request.Context(), user.OrgID, teamID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "team repository grant not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "team.project_grant_deleted", teamID.String()+":"+projectID.String())
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}
