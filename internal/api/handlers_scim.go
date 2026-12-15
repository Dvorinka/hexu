package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/store"
)

const (
	scimUserSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimListSchema  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimErrSchema   = "urn:ietf:params:scim:api:messages:2.0:Error"
	ctxSCIMOrg      = "hexu.scim_org_id"
)

// --- Bearer middleware ---

func scimFail(c *gin.Context, status int, detail string) {
	c.Header("Content-Type", "application/scim+json")
	c.AbortWithStatusJSON(status, gin.H{
		"schemas": []string{scimErrSchema},
		"status":  strconv.Itoa(status),
		"detail":  detail,
	})
}

func (s *Server) requireSCIMToken() gin.HandlerFunc {
	return func(c *gin.Context) {
		tok := bearer(c)
		if tok == "" || !strings.HasPrefix(tok, "hexu_scim_") {
			scimFail(c, http.StatusUnauthorized, "SCIM bearer token is required")
			return
		}
		rec, err := s.Store.SCIMTokenByHash(c.Request.Context(), auth.HashToken(tok))
		if errors.Is(err, store.ErrNotFound) {
			scimFail(c, http.StatusUnauthorized, "SCIM bearer token is invalid or revoked")
			return
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
		_ = s.Store.TouchSCIMToken(c.Request.Context(), rec.ID)
		c.Set(ctxSCIMOrg, rec.OrgID)
		c.Next()
	}
}

func scimOrg(c *gin.Context) uuid.UUID {
	v, _ := c.Get(ctxSCIMOrg)
	id, _ := v.(uuid.UUID)
	return id
}

func scimJSON(c *gin.Context, status int, payload any) {
	c.Header("Content-Type", "application/scim+json")
	c.JSON(status, payload)
}

// --- Admin token CRUD ---

func (s *Server) listSCIMTokenAdmin(c *gin.Context) {
	user, _ := currentUser(c)
	tokens, err := s.Store.ListSCIMToken(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"tokens": tokens})
}

type createSCIMTokenRequest struct {
	Name string `json:"name"`
}

func (s *Server) createSCIMTokenAdmin(c *gin.Context) {
	user, _ := currentUser(c)
	var req createSCIMTokenRequest
	_ = c.ShouldBindJSON(&req)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "SCIM provisioning token"
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		s.internalError(c, err)
		return
	}
	plain := "hexu_scim_" + base64.RawURLEncoding.EncodeToString(raw)
	rec, err := s.Store.CreateSCIMToken(c.Request.Context(), user.OrgID, name, auth.HashToken(plain), auth.TokenPrefix(plain), &user.ID)
	if errors.Is(err, store.ErrExists) {
		fail(c, http.StatusConflict, "exists", "SCIM token collision, retry")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "auth.scim_token.create", name)
	c.JSON(http.StatusCreated, gin.H{"token": plain, "scim_token": rec})
}

func (s *Server) deleteSCIMTokenAdmin(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "token id must be a uuid")
		return
	}
	if err := s.Store.RevokeSCIMToken(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "SCIM token not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "auth.scim_token.revoke", id.String())
	c.Status(http.StatusNoContent)
}

// --- SCIM mapping helpers ---

func scimUserJSON(u store.SCIMUserRecord) map[string]any {
	given, family := splitName(u.Name)
	emails := []any{map[string]any{"value": u.Email, "primary": true, "type": "work"}}
	m := map[string]any{
		"schemas":     []string{scimUserSchema},
		"id":          u.ID.String(),
		"userName":    u.Email,
		"displayName": u.Name,
		"name": map[string]any{
			"formatted":  u.Name,
			"givenName":  given,
			"familyName": family,
		},
		"emails": emails,
		"active": u.Active(),
		"meta": map[string]any{
			"resourceType": "User",
			"created":      u.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
			"lastModified": u.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
			"location":     "/Users/" + u.ID.String(),
		},
	}
	return m
}

func splitName(name string) (string, string) {
	parts := strings.Fields(name)
	if len(parts) == 0 {
		return "", ""
	}
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], strings.Join(parts[1:], " ")
}

func scimGroupJSON(g store.SCIMGroupRecord) map[string]any {
	members := make([]any, 0, len(g.MemberIDs))
	for _, id := range g.MemberIDs {
		members = append(members, map[string]any{"value": id.String(), "$ref": "/Users/" + id.String()})
	}
	return map[string]any{
		"schemas":     []string{scimGroupSchema},
		"id":          g.Team.ID.String(),
		"displayName": g.Team.Name,
		"members":     members,
		"meta": map[string]any{
			"resourceType": "Group",
			"created":      g.Team.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
			"lastModified": g.Team.UpdatedAt.Format("2006-01-02T15:04:05Z07:00"),
			"location":     "/Groups/" + g.Team.ID.String(),
		},
	}
}

var scimFilterRe = regexp.MustCompile(`(?i)userName\s+eq\s+"([^"]*)"`)

func scimPagination(c *gin.Context) (int, int) {
	start := 1
	if v := c.Query("startIndex"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 {
			start = n
		}
	}
	count := 100
	if v := c.Query("count"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			count = n
		}
	}
	return start, count
}

func scimListResponse(c *gin.Context, resources []any, total, start, count int) {
	scimJSON(c, http.StatusOK, map[string]any{
		"schemas":      []string{scimListSchema},
		"totalResults": total,
		"startIndex":   start,
		"itemsPerPage": len(resources),
		"Resources":    resources,
	})
	_ = count
}

// --- ServiceProviderConfig ---

func (s *Server) scimServiceProviderConfig(c *gin.Context) {
	scimJSON(c, http.StatusOK, map[string]any{
		"schemas":          []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"documentationUri": "",
		"patch":            map[string]any{"supported": true},
		"bulk":             map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           map[string]any{"supported": true, "maxResults": 200},
		"changePassword":   map[string]any{"supported": false},
		"sort":             map[string]any{"supported": false},
		"etag":             map[string]any{"supported": false},
		"authenticationSchemes": []any{
			map[string]any{"type": "oauthbearertoken", "name": "OAuth Bearer Token", "description": "HEXU SCIM token (hexu_scim_...)"},
		},
		"meta": map[string]any{"resourceType": "ServiceProviderConfig", "location": "/ServiceProviderConfig"},
	})
}

// --- Users ---

type scimUserInput struct {
	UserName    string          `json:"userName"`
	DisplayName string          `json:"displayName"`
	Name        json.RawMessage `json:"name"`
	Emails      json.RawMessage `json:"emails"`
	Active      *bool           `json:"active"`
	Password    string          `json:"password"`
}

func scimNameFromRaw(raw json.RawMessage, displayName string) string {
	if displayName != "" {
		return displayName
	}
	if len(raw) == 0 {
		return ""
	}
	var n struct {
		Formatted  string `json:"formatted"`
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	}
	if err := json.Unmarshal(raw, &n); err == nil {
		if n.Formatted != "" {
			return n.Formatted
		}
		return strings.TrimSpace(n.GivenName + " " + n.FamilyName)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return ""
}

func scimEmailFromRaw(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var arr []struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(raw, &arr); err == nil && len(arr) > 0 {
		return arr[0].Value
	}
	var strs []string
	if err := json.Unmarshal(raw, &strs); err == nil && len(strs) > 0 {
		return strs[0]
	}
	return ""
}

func (s *Server) scimListUsers(c *gin.Context) {
	orgID := scimOrg(c)
	filter := ""
	if m := scimFilterRe.FindStringSubmatch(c.Query("filter")); m != nil {
		filter = m[1]
	}
	start, count := scimPagination(c)
	users, total, err := s.Store.SCIMUsers(c.Request.Context(), orgID, filter, start, count)
	if err != nil {
		s.internalError(c, err)
		return
	}
	resources := make([]any, 0, len(users))
	for _, u := range users {
		resources = append(resources, scimUserJSON(u))
	}
	scimListResponse(c, resources, total, start, count)
}

func (s *Server) scimCreateUser(c *gin.Context) {
	orgID := scimOrg(c)
	var in scimUserInput
	if err := c.ShouldBindJSON(&in); err != nil {
		scimFail(c, http.StatusBadRequest, "invalid user payload")
		return
	}
	email := strings.ToLower(strings.TrimSpace(in.UserName))
	if email == "" {
		email = strings.ToLower(strings.TrimSpace(scimEmailFromRaw(in.Emails)))
	}
	if email == "" || !strings.Contains(email, "@") {
		scimFail(c, http.StatusBadRequest, "userName (email) is required")
		return
	}
	if _, err := s.Store.SCIMUserByEmail(c.Request.Context(), orgID, email); err == nil {
		scimFail(c, http.StatusConflict, "user already exists")
		return
	}
	name := scimNameFromRaw(in.Name, in.DisplayName)
	if name == "" {
		name = email
	}
	pw := in.Password
	if pw == "" {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		pw = string(b)
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.internalError(c, err)
		return
	}
	user, err := s.Store.JITProvisionUser(c.Request.Context(), orgID, email, name, hash, "member")
	if errors.Is(err, store.ErrExists) {
		scimFail(c, http.StatusConflict, "user already exists")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	rec := store.SCIMUserRecord{ID: user.ID, Email: user.Email, Name: user.Name, CreatedAt: user.CreatedAt}
	if in.Active != nil && !*in.Active {
		_ = s.Store.DeactivateSCIMUser(c.Request.Context(), orgID, user.ID, false)
		if r2, err := s.Store.SCIMUserByID(c.Request.Context(), orgID, user.ID); err == nil {
			rec = r2
		}
	}
	c.Header("Location", "/Users/"+user.ID.String())
	scimJSON(c, http.StatusCreated, scimUserJSON(rec))
}

func (s *Server) scimGetUser(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		scimFail(c, http.StatusBadRequest, "invalid user id")
		return
	}
	u, err := s.Store.SCIMUserByID(c.Request.Context(), scimOrg(c), id)
	if errors.Is(err, store.ErrNotFound) {
		scimFail(c, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	scimJSON(c, http.StatusOK, scimUserJSON(u))
}

func (s *Server) scimPutUser(c *gin.Context) {
	orgID := scimOrg(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		scimFail(c, http.StatusBadRequest, "invalid user id")
		return
	}
	var in scimUserInput
	if err := c.ShouldBindJSON(&in); err != nil {
		scimFail(c, http.StatusBadRequest, "invalid user payload")
		return
	}
	email := strings.ToLower(strings.TrimSpace(in.UserName))
	if email == "" {
		email = strings.ToLower(strings.TrimSpace(scimEmailFromRaw(in.Emails)))
	}
	name := scimNameFromRaw(in.Name, in.DisplayName)
	updated, err := s.Store.UpdateSCIMUserProfile(c.Request.Context(), orgID, id, email, name)
	if errors.Is(err, store.ErrNotFound) {
		scimFail(c, http.StatusNotFound, "user not found")
		return
	}
	if errors.Is(err, store.ErrExists) {
		scimFail(c, http.StatusConflict, "userName already in use")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	scimJSON(c, http.StatusOK, scimUserJSON(updated))
}

type scimPatchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

type scimPatchRequest struct {
	Operations []scimPatchOp `json:"Operations"`
	Schemas    []string      `json:"schemas"`
}

func rawBool(raw json.RawMessage) (bool, bool) {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b, true
	}
	return false, false
}

func rawString(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return ""
}

func (s *Server) scimPatchUser(c *gin.Context) {
	orgID := scimOrg(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		scimFail(c, http.StatusBadRequest, "invalid user id")
		return
	}
	current, err := s.Store.SCIMUserByID(c.Request.Context(), orgID, id)
	if errors.Is(err, store.ErrNotFound) {
		scimFail(c, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	var req scimPatchRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		scimFail(c, http.StatusBadRequest, "invalid PATCH payload")
		return
	}
	email := current.Email
	name := current.Name
	var active *bool
	for _, op := range req.Operations {
		opName := strings.ToLower(op.Op)
		path := strings.TrimSpace(op.Path)
		lpath := strings.ToLower(path)
		switch {
		case lpath == "active":
			if opName == "remove" {
				v := false
				active = &v
			} else if v, ok := rawBool(op.Value); ok {
				vv := v
				active = &vv
			}
		case lpath == "displayname":
			if opName != "remove" {
				name = rawString(op.Value)
			}
		case lpath == "name":
			if got := scimNameFromRaw(op.Value, ""); got != "" {
				name = got
			}
		case lpath == "username":
			if opName != "remove" {
				email = strings.ToLower(strings.TrimSpace(rawString(op.Value)))
			}
		case strings.HasPrefix(lpath, "emails"):
			if opName == "remove" {
				continue
			}
			if got := scimEmailFromRaw(op.Value); got != "" {
				email = strings.ToLower(strings.TrimSpace(got))
			} else if got := rawString(op.Value); got != "" {
				email = strings.ToLower(strings.TrimSpace(got))
			}
		default:
			// Unsupported paths are ignored per tolerant PATCH handling, except
			// unknown ops.
			if opName != "add" && opName != "replace" && opName != "remove" {
				scimFail(c, http.StatusBadRequest, fmt.Sprintf("unsupported op %q", op.Op))
				return
			}
		}
	}
	updated := current
	if email != current.Email || name != current.Name {
		u2, err := s.Store.UpdateSCIMUserProfile(c.Request.Context(), orgID, id, email, name)
		if errors.Is(err, store.ErrExists) {
			scimFail(c, http.StatusConflict, "userName already in use")
			return
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
		updated = u2
	}
	if active != nil {
		if !*active {
			if err := s.Store.DeactivateSCIMUser(c.Request.Context(), orgID, id, false); err != nil {
				s.internalError(c, err)
				return
			}
		} else {
			u2, err := s.Store.ReactivateSCIMUser(c.Request.Context(), orgID, id)
			if err != nil {
				s.internalError(c, err)
				return
			}
			updated = u2
		}
		if u3, err := s.Store.SCIMUserByID(c.Request.Context(), orgID, id); err == nil {
			updated = u3
		}
	}
	scimJSON(c, http.StatusOK, scimUserJSON(updated))
}

func (s *Server) scimDeleteUser(c *gin.Context) {
	orgID := scimOrg(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		scimFail(c, http.StatusBadRequest, "invalid user id")
		return
	}
	if err := s.Store.DeactivateSCIMUser(c.Request.Context(), orgID, id, true); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			scimFail(c, http.StatusNotFound, "user not found")
			return
		}
		s.internalError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// --- Groups ---

func slugifySCIM(name string) string {
	name = strings.ToLower(name)
	var b strings.Builder
	for _, ch := range name {
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteRune(ch)
		} else if ch == '-' || ch == '_' || ch == ' ' {
			b.WriteRune('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > 40 {
		s = s[:40]
	}
	if s == "" {
		s = "group"
	}
	return s + "-" + uuid.NewString()[:6]
}

type scimGroupInput struct {
	DisplayName string          `json:"displayName"`
	Members     json.RawMessage `json:"members"`
}

func scimMemberIDs(raw json.RawMessage) []uuid.UUID {
	if len(raw) == 0 {
		return nil
	}
	var arr []struct {
		Value string `json:"value"`
	}
	var out []uuid.UUID
	if err := json.Unmarshal(raw, &arr); err == nil {
		for _, m := range arr {
			if id, err := uuid.Parse(m.Value); err == nil {
				out = append(out, id)
			}
		}
	}
	return out
}

func (s *Server) scimListGroups(c *gin.Context) {
	orgID := scimOrg(c)
	start, count := scimPagination(c)
	groups, total, err := s.Store.SCIMGroups(c.Request.Context(), orgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	resources := []any{}
	for i, g := range groups {
		if start > 1 && i+1 < start {
			continue
		}
		if count >= 0 && len(resources) >= count {
			break
		}
		resources = append(resources, scimGroupJSON(g))
	}
	scimListResponse(c, resources, total, start, count)
}

func (s *Server) scimCreateGroup(c *gin.Context) {
	orgID := scimOrg(c)
	var in scimGroupInput
	if err := c.ShouldBindJSON(&in); err != nil {
		scimFail(c, http.StatusBadRequest, "invalid group payload")
		return
	}
	if strings.TrimSpace(in.DisplayName) == "" {
		scimFail(c, http.StatusBadRequest, "displayName is required")
		return
	}
	team, err := s.Store.CreateTeam(c.Request.Context(), orgID, slugifySCIM(in.DisplayName), in.DisplayName, "", nil)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if ids := scimMemberIDs(in.Members); len(ids) > 0 {
		_ = s.Store.SetSCIMGroupMembers(c.Request.Context(), orgID, team.ID, ids)
	}
	g, err := s.Store.SCIMGroupByID(c.Request.Context(), orgID, team.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.Header("Location", "/Groups/"+team.ID.String())
	scimJSON(c, http.StatusCreated, scimGroupJSON(g))
}

func (s *Server) scimGetGroup(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		scimFail(c, http.StatusBadRequest, "invalid group id")
		return
	}
	g, err := s.Store.SCIMGroupByID(c.Request.Context(), scimOrg(c), id)
	if errors.Is(err, store.ErrNotFound) {
		scimFail(c, http.StatusNotFound, "group not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	scimJSON(c, http.StatusOK, scimGroupJSON(g))
}

func (s *Server) scimPutGroup(c *gin.Context) {
	orgID := scimOrg(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		scimFail(c, http.StatusBadRequest, "invalid group id")
		return
	}
	var in scimGroupInput
	if err := c.ShouldBindJSON(&in); err != nil {
		scimFail(c, http.StatusBadRequest, "invalid group payload")
		return
	}
	if _, err := s.Store.UpdateSCIMTokenName(c.Request.Context(), orgID, id, in.DisplayName, ""); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			scimFail(c, http.StatusNotFound, "group not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if in.Members != nil {
		if err := s.Store.SetSCIMGroupMembers(c.Request.Context(), orgID, id, scimMemberIDs(in.Members)); err != nil {
			s.internalError(c, err)
			return
		}
	}
	g, err := s.Store.SCIMGroupByID(c.Request.Context(), orgID, id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	scimJSON(c, http.StatusOK, scimGroupJSON(g))
}

func (s *Server) scimPatchGroup(c *gin.Context) {
	orgID := scimOrg(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		scimFail(c, http.StatusBadRequest, "invalid group id")
		return
	}
	current, err := s.Store.SCIMGroupByID(c.Request.Context(), orgID, id)
	if errors.Is(err, store.ErrNotFound) {
		scimFail(c, http.StatusNotFound, "group not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	var req scimPatchRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		scimFail(c, http.StatusBadRequest, "invalid PATCH payload")
		return
	}
	members := append([]uuid.UUID{}, current.MemberIDs...)
	name := current.Team.Name
	for _, op := range req.Operations {
		opName := strings.ToLower(op.Op)
		lpath := strings.ToLower(strings.TrimSpace(op.Path))
		switch {
		case lpath == "displayname":
			if opName != "remove" {
				name = rawString(op.Value)
			}
		case lpath == "members" || strings.HasPrefix(lpath, "members["):
			ids := scimMemberIDs(op.Value)
			switch opName {
			case "replace":
				members = ids
			case "add":
				members = appendUniqueUUID(members, ids...)
			case "remove":
				// Value may be [{value:id}] or a single string path filter; handle list form.
				if len(ids) == 0 {
					if v := rawString(op.Value); v != "" {
						if parsed, err := uuid.Parse(v); err == nil {
							ids = []uuid.UUID{parsed}
						}
					}
				}
				members = removeUUIDs(members, ids...)
			}
		default:
			// ignore unknown paths tolerantly
		}
	}
	if name != current.Team.Name {
		if _, err := s.Store.UpdateSCIMTokenName(c.Request.Context(), orgID, id, name, current.Team.Description); err != nil {
			s.internalError(c, err)
			return
		}
	}
	if err := s.Store.SetSCIMGroupMembers(c.Request.Context(), orgID, id, members); err != nil {
		s.internalError(c, err)
		return
	}
	g, err := s.Store.SCIMGroupByID(c.Request.Context(), orgID, id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	scimJSON(c, http.StatusOK, scimGroupJSON(g))
}

func appendUniqueUUID(list []uuid.UUID, ids ...uuid.UUID) []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	for _, id := range list {
		seen[id] = true
	}
	for _, id := range ids {
		if !seen[id] {
			list = append(list, id)
			seen[id] = true
		}
	}
	return list
}

func removeUUIDs(list []uuid.UUID, ids ...uuid.UUID) []uuid.UUID {
	rm := map[uuid.UUID]bool{}
	for _, id := range ids {
		rm[id] = true
	}
	out := list[:0]
	for _, id := range list {
		if !rm[id] {
			out = append(out, id)
		}
	}
	return out
}

func (s *Server) scimDeleteGroup(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		scimFail(c, http.StatusBadRequest, "invalid group id")
		return
	}
	if err := s.Store.DeleteTeam(c.Request.Context(), scimOrg(c), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			scimFail(c, http.StatusNotFound, "group not found")
			return
		}
		s.internalError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
