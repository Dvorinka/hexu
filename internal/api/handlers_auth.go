package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/store"
)

const maxAuthBodyBytes int64 = 16 << 10

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) authenticatePassword(c *gin.Context, rawEmail, password string) (store.User, bool) {
	email := strings.ToLower(strings.TrimSpace(rawEmail))
	key := c.ClientIP() + "|" + email
	if s.limiter != nil && !s.limiter.allow(key) {
		fail(c, http.StatusTooManyRequests, "rate_limited", "too many login attempts; try again later")
		return store.User{}, false
	}
	if len(password) > auth.MaxPasswordBytes {
		if s.limiter != nil {
			s.limiter.record(key)
		}
		fail(c, http.StatusUnauthorized, "invalid_credentials", "email or password is incorrect")
		return store.User{}, false
	}
	user, err := s.Store.UserByEmail(c.Request.Context(), email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_ = auth.VerifyDummyPassword(password)
			if s.limiter != nil {
				s.limiter.record(key)
			}
			fail(c, http.StatusUnauthorized, "invalid_credentials", "email or password is incorrect")
			return store.User{}, false
		}
		s.internalError(c, err)
		return store.User{}, false
	}
	if !auth.VerifyPassword(user.PasswordHash, password) {
		if s.limiter != nil {
			s.limiter.record(key)
		}
		fail(c, http.StatusUnauthorized, "invalid_credentials", "email or password is incorrect")
		return store.User{}, false
	}
	if s.limiter != nil {
		s.limiter.reset(key)
	}
	return user, true
}

func (s *Server) login(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes)
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "email and password are required")
		return
	}
	user, ok := s.authenticatePassword(c, req.Email, req.Password)
	if !ok {
		return
	}
	token, hash, err := auth.NewToken("")
	if err != nil {
		s.internalError(c, err)
		return
	}
	expires := time.Now().Add(s.Cfg.SessionTTL)
	if err := s.Store.CreateSession(c.Request.Context(), user.ID, hash, expires); err != nil {
		s.internalError(c, err)
		return
	}
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(auth.SessionCookie, token, int(s.Cfg.SessionTTL.Seconds()), "/", "", s.Cfg.Env == "production", true)
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "auth.login", user.Email)
	c.JSON(http.StatusOK, gin.H{"user": user, "expires_at": expires})
}

func (s *Server) logout(c *gin.Context) {
	if cookie, err := c.Cookie(auth.SessionCookie); err == nil && cookie != "" {
		_ = s.Store.DeleteSession(c.Request.Context(), auth.HashToken(cookie))
	}
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(auth.SessionCookie, "", -1, "/", "", s.Cfg.Env == "production", true)
	c.Status(http.StatusNoContent)
}

func (s *Server) me(c *gin.Context) {
	user, _ := currentUser(c)
	c.JSON(http.StatusOK, gin.H{"user": user})
}

// cliToken mints a token after password authentication for the official CLI,
// granting admin scope only to org admin/owner accounts.
func (s *Server) cliToken(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes)
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Name     string `json:"name"`
		Days     int    `json:"days"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "email and password are required")
		return
	}
	if req.Days < 0 || req.Days > 365 {
		fail(c, http.StatusBadRequest, "invalid_body", "days must be between 0 and 365")
		return
	}
	user, ok := s.authenticatePassword(c, req.Email, req.Password)
	if !ok {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "hexu-cli"
	}
	if len(name) > 120 {
		name = name[:120]
	}
	scopes := []string{"read", "write"}
	if roleRank(user.Role) >= roleRank("admin") {
		scopes = append(scopes, "admin")
	}
	var expires *time.Time
	if req.Days > 0 {
		t := time.Now().Add(time.Duration(req.Days) * 24 * time.Hour)
		expires = &t
	}
	s.mintToken(c, user, name, scopes, expires, http.StatusCreated)
}

func (s *Server) createToken(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes)
	user, _ := currentUser(c)
	var req struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
		Days   int      `json:"days"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Name) == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "token name is required")
		return
	}
	name := strings.TrimSpace(req.Name)
	if len(name) > 120 {
		fail(c, http.StatusBadRequest, "invalid_body", "token name must be at most 120 characters")
		return
	}
	if req.Days < 0 || req.Days > 365 {
		fail(c, http.StatusBadRequest, "invalid_body", "days must be between 0 and 365")
		return
	}
	if len(req.Scopes) == 0 {
		req.Scopes = []string{"read"}
	}
	for _, scope := range req.Scopes {
		if scope != "read" && scope != "write" && scope != "admin" && scope != "agent:write" {
			fail(c, http.StatusBadRequest, "invalid_scope", "scopes must be read, write, admin or agent:write")
			return
		}
		if scope == "admin" && roleRank(user.Role) < roleRank("admin") {
			fail(c, http.StatusForbidden, "forbidden", "non-admin users cannot mint tokens with the admin scope")
			return
		}
	}
	if c.GetString(ctxAuthKind) == "api_token" {
		granted := map[string]bool{}
		for _, scope := range tokenScopes(c) {
			granted[scope] = true
		}
		for _, scope := range req.Scopes {
			if !granted[scope] {
				fail(c, http.StatusForbidden, "scope_escalation", "API tokens cannot mint scopes they do not hold")
				return
			}
		}
	}
	var expires *time.Time
	if req.Days > 0 {
		t := time.Now().Add(time.Duration(req.Days) * 24 * time.Hour)
		expires = &t
	}
	s.mintToken(c, user, name, req.Scopes, expires, http.StatusCreated)
}

func (s *Server) mintToken(c *gin.Context, user store.User, name string, scopes []string, expires *time.Time, status int) {
	token, hash, err := auth.NewToken(auth.APIPrefix)
	if err != nil {
		s.internalError(c, err)
		return
	}
	rec, err := s.Store.CreateAPIToken(c.Request.Context(), user.ID, name, auth.TokenPrefix(token), hash, scopes, expires)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "token.create", name)
	c.JSON(status, gin.H{"token": token, "record": rec})
}

func (s *Server) listTokens(c *gin.Context) {
	user, _ := currentUser(c)
	tokens, err := s.Store.ListAPITokens(c.Request.Context(), user.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"tokens": tokens})
}

func (s *Server) revokeToken(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "token id must be a uuid")
		return
	}
	if err := s.Store.RevokeAPIToken(c.Request.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "token not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "token.revoke", id.String())
	c.Status(http.StatusNoContent)
}

func scopesFrom(raw json.RawMessage) []string {
	var out []string
	_ = json.Unmarshal(raw, &out)
	return out
}
