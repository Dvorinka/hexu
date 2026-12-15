package api

import (
	"crypto/rand"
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

func redirectURIFor(c *gin.Context, s *Server) string {
	return redirectURIForSlug(c, s, "")
}

func redirectURIForSlug(c *gin.Context, s *Server, slug string) string {
	base := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	if base == "" {
		scheme := "http"
		if c.Request.TLS != nil {
			scheme = "https"
		}
		base = scheme + "://" + c.Request.Host
	}
	if slug == "" {
		slug = strings.ToLower(strings.TrimSpace(c.Param("slug")))
	}
	if slug == "" {
		return base + "/api/v1/auth/oidc/callback"
	}
	return base + "/api/v1/auth/oidc/" + slug + "/callback"
}

// slug must be available from either :slug param. For callback the provider is
// identified by slug in state via provider_id; the route param is the slug the
// IdP was told to return to is fixed by redirectURIFor, so start derives slug
// from path and callback re-derives provider from state.
func (s *Server) listPublicOIDCProviders(c *gin.Context) {
	providers, err := s.Store.PublicOIDCProviders(c.Request.Context())
	if err != nil {
		s.internalError(c, err)
		return
	}
	if providers == nil {
		providers = []store.PublicOIDCProvider{}
	}
	c.JSON(http.StatusOK, gin.H{"providers": providers})
}

func (s *Server) oidcClientFor(p store.OIDCProvider, redirectURI string) (*auth.Client, error) {
	secret := ""
	if s.Cipher != nil && len(p.ClientSecretCT) > 0 {
		sec, err := s.Cipher.Decrypt(p.ClientSecretCT, p.ClientSecretNonce)
		if err != nil {
			return nil, err
		}
		secret = sec
	}
	return auth.NewOIDCClient(auth.OIDCConfig{
		IssuerURL: p.IssuerURL, ClientID: p.ClientID, ClientSecret: secret,
		RedirectURI: redirectURI, Scopes: p.Scopes,
	}, s.httpClient)
}

func (s *Server) startOIDC(c *gin.Context) {
	slug := strings.ToLower(strings.TrimSpace(c.Param("slug")))
	provider, err := s.Store.OIDCProviderBySlug(c.Request.Context(), slug)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "SSO provider not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	redirectTo := c.Query("redirect_to")
	// Only allow relative redirect targets.
	if redirectTo != "" && !strings.HasPrefix(redirectTo, "/") {
		redirectTo = ""
	}
	client, err := s.oidcClientFor(provider, redirectURIFor(c, s))
	if err != nil {
		s.internalError(c, err)
		return
	}
	disc, err := client.Discover(c.Request.Context())
	if err != nil {
		fail(c, http.StatusBadGateway, "oidc_discovery_failed", "SSO provider discovery failed")
		return
	}
	verifier, err := auth.NewPKCEVerifier()
	if err != nil {
		s.internalError(c, err)
		return
	}
	state, nonce, err := auth.NewStateNonce()
	if err != nil {
		s.internalError(c, err)
		return
	}
	expires := time.Now().Add(10 * time.Minute)
	if err := s.Store.CreateOIDCAuthState(c.Request.Context(), state, provider.OrgID, provider.ID, verifier, nonce, redirectTo, expires); err != nil {
		s.internalError(c, err)
		return
	}
	authURL := client.AuthorizationURL(disc, state, nonce, auth.PKCEChallenge(verifier))
	c.JSON(http.StatusOK, gin.H{"authorization_url": authURL, "state": state})
}

func (s *Server) oidcCallback(c *gin.Context) {
	ctx := c.Request.Context()
	code := c.Query("code")
	state := c.Query("state")
	if code == "" || state == "" {
		fail(c, http.StatusBadRequest, "invalid_callback", "code and state are required")
		return
	}
	authState, err := s.Store.ConsumeOIDCAuthState(ctx, state)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusBadRequest, "invalid_state", "SSO state is invalid or expired")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	provider, err := s.Store.OIDCProviderByID(ctx, authState.OrgID, authState.ProviderID)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "SSO provider not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	client, err := s.oidcClientFor(provider, redirectURIFor(c, s))
	if err != nil {
		s.internalError(c, err)
		return
	}
	disc, err := client.Discover(ctx)
	if err != nil {
		fail(c, http.StatusBadGateway, "oidc_discovery_failed", "SSO provider discovery failed")
		return
	}
	idToken, err := client.ExchangeCode(ctx, disc, code, authState.CodeVerifier)
	if err != nil {
		fail(c, http.StatusBadGateway, "oidc_exchange_failed", "SSO code exchange failed")
		return
	}
	claims, err := client.VerifyIDToken(ctx, disc, idToken, authState.Nonce)
	if err != nil {
		fail(c, http.StatusUnauthorized, "invalid_id_token", "SSO ID token verification failed")
		return
	}
	groups := auth.GroupsFromClaims(claims.Raw, provider.GroupClaim)
	if len(groups) == 0 {
		groups = claims.Groups
	}
	// Resolve user: external identity, else existing by email in org, else JIT.
	var user store.User
	if ident, err := s.Store.ExternalIdentityBySubject(ctx, provider.ID, claims.Subject); err == nil {
		user, err = s.Store.UserByEmail(ctx, ident.Email)
		if err != nil {
			// Fall through to JIT lookup by claims email below; ident email may differ.
			user = store.User{}
		} else if user.OrgID != provider.OrgID {
			// User belongs to another org; treat as unresolved for this provider org.
			user = store.User{}
		}
	}
	if user.ID == uuid.Nil {
		if claims.Email == "" {
			fail(c, http.StatusUnauthorized, "missing_email", "SSO ID token has no email")
			return
		}
		// Existing user by email?
		if existing, err := s.Store.UserByEmail(ctx, claims.Email); err == nil && existing.OrgID == provider.OrgID {
			user = existing
		} else if existing2, err2 := s.Store.UserByEmail(ctx, claims.Email); err2 == nil && existing2.OrgID != provider.OrgID && existing2.OrgID != uuid.Nil {
			// Email exists in another org (global unique email) — cannot JIT-create duplicate.
			// Link only if JIT would reuse same user; JITProvisionUser reuses by email and adds membership.
			if provider.JITEnabled {
				user, err = s.jitUser(c, provider, claims)
				if err != nil {
					return
				}
			} else {
				fail(c, http.StatusForbidden, "not_provisioned", "SSO user is not provisioned in this organisation")
				return
			}
		} else if provider.JITEnabled {
			user, err = s.jitUser(c, provider, claims)
			if err != nil {
				return
			}
		} else {
			fail(c, http.StatusForbidden, "not_provisioned", "SSO user is not provisioned in this organisation")
			return
		}
	}
	if err := s.Store.UpsertExternalIdentity(ctx, provider.OrgID, user.ID, provider.ID, claims.Subject, claims.Email); err != nil {
		s.internalError(c, err)
		return
	}
	_ = s.Store.SyncTeamMembershipsFromGroups(ctx, provider.OrgID, user.ID, provider.GroupTeamMap, groups)
	if user.OrgID != provider.OrgID {
		user.OrgID = provider.OrgID
		// Role may be stale if user was loaded from another org membership; reload scoped.
		if scoped, err := s.Store.UserByEmail(ctx, user.Email); err == nil {
			// UserByEmail returns first membership; if still mismatched, keep provider org role as default_role is handled at JIT.
			_ = scoped
		}
	}
	token, hash, err := auth.NewToken("")
	if err != nil {
		s.internalError(c, err)
		return
	}
	expires := time.Now().Add(s.Cfg.SessionTTL)
	if err := s.Store.CreateSessionWithMeta(ctx, user.ID, hash, expires, c.Request.UserAgent(), c.ClientIP()); err != nil {
		s.internalError(c, err)
		return
	}
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(auth.SessionCookie, token, int(s.Cfg.SessionTTL.Seconds()), "/", "", s.Cfg.Env == "production", true)
	s.Store.Audit(ctx, provider.OrgID, &user.ID, "auth.oidc_login", user.Email)
	redirectTo := authState.RedirectTo
	if redirectTo == "" || !strings.HasPrefix(redirectTo, "/") {
		redirectTo = "/"
	}
	c.Redirect(http.StatusFound, redirectTo)
}

func (s *Server) jitUser(c *gin.Context, provider store.OIDCProvider, claims *auth.Claims) (store.User, error) {
	// SSO-only user: unusable random password hash placeholder (argon2 of random bytes).
	randBytes := make([]byte, 32)
	_, _ = rand.Read(randBytes)
	ph, err := auth.HashPassword(string(randBytes))
	if err != nil {
		s.internalError(c, err)
		return store.User{}, err
	}
	name := claims.Name
	if name == "" {
		name = claims.Email
	}
	user, err := s.Store.JITProvisionUser(c.Request.Context(), provider.OrgID, claims.Email, name, ph, provider.DefaultRole)
	if err != nil {
		s.internalError(c, err)
		return store.User{}, err
	}
	return user, nil
}

// Admin CRUD

func (s *Server) listSSOProvidersAdmin(c *gin.Context) {
	user, _ := currentUser(c)
	providers, err := s.Store.ListOIDCProviders(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"providers": providers})
}

type createSSOProviderRequest struct {
	Slug         string          `json:"slug"`
	DisplayName  string          `json:"display_name"`
	IssuerURL    string          `json:"issuer_url"`
	ClientID     string          `json:"client_id"`
	ClientSecret string          `json:"client_secret"`
	Scopes       []string        `json:"scopes"`
	JITEnabled   bool            `json:"jit_enabled"`
	DefaultRole  string          `json:"default_role"`
	GroupClaim   string          `json:"group_claim"`
	GroupTeamMap json.RawMessage `json:"group_team_map"`
	Enabled      *bool           `json:"enabled"`
}

func (s *Server) createSSOProvider(c *gin.Context) {
	user, _ := currentUser(c)
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes*2)
	var req createSSOProviderRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid SSO provider payload")
		return
	}
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if req.Slug == "" || req.IssuerURL == "" || req.ClientID == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "slug, issuer_url and client_id are required")
		return
	}
	if req.DefaultRole == "" {
		req.DefaultRole = "member"
	}
	if req.DefaultRole != "member" && req.DefaultRole != "admin" {
		fail(c, http.StatusBadRequest, "invalid_body", "default_role must be member or admin")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	var ct, nonce []byte
	if req.ClientSecret != "" {
		if s.Cipher == nil {
			s.internalError(c, errors.New("cipher unavailable"))
			return
		}
		var err error
		ct, nonce, err = s.Cipher.Encrypt(req.ClientSecret)
		if err != nil {
			s.internalError(c, err)
			return
		}
	}
	groupClaim := req.GroupClaim
	if groupClaim == "" {
		groupClaim = "groups"
	}
	gtm := req.GroupTeamMap
	if len(gtm) == 0 {
		gtm = json.RawMessage(`{}`)
	}
	provider, err := s.Store.CreateOIDCProvider(c.Request.Context(), store.OIDCProvider{
		OrgID: user.OrgID, Slug: req.Slug, DisplayName: req.DisplayName, IssuerURL: req.IssuerURL,
		ClientID: req.ClientID, ClientSecretCT: ct, ClientSecretNonce: nonce, Scopes: req.Scopes,
		JITEnabled: req.JITEnabled, DefaultRole: req.DefaultRole, GroupClaim: groupClaim,
		GroupTeamMap: gtm, Enabled: enabled,
	})
	if errors.Is(err, store.ErrExists) {
		fail(c, http.StatusConflict, "exists", "SSO provider slug already exists")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "auth.sso_provider.create", req.Slug)
	c.JSON(http.StatusCreated, gin.H{"provider": provider})
}

func (s *Server) deleteSSOProvider(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "provider id must be a uuid")
		return
	}
	if err := s.Store.DeleteOIDCProvider(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "SSO provider not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "auth.sso_provider.delete", id.String())
	c.Status(http.StatusNoContent)
}

// Session management

func currentTokenHash(c *gin.Context) string {
	if cookie, err := c.Cookie(auth.SessionCookie); err == nil && cookie != "" {
		return auth.HashToken(cookie)
	}
	if tok := bearer(c); tok != "" {
		return auth.HashToken(tok)
	}
	return ""
}

func (s *Server) listSessions(c *gin.Context) {
	user, _ := currentUser(c)
	sessions, err := s.Store.ListSessions(c.Request.Context(), user.ID, currentTokenHash(c))
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"sessions": sessions})
}

func (s *Server) revokeSession(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "session id must be a uuid")
		return
	}
	if err := s.Store.RevokeSessionByID(c.Request.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "session not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "auth.session.revoke", id.String())
	c.Status(http.StatusNoContent)
}

func (s *Server) revokeAllSessions(c *gin.Context) {
	user, _ := currentUser(c)
	if err := s.Store.RevokeAllSessionsExcept(c.Request.Context(), user.ID, currentTokenHash(c)); err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "auth.session.revoke_all", user.Email)
	c.Status(http.StatusNoContent)
}
