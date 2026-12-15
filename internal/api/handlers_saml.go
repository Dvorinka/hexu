package api

import (
	"crypto/rand"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/store"
)

func samlBaseURL(c *gin.Context, s *Server) string {
	base := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	if base == "" {
		scheme := "http"
		if c.Request.TLS != nil {
			scheme = "https"
		}
		base = scheme + "://" + c.Request.Host
	}
	return base
}

func samlACSURL(c *gin.Context, s *Server, slug string) string {
	return samlBaseURL(c, s) + "/api/v1/auth/saml/" + slug + "/acs"
}

func samlSPEntityID(c *gin.Context, s *Server, p store.SAMLProvider) string {
	if strings.TrimSpace(p.SPEntityID) != "" {
		return p.SPEntityID
	}
	return samlBaseURL(c, s) + "/api/v1/auth/saml/" + p.Slug
}

func (s *Server) listPublicSAMLProviders(c *gin.Context) {
	providers, err := s.Store.PublicSAMLProviders(c.Request.Context())
	if err != nil {
		s.internalError(c, err)
		return
	}
	if providers == nil {
		providers = []store.PublicSAMLProvider{}
	}
	c.JSON(http.StatusOK, gin.H{"providers": providers})
}

func (s *Server) samlMetadata(c *gin.Context) {
	slug := strings.ToLower(strings.TrimSpace(c.Param("slug")))
	provider, err := s.Store.SAMLProviderBySlug(c.Request.Context(), slug)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "SAML provider not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	md := auth.BuildMetadata(samlSPEntityID(c, s, provider), samlACSURL(c, s, slug), "")
	c.Header("Content-Type", "application/samlmetadata+xml")
	c.String(http.StatusOK, md)
}

func (s *Server) startSAML(c *gin.Context) {
	slug := strings.ToLower(strings.TrimSpace(c.Param("slug")))
	provider, err := s.Store.SAMLProviderBySlug(c.Request.Context(), slug)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "SAML provider not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	redirectTo := c.Query("redirect_to")
	if redirectTo != "" && !strings.HasPrefix(redirectTo, "/") {
		redirectTo = ""
	}
	requestID, err := auth.NewSAMLRequestID()
	if err != nil {
		s.internalError(c, err)
		return
	}
	acsURL := samlACSURL(c, s, slug)
	expires := time.Now().Add(10 * time.Minute)
	if err := s.Store.CreateSAMLAuthState(c.Request.Context(), requestID, provider.OrgID, provider.ID, redirectTo, expires); err != nil {
		s.internalError(c, err)
		return
	}
	reqXML := auth.BuildAuthnRequest(requestID, samlSPEntityID(c, s, provider), acsURL, provider.NameIDFormat, provider.IdPSSOURL)
	redirectURL, err := auth.BuildRedirectURL(provider.IdPSSOURL, reqXML, requestID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.Redirect(http.StatusFound, redirectURL)
}

// peekInResponseTo extracts InResponseTo without trusting it (used only to
// locate the auth state; full verification follows with the expected ID).
func peekInResponseTo(encoded string) string {
	raw := strings.TrimSpace(encoded)
	if !strings.HasPrefix(raw, "<") {
		decoded, err := auth.DecodeResponseBase64(raw)
		if err != nil {
			return ""
		}
		raw = string(decoded)
	}
	var probe struct {
		InResponseTo string `xml:"InResponseTo,attr"`
		Assertions   []struct {
			Conf struct {
				InResponseTo string `xml:"InResponseTo,attr"`
			} `xml:"Subject>SubjectConfirmation>SubjectConfirmationData"`
		} `xml:"Assertion"`
	}
	dec := xml.NewDecoder(strings.NewReader(raw))
	dec.Strict = false
	if err := dec.Decode(&probe); err != nil {
		return ""
	}
	if probe.InResponseTo != "" {
		return probe.InResponseTo
	}
	if len(probe.Assertions) > 0 {
		return probe.Assertions[0].Conf.InResponseTo
	}
	return ""
}

func (s *Server) samlACS(c *gin.Context) {
	ctx := c.Request.Context()
	slug := strings.ToLower(strings.TrimSpace(c.Param("slug")))
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 512<<10)
	if err := c.Request.ParseForm(); err != nil {
		fail(c, http.StatusBadRequest, "invalid_form", "invalid SAML response form")
		return
	}
	encoded := c.PostForm("SAMLResponse")
	if encoded == "" {
		fail(c, http.StatusBadRequest, "invalid_response", "SAMLResponse is required")
		return
	}
	provider, err := s.Store.SAMLProviderBySlug(ctx, slug)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "SAML provider not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	requestID := peekInResponseTo(encoded)
	if requestID == "" {
		fail(c, http.StatusBadRequest, "invalid_response", "SAML response has no InResponseTo")
		return
	}
	// Verify signature + temporal/audience/destination with expected request ID (fail-closed).
	claims, err := auth.VerifyAndParseSAMLResponse(encoded, auth.SAMLConfig{
		CertificatePEM:      provider.IdPCertificatePEM,
		ExpectedAudience:    samlSPEntityID(c, s, provider),
		ExpectedDestination: samlACSURL(c, s, slug),
		ExpectedRequestID:   requestID,
	})
	if err != nil {
		fail(c, http.StatusUnauthorized, "invalid_saml_response", "SAML response verification failed")
		return
	}
	// Consume single-use state and ensure it belongs to this provider/org.
	state, err := s.Store.ConsumeSAMLAuthState(ctx, requestID)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusBadRequest, "invalid_state", "SAML request state is invalid or expired")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if state.ProviderID != provider.ID || state.OrgID != provider.OrgID {
		fail(c, http.StatusBadRequest, "invalid_state", "SAML request state does not match provider")
		return
	}
	email := strings.ToLower(strings.TrimSpace(claims.AttributeFirst(provider.AttributeEmail)))
	if email == "" {
		email = strings.ToLower(strings.TrimSpace(claims.NameID))
	}
	name := strings.TrimSpace(claims.AttributeFirst(provider.AttributeName))
	if name == "" {
		name = email
	}
	groups := claims.Attribute(provider.AttributeGroups)
	// Resolve user: external identity, else existing by email in org, else JIT.
	var user store.User
	if ident, err := s.Store.SAMLIdentityBySubject(ctx, provider.ID, claims.NameID); err == nil {
		if existing, err := s.Store.UserByEmail(ctx, ident.Email); err == nil && existing.OrgID == provider.OrgID {
			user = existing
		}
	}
	if user.ID == uuid.Nil {
		if email == "" || !strings.Contains(email, "@") {
			fail(c, http.StatusUnauthorized, "missing_email", "SAML assertion has no email")
			return
		}
		if existing, err := s.Store.UserByEmail(ctx, email); err == nil && existing.OrgID == provider.OrgID {
			user = existing
		} else if provider.JITEnabled {
			randBytes := make([]byte, 32)
			_, _ = rand.Read(randBytes)
			ph, herr := auth.HashPassword(string(randBytes))
			if herr != nil {
				s.internalError(c, herr)
				return
			}
			jitName := name
			if jitName == "" {
				jitName = email
			}
			jitUser, jerr := s.Store.JITProvisionUser(ctx, provider.OrgID, email, jitName, ph, provider.DefaultRole)
			if jerr != nil {
				s.internalError(c, jerr)
				return
			}
			user = jitUser
		} else {
			fail(c, http.StatusForbidden, "not_provisioned", "SAML user is not provisioned in this organisation")
			return
		}
	}
	// Deactivated (SCIM) users cannot log in.
	if rec, err := s.Store.SCIMUserByID(ctx, provider.OrgID, user.ID); err == nil && !rec.Active() {
		fail(c, http.StatusForbidden, "deactivated", "user account is deactivated")
		return
	}
	if err := s.Store.UpsertSAMLIdentity(ctx, provider.OrgID, user.ID, provider.ID, claims.NameID, email); err != nil {
		s.internalError(c, err)
		return
	}
	_ = s.Store.SyncTeamMembershipsFromGroups(ctx, provider.OrgID, user.ID, provider.GroupTeamMap, groups)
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
	s.Store.Audit(ctx, provider.OrgID, &user.ID, "auth.saml_login", email)
	redirectTo := state.RedirectTo
	if redirectTo == "" || !strings.HasPrefix(redirectTo, "/") {
		redirectTo = "/"
	}
	c.Redirect(http.StatusFound, redirectTo)
}

// Admin CRUD

func (s *Server) listSAMLProvidersAdmin(c *gin.Context) {
	user, _ := currentUser(c)
	providers, err := s.Store.ListSAMLProviders(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"providers": providers})
}

type createSAMLProviderRequest struct {
	Slug              string          `json:"slug"`
	DisplayName       string          `json:"display_name"`
	IdPEntityID       string          `json:"idp_entity_id"`
	IdPSSOURL         string          `json:"idp_sso_url"`
	IdPCertificatePEM string          `json:"idp_certificate_pem"`
	SPEntityID        string          `json:"sp_entity_id"`
	NameIDFormat      string          `json:"name_id_format"`
	AttributeEmail    string          `json:"attribute_email"`
	AttributeName     string          `json:"attribute_name"`
	AttributeGroups   string          `json:"attribute_groups"`
	GroupTeamMap      json.RawMessage `json:"group_team_map"`
	JITEnabled        bool            `json:"jit_enabled"`
	DefaultRole       string          `json:"default_role"`
	Enabled           *bool           `json:"enabled"`
}

func (s *Server) createSAMLProvider(c *gin.Context) {
	user, _ := currentUser(c)
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAuthBodyBytes*4)
	var req createSAMLProviderRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid SAML provider payload")
		return
	}
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if req.Slug == "" || strings.TrimSpace(req.IdPEntityID) == "" || strings.TrimSpace(req.IdPSSOURL) == "" || strings.TrimSpace(req.IdPCertificatePEM) == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "slug, idp_entity_id, idp_sso_url and idp_certificate_pem are required")
		return
	}
	if _, err := auth.ParseCertificate(req.IdPCertificatePEM); err != nil {
		fail(c, http.StatusBadRequest, "invalid_certificate", "idp_certificate_pem is not a valid X.509 certificate")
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
	gtm := req.GroupTeamMap
	if len(gtm) == 0 {
		gtm = json.RawMessage(`{}`)
	}
	provider, err := s.Store.CreateSAMLProvider(c.Request.Context(), store.SAMLProvider{
		OrgID: user.OrgID, Slug: req.Slug, DisplayName: req.DisplayName,
		IdPEntityID: req.IdPEntityID, IdPSSOURL: req.IdPSSOURL, IdPCertificatePEM: req.IdPCertificatePEM,
		SPEntityID: req.SPEntityID, NameIDFormat: req.NameIDFormat,
		AttributeEmail: req.AttributeEmail, AttributeName: req.AttributeName, AttributeGroups: req.AttributeGroups,
		GroupTeamMap: gtm, JITEnabled: req.JITEnabled, DefaultRole: req.DefaultRole, Enabled: enabled,
	})
	if errors.Is(err, store.ErrExists) {
		fail(c, http.StatusConflict, "exists", "SAML provider slug already exists")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "auth.saml_provider.create", req.Slug)
	c.JSON(http.StatusCreated, gin.H{"provider": provider})
}

func (s *Server) deleteSAMLProvider(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "provider id must be a uuid")
		return
	}
	if err := s.Store.DeleteSAMLProvider(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "SAML provider not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "auth.saml_provider.delete", id.String())
	c.Status(http.StatusNoContent)
}
