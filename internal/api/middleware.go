package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/telemetry"
)

const (
	ctxUser      = "hexu.user"
	ctxAuthKind  = "hexu.auth_kind"
	ctxAPIScopes = "hexu.api_scopes"
)

func fail(c *gin.Context, status int, code, message string) {
	c.AbortWithStatusJSON(status, gin.H{"error": gin.H{"code": code, "message": message}})
}

func bearer(c *gin.Context) string {
	h := c.GetHeader("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func currentUser(c *gin.Context) (store.User, bool) {
	v, ok := c.Get(ctxUser)
	if !ok {
		return store.User{}, false
	}
	u, ok := v.(store.User)
	return u, ok
}

func (s *Server) requireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if token := bearer(c); token != "" {
			user, grant, err := s.Store.UserAndTokenByAPIToken(c.Request.Context(), auth.HashToken(token))
			if err != nil {
				s.authLookup(c, err, "API token is invalid or expired")
				return
			}
			c.Set(ctxUser, user)
			c.Set(ctxAuthKind, "api_token")
			c.Set(ctxAPIScopes, grant.Scopes)
			if roleRank(user.Role) < roleRank("admin") {
				c.Request = c.Request.WithContext(store.WithProjectViewer(c.Request.Context(), user.ID))
			}
			if (c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead) && !hasTokenScope(c, "read") {
				fail(c, http.StatusForbidden, "insufficient_scope", "API token requires the read scope")
				return
			}
			c.Next()
			return
		}
		if cookie, err := c.Cookie(auth.SessionCookie); err == nil && cookie != "" {
			user, err := s.Store.UserBySession(c.Request.Context(), auth.HashToken(cookie))
			if err != nil {
				s.authLookup(c, err, "session is invalid or expired")
				return
			}
			if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead && !s.originAllowed(c.GetHeader("Origin")) {
				fail(c, http.StatusForbidden, "csrf", "request origin is not allowed")
				return
			}
			c.Set(ctxUser, user)
			c.Set(ctxAuthKind, "session")
			if roleRank(user.Role) < roleRank("admin") {
				c.Request = c.Request.WithContext(store.WithProjectViewer(c.Request.Context(), user.ID))
			}
			c.Next()
			return
		}
		fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
	}
}

func tokenScopes(c *gin.Context) []string {
	value, ok := c.Get(ctxAPIScopes)
	if !ok {
		return nil
	}
	raw, ok := value.(json.RawMessage)
	if !ok {
		return nil
	}
	return scopesFrom(raw)
}

func hasTokenScope(c *gin.Context, scope string) bool {
	for _, granted := range tokenScopes(c) {
		if granted == scope {
			return true
		}
	}
	return false
}

// requireScope constrains API tokens without weakening interactive sessions.
// Sessions already enforce same-site cookies plus Origin checks for mutations.
func (s *Server) requireScope(scope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetString(ctxAuthKind) != "api_token" {
			c.Next()
			return
		}
		if !hasTokenScope(c, scope) {
			fail(c, http.StatusForbidden, "insufficient_scope", "API token requires the "+scope+" scope")
			return
		}
		c.Next()
	}
}

func (s *Server) authLookup(c *gin.Context, err error, notFoundMsg string) {
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusUnauthorized, "invalid_token", notFoundMsg)
		return
	}
	s.internalError(c, err)
}

func roleRank(role string) int {
	switch role {
	case "owner":
		return 3
	case "admin":
		return 2
	case "member":
		return 1
	default:
		return 0
	}
}

func (s *Server) requireRole(min string) gin.HandlerFunc {
	need := roleRank(min)
	return func(c *gin.Context) {
		user, ok := currentUser(c)
		if !ok {
			fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
			return
		}
		if roleRank(user.Role) < need {
			fail(c, http.StatusForbidden, "forbidden", "requires the "+min+" role")
			return
		}
		c.Next()
	}
}

// ensureProjectPermission enforces per-repository team ACLs for non-admin
// organization members while org admins/owners retain org-wide authority.
func (s *Server) ensureProjectPermission(c *gin.Context, user store.User, projectID uuid.UUID, minPerm string) bool {
	if roleRank(user.Role) >= roleRank("admin") {
		return true
	}
	perm, exists, err := s.Store.EffectiveProjectPermission(c.Request.Context(), user.OrgID, user.ID, projectID)
	if err != nil {
		s.internalError(c, err)
		return false
	}
	if !exists {
		fail(c, http.StatusNotFound, "not_found", "project not found")
		return false
	}
	if store.ProjectPermissionRank(perm) < store.ProjectPermissionRank(minPerm) {
		fail(c, http.StatusForbidden, "project_access_denied", "repository ACL requires "+minPerm+" permission")
		return false
	}
	return true
}

// requireProjectPermission enforces per-repository team ACLs for non-admin
// organization members while org admins/owners retain org-wide authority.
func (s *Server) requireProjectPermission(minPerm string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := currentUser(c)
		if !ok {
			fail(c, http.StatusUnauthorized, "unauthenticated", "authentication required")
			return
		}
		projectID, err := uuid.Parse(c.Param("id"))
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
			return
		}
		if !s.ensureProjectPermission(c, user, projectID, minPerm) {
			return
		}
		c.Next()
	}
}

func (s *Server) ensureOptionalProjectRead(c *gin.Context, user store.User, projectID *uuid.UUID) bool {
	if projectID == nil || *projectID == uuid.Nil {
		return true
	}
	return s.ensureProjectPermission(c, user, *projectID, "read")
}

// sentryConnectOrigin returns the single origin allowed in connect-src, if any.
func (s *Server) sentryConnectOrigin() string {
	if s == nil || s.Cfg == nil {
		return ""
	}
	if origin := strings.TrimSpace(s.Cfg.SentryConnectOrigin); origin != "" && telemetry.IsValidConnectOrigin(origin) {
		return telemetry.SentryOrigin(origin)
	}
	if dsn := strings.TrimSpace(s.Cfg.SentryDSN); dsn != "" {
		if _, err := telemetry.ParseSentryDSN(dsn); err == nil {
			return telemetry.SentryOrigin(dsn)
		}
	}
	return ""
}

func (s *Server) sentryRecovery() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if rec := recover(); rec != nil {
				if s != nil && s.sentry != nil {
					headers := map[string]string{}
					for k, vs := range c.Request.Header {
						if len(vs) > 0 {
							headers[k] = vs[0]
						}
					}
					s.sentry.Capture(telemetry.Event{
						TraceID: telemetry.TraceIDFromContext(c.Request.Context()),
						URLPath: c.Request.URL.Path, Query: c.Request.URL.RawQuery, Headers: headers, Recovered: rec,
					})
				}
				c.AbortWithStatus(http.StatusInternalServerError)
			}
		}()
		c.Next()
	}
}

func (s *Server) sentryCapture(c *gin.Context, err error) {
	if s == nil || s.sentry == nil || err == nil {
		return
	}
	headers := map[string]string{}
	if c != nil && c.Request != nil {
		for k, vs := range c.Request.Header {
			if len(vs) > 0 {
				headers[k] = vs[0]
			}
		}
		s.sentry.Capture(telemetry.Event{
			Message: err.Error(), TraceID: telemetry.TraceIDFromContext(c.Request.Context()),
			URLPath: c.Request.URL.Path, Query: c.Request.URL.RawQuery, Headers: headers, Level: "error",
		})
	}
}

func (s *Server) securityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "no-referrer")
		connectSrc := "connect-src 'self'"
		if origin := s.sentryConnectOrigin(); origin != "" {
			connectSrc += " " + origin
		}
		c.Header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data:; "+connectSrc+"; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://github.com")
		c.Header("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")
		c.Header("Cross-Origin-Opener-Policy", "same-origin")
		c.Header("X-Permitted-Cross-Domain-Policies", "none")
		if strings.HasPrefix(c.Request.URL.Path, "/api/") {
			c.Header("Cache-Control", "no-store")
			c.Header("Pragma", "no-cache")
		}
		if s.Cfg != nil && s.Cfg.Env == "production" && (c.Request.TLS != nil || strings.HasPrefix(strings.ToLower(s.Cfg.PublicBaseURL), "https://")) {
			c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		c.Next()
	}
}

func (s *Server) originAllowed(origin string) bool {
	if s.Cfg == nil {
		return false
	}
	if origin == "" {
		return s.Cfg.Env == "development"
	}
	if s.Cfg.Env == "development" {
		return true
	}
	for _, allowed := range s.Cfg.AllowedOrigins {
		if strings.EqualFold(origin, allowed) {
			return true
		}
	}
	return false
}

func (s *Server) cors() gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		if origin != "" && s.originAllowed(origin) {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Vary", "Origin")
			c.Header("Access-Control-Allow-Credentials", "true")
			c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type")
			c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

// staticCacheHeaders gives fingerprinted /assets/* files a one-year immutable
// cache lifetime. API responses keep their no-store policy from securityHeaders.
func (s *Server) staticCacheHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/assets/") {
			c.Header("Cache-Control", "public, max-age=31536000, immutable")
		}
		c.Next()
	}
}

var gzipWriterPool = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

const gzipMinBytes = 1024

func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		name, params, _ := strings.Cut(token, ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		q := 1.0
		for _, param := range strings.Split(params, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = parsed
				}
			}
		}
		return q > 0
	}
	return false
}

func compressibleContentType(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	switch {
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		return true
	case strings.HasPrefix(mediaType, "text/"):
		return true
	case mediaType == "application/javascript" || mediaType == "text/javascript":
		return true
	case mediaType == "image/svg+xml" || strings.HasSuffix(mediaType, "+xml"):
		return true
	}
	return false
}

// gzipResponseWriter buffers the start of a response so the compression
// decision can use the real Content-Type and body size: compressible bodies
// of at least 1 KiB are gzipped when the client accepts it; everything else
// (small bodies, binary downloads, already-encoded responses) passes through.
type gzipResponseWriter struct {
	gin.ResponseWriter
	buf         bytes.Buffer
	gz          *gzip.Writer
	decided     bool
	compress    bool
	acceptsGzip bool
	status      int
	wroteHead   bool
}

func (w *gzipResponseWriter) WriteHeader(status int) {
	w.status = status
	// Defer the real header until the first body byte (or handler end) so the
	// Content-Type peek and the 1 KiB threshold can still change the outcome.
}

// WriteHeaderNow is called by gin after the body render; by then the buffered
// bytes decide compression exactly like a threshold-crossing Write would.
func (w *gzipResponseWriter) WriteHeaderNow() {
	if !w.decided {
		w.finishDecision()
	}
}

func (w *gzipResponseWriter) Write(data []byte) (int, error) {
	if !w.decided {
		n, err := w.buf.Write(data)
		if w.buf.Len() < gzipMinBytes {
			return n, err
		}
		w.finishDecision()
		return n, err
	}
	if w.compress {
		return w.gz.Write(data)
	}
	return w.ResponseWriter.Write(data)
}

func (w *gzipResponseWriter) finishDecision() {
	if w.decided {
		return
	}
	w.decided = true
	if w.status == 0 {
		w.status = http.StatusOK
	}
	header := w.Header()
	compress := w.acceptsGzip && w.buf.Len() >= gzipMinBytes
	if compress && w.status != http.StatusNoContent && w.status != http.StatusNotModified {
		compress = compressibleContentType(header.Get("Content-Type")) &&
			header.Get("Content-Encoding") == ""
	}
	w.compress = compress
	if compress {
		header.Set("Content-Encoding", "gzip")
		header.Del("Content-Length")
		vary := header.Get("Vary")
		if vary == "" {
			header.Set("Vary", "Accept-Encoding")
		} else if !strings.Contains(strings.ToLower(vary), "accept-encoding") {
			header.Set("Vary", vary+", Accept-Encoding")
		}
		w.gz = gzipWriterPool.Get().(*gzip.Writer)
		w.gz.Reset(w.ResponseWriter)
	}
	w.ResponseWriter.WriteHeader(w.status)
	w.wroteHead = true
	if w.buf.Len() > 0 {
		buf := w.buf.Bytes()
		w.buf.Reset()
		if w.compress {
			_, _ = w.gz.Write(buf)
		} else {
			_, _ = w.ResponseWriter.Write(buf)
		}
	}
}

func (w *gzipResponseWriter) Flush() {
	if !w.decided {
		// Streaming responses flush uncompressed rather than buffering forever.
		w.finishDecision()
	}
	if w.compress && w.gz != nil {
		_ = w.gz.Flush()
	}
	w.ResponseWriter.Flush()
}

func (w *gzipResponseWriter) Close() error {
	if w.gz != nil {
		err := w.gz.Close()
		gzipWriterPool.Put(w.gz)
		w.gz = nil
		return err
	}
	return nil
}

// gzipMiddleware compresses eligible responses. It is a thin wrapper used via
// gzipMiddlewareHandler below; see gzipResponseWriter for the decision rules.
func (s *Server) gzipMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !acceptsGzip(c.GetHeader("Accept-Encoding")) {
			c.Next()
			return
		}
		w := &gzipResponseWriter{ResponseWriter: c.Writer, acceptsGzip: true}
		c.Writer = w
		c.Next()
		if !w.decided {
			w.finishDecision()
		}
		_ = w.Close()
		c.Writer = w.ResponseWriter
	}
}
