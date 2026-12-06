package api

import (
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/store"
)

const (
	cliDeviceTTL          = 15 * time.Minute
	cliDevicePollInterval = 2
	cliUserCodeAlphabet   = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
)

var allowedCLIScopes = map[string]bool{
	"read":        true,
	"write":       true,
	"admin":       true,
	"agent:write": true,
}

func generateCLIUserCode() (string, error) {
	maxIdx := big.NewInt(int64(len(cliUserCodeAlphabet)))
	buf := make([]byte, 8)
	for i := range buf {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", err
		}
		buf[i] = cliUserCodeAlphabet[n.Int64()]
	}
	return string(buf[:4]) + "-" + string(buf[4:]), nil
}

func normalizeAndValidateCLIScopes(raw []string, fallback []string) ([]string, bool) {
	source := raw
	if len(source) == 0 {
		source = fallback
	}
	seen := make(map[string]bool, len(source))
	out := make([]string, 0, len(source))
	for _, s := range source {
		s = strings.TrimSpace(s)
		if !allowedCLIScopes[s] {
			return nil, false
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, len(out) > 0
}

type startCLIDeviceRequest struct {
	ClientName string   `json:"client_name"`
	Scopes     []string `json:"scopes"`
}

func (s *Server) startCLIDeviceAuth(c *gin.Context) {
	limitKey := c.ClientIP() + "|cli-device"
	limiter := s.deviceLimiter
	if limiter == nil {
		limiter = s.limiter
	}
	if limiter != nil && !limiter.checkAndRecord(limitKey) {
		fail(c, http.StatusTooManyRequests, "rate_limited", "too many device authorization requests; try again later")
		return
	}

	var req startCLIDeviceRequest
	rawBody, err := io.ReadAll(io.LimitReader(c.Request.Body, 8192))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return
	}
	if len(strings.TrimSpace(string(rawBody))) > 0 {
		if uErr := unmarshalJSONStrict(rawBody, &req); uErr != nil {
			fail(c, http.StatusBadRequest, "invalid_body", "request body must be valid JSON")
			return
		}
	}

	scopes, ok := normalizeAndValidateCLIScopes(req.Scopes, []string{"read", "write"})
	if !ok {
		fail(c, http.StatusBadRequest, "invalid_scope", "scopes must be read, write, admin or agent:write")
		return
	}
	clientName := strings.TrimSpace(req.ClientName)
	if clientName == "" {
		clientName = "hexu-cli"
	}
	if len(clientName) > 80 {
		clientName = clientName[:80]
	}

	deviceCode, deviceHash, err := auth.NewToken("hxd_")
	if err != nil {
		s.internalError(c, err)
		return
	}
	expiresAt := time.Now().UTC().Add(cliDeviceTTL)

	var created store.CLIDeviceCode
	var userCode string
	for attempt := 0; attempt < 5; attempt++ {
		userCode, err = generateCLIUserCode()
		if err != nil {
			s.internalError(c, err)
			return
		}
		created, err = s.Store.CreateCLIDeviceCode(c.Request.Context(), deviceHash, userCode, clientName, scopes, expiresAt)
		if errors.Is(err, store.ErrExists) {
			continue
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
		break
	}
	if created.UserCode == "" {
		s.internalError(c, errors.New("could not allocate unique user verification code"))
		return
	}

	base := strings.TrimRight(s.Cfg.PublicBaseURL, "/")
	verificationURI := base + "/cli-auth"
	verificationURIComplete := verificationURI + "?code=" + created.UserCode
	c.JSON(http.StatusCreated, gin.H{
		"device_code":               deviceCode,
		"user_code":                 created.UserCode,
		"verification_uri":          verificationURI,
		"verification_uri_complete": verificationURIComplete,
		"expires_in":                int(cliDeviceTTL.Seconds()),
		"expires_at":                created.ExpiresAt,
		"interval":                  cliDevicePollInterval,
		"scopes":                    scopes,
	})
}

type pollCLIDeviceRequest struct {
	DeviceCode string `json:"device_code"`
}

func (s *Server) pollCLIDeviceAuth(c *gin.Context) {
	limitKey := c.ClientIP() + "|cli-device-poll"
	if !s.limiter.allow(limitKey) {
		fail(c, http.StatusTooManyRequests, "rate_limited", "too many poll attempts; try again later")
		return
	}

	var req pollCLIDeviceRequest
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.DeviceCode) == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "device_code is required")
		return
	}
	deviceHash := auth.HashToken(strings.TrimSpace(req.DeviceCode))
	ctx := c.Request.Context()

	rec, err := s.Store.CLIDeviceCodeByHash(ctx, deviceHash)
	if errors.Is(err, store.ErrNotFound) {
		s.limiter.record(limitKey)
		fail(c, http.StatusNotFound, "not_found", "device authorization code not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}

	switch rec.Status {
	case "pending":
		c.JSON(http.StatusAccepted, gin.H{"status": "pending", "expires_at": rec.ExpiresAt})
	case "denied":
		fail(c, http.StatusForbidden, "access_denied", "device authorization was denied by the user")
	case "expired":
		fail(c, http.StatusGone, "expired_token", "device authorization code has expired")
	case "consumed":
		fail(c, http.StatusGone, "already_consumed", "device authorization code has already been consumed")
	case "approved":
		if s.Cipher == nil {
			fail(c, http.StatusServiceUnavailable, "cipher_unavailable", "token encryption cipher is unavailable")
			return
		}
		consumed, err := s.Store.ConsumeApprovedCLIDeviceCode(ctx, deviceHash)
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusGone, "already_consumed", "device authorization code has already been consumed")
			return
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
		plaintext, err := s.Cipher.Decrypt(consumed.TokenCiphertext, consumed.TokenNonce)
		if err != nil {
			s.internalError(c, err)
			return
		}
		s.limiter.reset(limitKey)
		c.JSON(http.StatusOK, gin.H{
			"status":   "approved",
			"token":    plaintext,
			"token_id": consumed.TokenID,
			"scopes":   scopesFrom(consumed.RequestedScopes),
			"org_id":   consumed.OrgID,
			"user_id":  consumed.UserID,
		})
	default:
		fail(c, http.StatusGone, "expired_token", "device authorization code is no longer valid")
	}
}

func (s *Server) cliDeviceInfo(c *gin.Context) {
	code := strings.ToUpper(strings.TrimSpace(c.Query("code")))
	if code == "" {
		fail(c, http.StatusBadRequest, "invalid_code", "code query parameter is required")
		return
	}
	rec, err := s.Store.CLIDeviceCodeByUserCode(c.Request.Context(), code)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "device authorization code not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"device_code": rec})
}

type approveCLIDeviceRequest struct {
	UserCode  string   `json:"user_code"`
	Approve   *bool    `json:"approve"`
	TokenName string   `json:"token_name"`
	Scopes    []string `json:"scopes"`
	Days      int      `json:"days"`
}

func (s *Server) approveCLIDeviceAuth(c *gin.Context) {
	if c.GetString(ctxAuthKind) == "api_token" {
		fail(c, http.StatusForbidden, "session_required", "CLI device authorization must be approved from an interactive browser session")
		return
	}
	user, _ := currentUser(c)
	var req approveCLIDeviceRequest
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.UserCode) == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "user_code is required")
		return
	}
	if req.Days < 0 || req.Days > 365 {
		fail(c, http.StatusBadRequest, "invalid_body", "days must be between 0 and 365")
		return
	}

	ctx := c.Request.Context()
	rec, err := s.Store.CLIDeviceCodeByUserCode(ctx, req.UserCode)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "device authorization code not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if rec.Status != "pending" {
		fail(c, http.StatusConflict, "conflict", "device authorization code is already "+rec.Status)
		return
	}

	approve := true
	if req.Approve != nil {
		approve = *req.Approve
	}
	if !approve {
		denied, err := s.Store.DenyCLIDeviceCode(ctx, rec.UserCode, user.OrgID, user.ID)
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "device authorization code not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "conflict", "device authorization code is no longer pending")
			return
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
		s.Store.Audit(ctx, user.OrgID, &user.ID, "cli_device.denied", rec.UserCode)
		c.JSON(http.StatusOK, gin.H{"device_code": denied})
		return
	}

	scopes, ok := normalizeAndValidateCLIScopes(req.Scopes, scopesFrom(rec.RequestedScopes))
	if !ok {
		fail(c, http.StatusBadRequest, "invalid_scope", "scopes must be read, write, admin or agent:write")
		return
	}
	for _, sc := range scopes {
		if sc == "admin" && roleRank(user.Role) < roleRank("admin") {
			fail(c, http.StatusForbidden, "forbidden", "non-admin users cannot grant the admin scope")
			return
		}
	}
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "cipher_unavailable", "token encryption cipher is unavailable")
		return
	}

	tokenName := strings.TrimSpace(req.TokenName)
	if tokenName == "" {
		tokenName = rec.ClientName + " (" + rec.UserCode + ")"
	}
	if len(tokenName) > 120 {
		tokenName = tokenName[:120]
	}

	var expires *time.Time
	if req.Days > 0 {
		t := time.Now().UTC().Add(time.Duration(req.Days) * 24 * time.Hour)
		expires = &t
	}

	token, tokHash, err := auth.NewToken(auth.APIPrefix)
	if err != nil {
		s.internalError(c, err)
		return
	}
	tokRecord, err := s.Store.CreateAPIToken(ctx, user.ID, tokenName, auth.TokenPrefix(token), tokHash, scopes, expires)
	if err != nil {
		s.internalError(c, err)
		return
	}
	ct, nonce, err := s.Cipher.Encrypt(token)
	if err != nil {
		_ = s.Store.RevokeAPIToken(ctx, user.ID, tokRecord.ID)
		s.internalError(c, err)
		return
	}

	approved, err := s.Store.ApproveCLIDeviceCode(ctx, rec.UserCode, user.OrgID, user.ID, tokRecord.ID, scopes, ct, nonce)
	if err != nil {
		_ = s.Store.RevokeAPIToken(ctx, user.ID, tokRecord.ID)
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "device authorization code not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "conflict", "device authorization code is no longer pending")
			return
		}
		s.internalError(c, err)
		return
	}

	s.Store.Audit(ctx, user.OrgID, &user.ID, "cli_device.approved", rec.UserCode)
	c.JSON(http.StatusOK, gin.H{"device_code": approved, "token_id": tokRecord.ID})
}
