package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/notifications"
	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/store"
)

const notificationMaxAttempts = 5

var validNotificationSeverity = map[string]bool{"info": true, "warning": true, "error": true, "critical": true}

// retryAfterError asks the job runner to requeue with a specific delay.
type retryAfterError struct {
	delay time.Duration
	msg   string
}

type jobCancellationError struct {
	msg string
}

func (e *jobCancellationError) Error() string         { return e.msg }
func (e *jobCancellationError) JobCancellation() bool { return true }

func cancelJobBecause(format string, args ...any) error {
	return &jobCancellationError{msg: fmt.Sprintf(format, args...)}
}

func (e *retryAfterError) Error() string             { return e.msg }
func (e *retryAfterError) RetryDelay() time.Duration { return e.delay }

// destinationView redacts the endpoint: Slack-style webhook URLs and SMTP
// credentials are never returned to API clients.
func destinationView(d store.NotificationDestination) gin.H {
	display := d.URL
	if d.PayloadMode != notifications.ModeEmail {
		display = redactedURL(d.URL)
	}
	return gin.H{
		"id": d.ID, "name": d.Name, "url_display": display, "payload_mode": d.PayloadMode,
		"enabled": d.Enabled, "has_signing_secret": d.HasSigningSecret,
		"created_at": d.CreatedAt, "updated_at": d.UpdatedAt,
	}
}

// redactedURL reduces a webhook URL to scheme and host. It is idempotent, so
// it is safe for rows that already hold the redacted form.
func redactedURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/..."
}

// EncryptLegacyNotificationURLs seals webhook URLs stored in plaintext before
// url encryption existed. It is idempotent and safe to run on every start.
func (s *Server) EncryptLegacyNotificationURLs(ctx context.Context) error {
	legacy, err := s.Store.LegacyPlaintextNotificationURLs(ctx)
	if err != nil {
		return err
	}
	for _, d := range legacy {
		ct, nonce, err := s.Cipher.Encrypt(d.URL)
		if err != nil {
			return err
		}
		if err := s.Store.SetNotificationDestinationURL(ctx, d.ID, redactedURL(d.URL), ct, nonce); err != nil {
			return err
		}
	}
	if len(legacy) > 0 {
		s.Log.Info("encrypted legacy notification destination urls", zap.Int("count", len(legacy)))
	}
	return nil
}

// destinationURL returns the full endpoint for delivery.
func (s *Server) destinationURL(d store.NotificationDestination) (string, error) {
	if len(d.URLCiphertext) == 0 {
		return d.URL, nil // legacy row not yet migrated
	}
	return s.Cipher.Decrypt(d.URLCiphertext, d.URLNonce)
}

func newSigningSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "whsec_" + hex.EncodeToString(b), nil
}

type destinationRequest struct {
	Name         string                     `json:"name"`
	URL          string                     `json:"url"`
	PayloadMode  string                     `json:"payload_mode"`
	Enabled      *bool                      `json:"enabled"`
	RotateSecret bool                       `json:"rotate_secret"`
	Email        *notifications.EmailConfig `json:"email,omitempty"`
}

func (s *Server) listNotificationDestinations(c *gin.Context) {
	user, _ := currentUser(c)
	items, err := s.Store.NotificationDestinations(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	views := make([]gin.H, 0, len(items))
	for _, d := range items {
		views = append(views, destinationView(d))
	}
	c.JSON(http.StatusOK, gin.H{"destinations": views})
}

// prepareDestination validates a request and, for generic destinations,
// returns the encrypted signing secret plus the plaintext shown once.
func (s *Server) prepareDestination(req destinationRequest, withSecret bool) (store.NotificationDestination, string, error) {
	d := store.NotificationDestination{Name: strings.TrimSpace(req.Name), URL: strings.TrimSpace(req.URL), PayloadMode: req.PayloadMode, Enabled: true}
	if req.Enabled != nil {
		d.Enabled = *req.Enabled
	}
	if d.Name == "" || len(d.Name) > 80 {
		return d, "", errors.New("name is required and must be at most 80 characters")
	}
	if d.PayloadMode != notifications.ModeGeneric && d.PayloadMode != notifications.ModeSlack && d.PayloadMode != notifications.ModeEmail {
		return d, "", errors.New("payload_mode must be generic, slack, or email")
	}
	if d.PayloadMode == notifications.ModeEmail {
		if req.Email == nil {
			return d, "", errors.New("email configuration is required for email destinations")
		}
		norm, _, err := notifications.ValidateEmailConfig(*req.Email)
		if err != nil {
			return d, "", err
		}
		rawCfg, err := json.Marshal(norm)
		if err != nil {
			return d, "", err
		}
		d.URLCiphertext, d.URLNonce, err = s.Cipher.Encrypt(string(rawCfg))
		if err != nil {
			return d, "", err
		}
		d.URL = notifications.RedactedEmailDisplay(norm)
		return d, "", nil
	}
	if _, _, err := notifications.ValidateWebhookURL(d.URL); err != nil {
		return d, "", err
	}
	var err error
	d.URLCiphertext, d.URLNonce, err = s.Cipher.Encrypt(d.URL)
	if err != nil {
		return d, "", err
	}
	d.URL = redactedURL(d.URL)
	if d.PayloadMode == notifications.ModeGeneric && withSecret {
		secret, err := newSigningSecret()
		if err != nil {
			return d, "", err
		}
		d.SigningSecretCiphertext, d.SigningSecretNonce, err = s.Cipher.Encrypt(secret)
		if err != nil {
			return d, "", err
		}
		return d, secret, nil
	}
	return d, "", nil
}

func (s *Server) createNotificationDestination(c *gin.Context) {
	user, _ := currentUser(c)
	var req destinationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "name, url and payload_mode are required")
		return
	}
	d, secret, err := s.prepareDestination(req, true)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_destination", err.Error())
		return
	}
	d.OrgID, d.CreatedBy = user.OrgID, &user.ID
	out, err := s.Store.CreateNotificationDestination(c.Request.Context(), d)
	if errors.Is(err, store.ErrExists) {
		fail(c, http.StatusConflict, "name_exists", "a destination with this name already exists")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "notification_destination.create", out.ID.String())
	body := gin.H{"destination": destinationView(out)}
	if secret != "" {
		body["signing_secret"] = secret // shown exactly once
	}
	c.JSON(http.StatusCreated, body)
}

func (s *Server) updateNotificationDestination(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "destination id must be a uuid")
		return
	}
	var req destinationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "name, url and payload_mode are required")
		return
	}
	existing, err := s.Store.NotificationDestinationByID(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "destination not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	// A payload-mode change must flip the secret requirement: generic needs one,
	// slack forbids one (database CHECK constraints).
	needsSecret := req.RotateSecret || (req.PayloadMode == notifications.ModeGeneric && !existing.HasSigningSecret)
	d, secret, err := s.prepareDestination(req, needsSecret)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_destination", err.Error())
		return
	}
	d.OrgID, d.ID = user.OrgID, id
	rotate := needsSecret || (req.PayloadMode != notifications.ModeGeneric && existing.HasSigningSecret)
	out, err := s.Store.UpdateNotificationDestination(c.Request.Context(), d, rotate)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "destination not found")
		return
	}
	if errors.Is(err, store.ErrExists) {
		fail(c, http.StatusConflict, "name_exists", "a destination with this name already exists")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "notification_destination.update", id.String())
	body := gin.H{"destination": destinationView(out)}
	if secret != "" {
		body["signing_secret"] = secret
	}
	c.JSON(http.StatusOK, body)
}

func (s *Server) deleteNotificationDestination(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "destination id must be a uuid")
		return
	}
	if err := s.Store.DeleteNotificationDestination(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "destination not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "notification_destination.delete", id.String())
	c.Status(http.StatusNoContent)
}

func (s *Server) testNotificationDestination(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "destination id must be a uuid")
		return
	}
	dest, err := s.Store.NotificationDestinationByID(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "destination not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	now := time.Now().UTC()
	payload, err := notifications.BuildPayload(dest.PayloadMode, notifications.EventTest, "info", nil, dest.Name, now)
	if err != nil {
		s.internalError(c, err)
		return
	}
	deliveryID, err := s.Store.EnsureNotificationDelivery(c.Request.Context(), store.NotificationDelivery{
		OrgID: user.OrgID, DestinationID: dest.ID, EventType: notifications.EventTest, Severity: "info",
		Payload: payload, MaxAttempts: notificationMaxAttempts,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "notification_destination.test", id.String())
	c.JSON(http.StatusAccepted, gin.H{"delivery_id": deliveryID})
}

type ruleRequest struct {
	DestinationID uuid.UUID  `json:"destination_id"`
	ProjectID     *uuid.UUID `json:"project_id"`
	Name          string     `json:"name"`
	Enabled       *bool      `json:"enabled"`
	ScanTypes     []string   `json:"scan_types"`
	Events        []string   `json:"events"`
	MinSeverity   string     `json:"min_severity"`
}

func (s *Server) buildRule(ctx context.Context, orgID uuid.UUID, req ruleRequest) (store.NotificationRule, error) {
	r := store.NotificationRule{OrgID: orgID, DestinationID: req.DestinationID, ProjectID: req.ProjectID,
		Name: strings.TrimSpace(req.Name), Enabled: true, ScanTypes: req.ScanTypes, Events: req.Events, MinSeverity: req.MinSeverity}
	if req.Enabled != nil {
		r.Enabled = *req.Enabled
	}
	if r.ScanTypes == nil {
		r.ScanTypes = []string{}
	}
	if r.Events == nil {
		r.Events = []string{}
	}
	if r.MinSeverity == "" {
		r.MinSeverity = "info"
	}
	if r.Name == "" || len(r.Name) > 80 {
		return r, errors.New("name is required and must be at most 80 characters")
	}
	if !validNotificationSeverity[r.MinSeverity] {
		return r, errors.New("min_severity must be info, warning, error or critical")
	}
	for _, e := range r.Events {
		if e != notifications.EventScanSucceeded && e != notifications.EventScanFailed {
			return r, fmt.Errorf("unsupported event %q", e)
		}
	}
	for _, t := range r.ScanTypes {
		if t != string(scancontract.ScanDependencyVulnerabilities) &&
			t != string(scancontract.ScanSBOM) &&
			t != string(scancontract.ScanSecretDetection) &&
			t != string(scancontract.ScanMisconfiguration) {
			return r, fmt.Errorf("unsupported scan type %q", t)
		}
	}
	if _, err := s.Store.NotificationDestinationByID(ctx, orgID, r.DestinationID); err != nil {
		return r, errors.New("destination not found")
	}
	if r.ProjectID != nil {
		if _, err := s.Store.ProjectByID(ctx, orgID, *r.ProjectID); err != nil {
			return r, errors.New("project not found")
		}
	}
	return r, nil
}

func (s *Server) listNotificationRules(c *gin.Context) {
	user, _ := currentUser(c)
	rules, err := s.Store.NotificationRules(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"rules": rules})
}

func (s *Server) createNotificationRule(c *gin.Context) {
	user, _ := currentUser(c)
	var req ruleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "destination_id and name are required")
		return
	}
	r, err := s.buildRule(c.Request.Context(), user.OrgID, req)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_rule", err.Error())
		return
	}
	r.CreatedBy = &user.ID
	out, err := s.Store.CreateNotificationRule(c.Request.Context(), r)
	if errors.Is(err, store.ErrExists) {
		fail(c, http.StatusConflict, "name_exists", "a rule with this name already exists")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "notification_rule.create", out.ID.String())
	c.JSON(http.StatusCreated, gin.H{"rule": out})
}

func (s *Server) updateNotificationRule(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "rule id must be a uuid")
		return
	}
	var req ruleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "destination_id and name are required")
		return
	}
	r, err := s.buildRule(c.Request.Context(), user.OrgID, req)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_rule", err.Error())
		return
	}
	r.ID = id
	out, err := s.Store.UpdateNotificationRule(c.Request.Context(), r)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "rule not found")
		return
	}
	if errors.Is(err, store.ErrExists) {
		fail(c, http.StatusConflict, "name_exists", "a rule with this name already exists")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "notification_rule.update", id.String())
	c.JSON(http.StatusOK, gin.H{"rule": out})
}

func (s *Server) deleteNotificationRule(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "rule id must be a uuid")
		return
	}
	if err := s.Store.DeleteNotificationRule(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "rule not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "notification_rule.delete", id.String())
	c.Status(http.StatusNoContent)
}

func (s *Server) listNotificationDeliveries(c *gin.Context) {
	user, _ := currentUser(c)
	var destinationID *uuid.UUID
	if raw := c.Query("destination_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "destination_id must be a uuid")
			return
		}
		destinationID = &id
	}
	limit, _ := strconv.Atoi(c.Query("limit"))
	items, err := s.Store.NotificationDeliveries(c.Request.Context(), user.OrgID, destinationID, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deliveries": items})
}

// performScanNotificationEvent fans one terminal scan transition out to
// matching rules. Delivery creation is idempotent, so job retries are safe.
func (s *Server) performScanNotificationEvent(ctx context.Context, job store.Job) error {
	var payload struct {
		ScanRequestID string `json:"scan_request_id"`
		EventType     string `json:"event_type"`
	}
	if err := json.Unmarshal(job.Payload, &payload); err != nil {
		return cancelJobBecause("notification scan-event payload is permanently malformed: %v", err)
	}
	scanID, err := uuid.Parse(payload.ScanRequestID)
	if err != nil {
		return cancelJobBecause("notification scan-event scan id is permanently invalid: %v", err)
	}
	scan, err := s.Store.ScanRequestByID(ctx, job.OrgID, scanID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return cancelJobBecause("notification scan-event target no longer exists")
		}
		return err
	}
	eventType, severity, ok := notifications.EventForScanStatus(scan.Status)
	if !ok || eventType != payload.EventType {
		return nil // status moved on or is not notifiable; nothing truthful to send
	}
	project, err := s.Store.ProjectByID(ctx, job.OrgID, scan.ProjectID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return cancelJobBecause("notification scan-event project no longer exists")
		}
		return err
	}
	rules, destinations, err := s.Store.EnabledNotificationRules(ctx, job.OrgID, project.ID)
	if err != nil {
		return err
	}
	occurred := scan.UpdatedAt.UTC()
	scanCtx := &notifications.ScanContext{ScanRequestID: scan.ID, ProjectID: project.ID, ProjectName: project.Name,
		RepoFullName: project.RepoFullName, ScanType: scan.ScanType, Status: scan.Status, OccurredAt: occurred}
	for _, rule := range rules {
		if !notifications.RuleMatches(&project.ID, rule.ProjectID, rule.ScanTypes, rule.Events, rule.MinSeverity, scan.ScanType, eventType, severity) {
			continue
		}
		dest := destinations[rule.DestinationID]
		body, err := notifications.BuildPayload(dest.PayloadMode, eventType, severity, scanCtx, dest.Name, occurred)
		if err != nil {
			return err
		}
		ruleID := rule.ID
		if _, err := s.Store.EnsureNotificationDelivery(ctx, store.NotificationDelivery{
			OrgID: job.OrgID, DestinationID: dest.ID, RuleID: &ruleID, ScanRequestID: &scan.ID,
			EventType: eventType, Severity: severity, Payload: body, MaxAttempts: notificationMaxAttempts,
		}); err != nil {
			return err
		}
	}
	return nil
}

// performNotificationDelivery makes one signed HTTP attempt. Retryable
// outcomes return retryAfterError so the job runner reschedules with backoff.
func (s *Server) performNotificationDelivery(ctx context.Context, job store.Job) error {
	var payload struct {
		DeliveryID string `json:"delivery_id"`
	}
	if err := json.Unmarshal(job.Payload, &payload); err != nil {
		return cancelJobBecause("notification delivery payload is permanently malformed: %v", err)
	}
	id, err := uuid.Parse(payload.DeliveryID)
	if err != nil {
		return cancelJobBecause("notification delivery id is permanently invalid: %v", err)
	}
	delivery, dest, err := s.Store.NotificationDeliveryByID(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return cancelJobBecause("notification delivery target no longer exists")
		}
		return err
	}
	if delivery.Status == "succeeded" || delivery.Status == "failed" {
		return nil
	}
	attempt := delivery.Attempts + 1
	started := time.Now().UTC()
	record := func(outcome string, status *int, msg, state string, next *time.Time) error {
		return s.Store.RecordNotificationAttempt(ctx, id, attempt, outcome, status, msg, state, next, started)
	}
	if !dest.Enabled {
		return record("permanent_failure", nil, "destination is disabled", "failed", nil)
	}
	if dest.PayloadMode == notifications.ModeEmail {
		rawCfg, err := s.Cipher.Decrypt(dest.URLCiphertext, dest.URLNonce)
		if err != nil {
			return record("permanent_failure", nil, "email destination config unreadable", "failed", nil)
		}
		var cfg notifications.EmailConfig
		if err := json.Unmarshal([]byte(rawCfg), &cfg); err != nil {
			return record("permanent_failure", nil, "email destination config malformed", "failed", nil)
		}
		code, sendErr := notifications.SendEmail(ctx, cfg, delivery.Payload, delivery.EventType, delivery.Severity, delivery.ID)
		if sendErr == nil {
			c := code
			return record("succeeded", &c, "", "succeeded", nil)
		}
		var policy *notifications.URLPolicyError
		if errors.As(sendErr, &policy) {
			return record("permanent_failure", nil, policy.Error(), "failed", nil)
		}
		if notifications.RetryableSMTPCode(code) {
			c := code
			return s.retryOrFail(delivery, attempt, record, &c, "smtp "+strconv.Itoa(code))
		}
		if code >= 500 {
			c := code
			return record("permanent_failure", &c, "smtp "+strconv.Itoa(code), "failed", nil)
		}
		return s.retryOrFail(delivery, attempt, record, nil, "smtp transport error: "+boundedScheduleError(sendErr))
	}
	rawURL, err := s.destinationURL(dest)
	if err != nil {
		return record("permanent_failure", nil, "destination url unreadable", "failed", nil)
	}
	target, allowPrivate, err := notifications.ValidateWebhookURL(rawURL)
	if err != nil {
		return record("permanent_failure", nil, err.Error(), "failed", nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(delivery.Payload))
	if err != nil {
		return record("permanent_failure", nil, "build request: "+err.Error(), "failed", nil)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "HEXU-Notifications/1")
	req.Header.Set("X-Hexu-Event", delivery.EventType)
	req.Header.Set("X-Hexu-Delivery", delivery.ID.String())
	if dest.PayloadMode == notifications.ModeGeneric {
		secret, err := s.Cipher.Decrypt(dest.SigningSecretCiphertext, dest.SigningSecretNonce)
		if err != nil {
			return record("permanent_failure", nil, "signing secret unreadable", "failed", nil)
		}
		ts := time.Now().UTC()
		req.Header.Set("X-Hexu-Timestamp", strconv.FormatInt(ts.Unix(), 10))
		req.Header.Set("X-Hexu-Body-SHA256", notifications.BodyDigest(delivery.Payload))
		req.Header.Set("X-Hexu-Signature", "v1="+notifications.Sign(secret, ts, delivery.Payload))
	}
	resp, err := notifications.HTTPClient(10*time.Second, allowPrivate).Do(req)
	if err != nil {
		var policy *notifications.URLPolicyError
		if errors.As(err, &policy) {
			return record("permanent_failure", nil, policy.Error(), "failed", nil)
		}
		return s.retryOrFail(delivery, attempt, record, nil, "transport error: "+boundedScheduleError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = notifications.ReadBoundedResponse(resp.Body)
	code := resp.StatusCode
	switch {
	case code >= 200 && code < 300:
		return record("succeeded", &code, "", "succeeded", nil)
	case notifications.RetryableHTTPStatus(code):
		return s.retryOrFail(delivery, attempt, record, &code, "http status "+strconv.Itoa(code))
	default:
		return record("permanent_failure", &code, "http status "+strconv.Itoa(code), "failed", nil)
	}
}

func (s *Server) retryOrFail(d store.NotificationDelivery, attempt int, record func(string, *int, string, string, *time.Time) error, code *int, msg string) error {
	if attempt >= d.MaxAttempts {
		return record("retryable_failure", code, msg+" (attempts exhausted)", "failed", nil)
	}
	delay := notifications.RetryDelay(attempt)
	next := time.Now().UTC().Add(delay)
	if err := record("retryable_failure", code, msg, "retrying", &next); err != nil {
		return err
	}
	return &retryAfterError{delay: delay, msg: msg}
}
