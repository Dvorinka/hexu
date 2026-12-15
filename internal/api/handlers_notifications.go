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
	if !notifications.ValidPayloadMode(d.PayloadMode) {
		return d, "", errors.New("payload_mode must be generic, slack, email, pagerduty, discord, teams, linear, or jira")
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
	// Generic and the Wave 6A adapters carry an optional HEXU signing secret
	// (generic requires one per the database CHECK); slack/email never do.
	if withSecret && d.PayloadMode != notifications.ModeSlack {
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
	// slack/email forbid one (database CHECK constraints); the Wave 6A adapters
	// sign only when a secret is configured.
	signable := notifications.ValidPayloadMode(req.PayloadMode) &&
		req.PayloadMode != notifications.ModeSlack && req.PayloadMode != notifications.ModeEmail
	needsSecret := req.RotateSecret || (signable && req.PayloadMode == notifications.ModeGeneric && !existing.HasSigningSecret)
	d, secret, err := s.prepareDestination(req, needsSecret)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_destination", err.Error())
		return
	}
	d.OrgID, d.ID = user.OrgID, id
	rotate := needsSecret || (req.PayloadMode != notifications.ModeGeneric && existing.HasSigningSecret && !signable)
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
		if !notifications.ValidAlertEvent(e) {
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
	body := delivery.Payload
	// PagerDuty Events API v2 requires the integration routing key in the
	// body; destinations configure it as ?routing_key= on the webhook URL.
	if dest.PayloadMode == notifications.ModePagerDuty {
		if rk := target.Query().Get("routing_key"); rk != "" {
			var decoded map[string]any
			if err := json.Unmarshal(body, &decoded); err == nil {
				decoded["routing_key"] = rk
				if injected, err := json.Marshal(decoded); err == nil {
					body = injected
				}
			}
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return record("permanent_failure", nil, "build request: "+err.Error(), "failed", nil)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "HEXU-Notifications/1")
	req.Header.Set("X-Hexu-Event", delivery.EventType)
	req.Header.Set("X-Hexu-Delivery", delivery.ID.String())
	if dest.PayloadMode == notifications.ModePagerDuty {
		if rk := target.Query().Get("routing_key"); rk != "" {
			req.Header.Set("X-PagerDuty-Routing-Key", rk)
		}
	}
	// Sign whenever the destination carries a signing secret (generic always
	// does; Wave 6A adapters do when configured). Slack/email never carry one.
	if len(dest.SigningSecretCiphertext) > 0 {
		secret, err := s.Cipher.Decrypt(dest.SigningSecretCiphertext, dest.SigningSecretNonce)
		if err != nil {
			return record("permanent_failure", nil, "signing secret unreadable", "failed", nil)
		}
		ts := time.Now().UTC()
		req.Header.Set("X-Hexu-Timestamp", strconv.FormatInt(ts.Unix(), 10))
		req.Header.Set("X-Hexu-Body-SHA256", notifications.BodyDigest(body))
		req.Header.Set("X-Hexu-Signature", "v1="+notifications.Sign(secret, ts, body))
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

// --- Event-driven alerting (Wave 6A) ---

type postureSummary struct {
	ActiveFindings          int            `json:"active_findings"`
	BySeverity              map[string]int `json:"by_severity"`
	KEVCount                int            `json:"kev_count"`
	MaliciousCount          int            `json:"malicious_count"`
	SLABreachedCount        int            `json:"sla_breached_count"`
	ExpiringRiskAcceptances int            `json:"expiring_risk_acceptances"`
}

type alertSweepResult struct {
	EvaluatedFindings       int            `json:"evaluated_findings"`
	ExpiringRiskAcceptances int            `json:"expiring_risk_acceptances"`
	DeliveriesCreated       int            `json:"deliveries_created"`
	DeliveriesDuplicate     int            `json:"deliveries_duplicate"`
	ByEvent                 map[string]int `json:"by_event"`
}

type digestResult struct {
	Summary             postureSummary `json:"summary"`
	DeliveriesCreated   int            `json:"deliveries_created"`
	DeliveriesDuplicate int            `json:"deliveries_duplicate"`
}

type postureData struct {
	findings    []store.AlertFinding
	acceptances []store.ExpiringRiskAcceptance
	summary     postureSummary
}

func notificationSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return "critical"
	case "HIGH":
		return "error"
	case "MEDIUM", "MODERATE":
		return "warning"
	case "LOW":
		return "info"
	default:
		return "warning"
	}
}

func normalizedFindingSeverity(raw string) string {
	sev := strings.ToUpper(strings.TrimSpace(raw))
	if sev == "MODERATE" {
		return "MEDIUM"
	}
	switch sev {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return sev
	default:
		return "UNKNOWN"
	}
}

func isMaliciousFinding(f store.AlertFinding) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(f.VulnerabilityID)), "MAL-") ||
		strings.EqualFold(strings.TrimSpace(f.Severity), "malicious_package")
}

func slaBreached(f store.AlertFinding, slaDays map[string]int, now time.Time) bool {
	if len(slaDays) == 0 {
		return false
	}
	pub, err := time.Parse(time.RFC3339, strings.TrimSpace(f.Published))
	if err != nil {
		pub, err = time.Parse("2006-01-02", strings.TrimSpace(f.Published))
		if err != nil {
			return false // age unprovable; never fabricate a breach
		}
	}
	key := strings.ToLower(normalizedFindingSeverity(f.Severity))
	if f.KEV {
		key = "kev"
	}
	days, ok := slaDays[key]
	if !ok {
		return false
	}
	return int(now.Sub(pub).Hours()/24) > days
}

// loadPosture gathers active latest-default-branch findings, expiring risk
// acceptances, and the org policy SLA thresholds into one summary.
func (s *Server) loadPosture(ctx context.Context, orgID uuid.UUID, now time.Time) (postureData, error) {
	findings, err := s.Store.AlertFindings(ctx, orgID)
	if err != nil {
		return postureData{}, err
	}
	acceptances, err := s.Store.ExpiringRiskAcceptances(ctx, orgID, now, now.Add(7*24*time.Hour))
	if err != nil {
		return postureData{}, err
	}
	pol, err := s.Store.OrgPolicy(ctx, orgID)
	if err != nil {
		return postureData{}, err
	}
	summary := postureSummary{
		ActiveFindings:          len(findings),
		BySeverity:              map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0},
		ExpiringRiskAcceptances: len(acceptances),
	}
	for _, f := range findings {
		summary.BySeverity[strings.ToLower(normalizedFindingSeverity(f.Severity))]++
		if f.KEV {
			summary.KEVCount++
		}
		if isMaliciousFinding(f) {
			summary.MaliciousCount++
		}
		if slaBreached(f, pol.SLADays, now) {
			summary.SLABreachedCount++
		}
	}
	return postureData{findings: findings, acceptances: acceptances, summary: summary}, nil
}

func findingAlertContext(f store.AlertFinding) *notifications.AlertContext {
	return &notifications.AlertContext{
		VulnerabilityID: f.VulnerabilityID,
		PackageName:     f.PackageName,
		PackagePURL:     f.PackagePURL,
		SourcePath:      f.SourcePath,
		Summary:         f.VulnerabilityID + " in " + f.PackageName + " (" + f.SourcePath + ")",
		KEV:             f.KEV,
	}
}

type alertCandidate struct {
	event       string
	severity    string
	projectID   uuid.UUID
	fingerprint string
	scanDerived bool
	scanCtx     *notifications.ScanContext
}

// runAlertSweep evaluates KEV, malicious, SLA, and expiring-acceptance
// alerts against enabled rules. Deterministic dedup keys make repeated
// sweeps create zero duplicate deliveries.
func (s *Server) runAlertSweep(ctx context.Context, orgID uuid.UUID, now time.Time) (alertSweepResult, error) {
	posture, err := s.loadPosture(ctx, orgID, now)
	if err != nil {
		return alertSweepResult{}, err
	}
	pol, err := s.Store.OrgPolicy(ctx, orgID)
	if err != nil {
		return alertSweepResult{}, err
	}
	rules, destinations, err := s.Store.EnabledNotificationRules(ctx, orgID, uuid.Nil)
	if err != nil {
		return alertSweepResult{}, err
	}
	var candidates []alertCandidate
	for _, f := range posture.findings {
		base := &notifications.ScanContext{
			ProjectID: f.ProjectID, ProjectName: f.ProjectName, RepoFullName: f.RepoFullName,
			ScanType: "dependency-vulnerabilities", OccurredAt: now,
			Alert: findingAlertContext(f),
		}
		fingerprint := f.VulnerabilityID + "|" + f.PackagePURL + "|" + f.SourcePath
		if f.KEV {
			candidates = append(candidates, alertCandidate{
				event: notifications.EventIntelKEVMatched, severity: notificationSeverity(f.Severity),
				projectID: f.ProjectID, fingerprint: fingerprint, scanDerived: true, scanCtx: base,
			})
		}
		if isMaliciousFinding(f) {
			candidates = append(candidates, alertCandidate{
				event: notifications.EventIntelMaliciousDetected, severity: "critical",
				projectID: f.ProjectID, fingerprint: fingerprint, scanDerived: true, scanCtx: base,
			})
		}
		if slaBreached(f, pol.SLADays, now) {
			candidates = append(candidates, alertCandidate{
				event: notifications.EventPolicySLABreached, severity: notificationSeverity(f.Severity),
				projectID: f.ProjectID, fingerprint: fingerprint, scanDerived: true, scanCtx: base,
			})
		}
	}
	for _, a := range posture.acceptances {
		exp := a.ExpiresAt
		candidates = append(candidates, alertCandidate{
			event: notifications.EventRiskAcceptanceExpiring, severity: "warning",
			projectID: a.ProjectID, fingerprint: "risk:" + a.ID.String() + ":" + exp.UTC().Format("2006-01-02"),
			scanDerived: false,
			scanCtx: &notifications.ScanContext{
				ProjectID: a.ProjectID, ProjectName: a.ProjectName, OccurredAt: now,
				Alert: &notifications.AlertContext{Title: a.Title, ExpiresAt: &exp},
			},
		})
	}
	result := alertSweepResult{
		EvaluatedFindings:       len(posture.findings),
		ExpiringRiskAcceptances: len(posture.acceptances),
		ByEvent:                 map[string]int{},
	}
	for _, cand := range candidates {
		for _, rule := range rules {
			scanTypes := rule.ScanTypes
			if !cand.scanDerived {
				scanTypes = nil // scan-type filters only constrain scan-derived events
			}
			if !notifications.RuleMatches(&cand.projectID, rule.ProjectID, scanTypes, rule.Events, rule.MinSeverity, "dependency-vulnerabilities", cand.event, cand.severity) {
				continue
			}
			dest := destinations[rule.DestinationID]
			body, err := notifications.BuildPayload(dest.PayloadMode, cand.event, cand.severity, cand.scanCtx, dest.Name, now)
			if err != nil {
				return result, err
			}
			ruleID := rule.ID
			dedupKey := notifications.AlertDedupKey(cand.event, cand.projectID, cand.fingerprint)
			_, created, err := s.Store.EnsureNotificationDeliveryCreated(ctx, store.NotificationDelivery{
				OrgID: orgID, DestinationID: dest.ID, RuleID: &ruleID,
				EventType: cand.event, Severity: cand.severity, Payload: body,
				MaxAttempts: notificationMaxAttempts, DedupKey: dedupKey,
			})
			if err != nil {
				return result, err
			}
			if created {
				result.DeliveriesCreated++
				result.ByEvent[cand.event]++
			} else {
				result.DeliveriesDuplicate++
			}
		}
	}
	return result, nil
}

// runDigest compiles the org posture summary and queues one delivery per
// enabled digest.summary rule for today (deduplicated per rule per day).
func (s *Server) runDigest(ctx context.Context, orgID uuid.UUID, now time.Time) (digestResult, error) {
	posture, err := s.loadPosture(ctx, orgID, now)
	if err != nil {
		return digestResult{}, err
	}
	rules, destinations, err := s.Store.EnabledNotificationRules(ctx, orgID, uuid.Nil)
	if err != nil {
		return digestResult{}, err
	}
	result := digestResult{Summary: posture.summary}
	severity := "info"
	if posture.summary.KEVCount > 0 || posture.summary.MaliciousCount > 0 || posture.summary.SLABreachedCount > 0 {
		severity = "warning"
	}
	counts := map[string]int{
		"active_findings":           posture.summary.ActiveFindings,
		"critical":                  posture.summary.BySeverity["critical"],
		"high":                      posture.summary.BySeverity["high"],
		"medium":                    posture.summary.BySeverity["medium"],
		"low":                       posture.summary.BySeverity["low"],
		"unknown":                   posture.summary.BySeverity["unknown"],
		"kev_count":                 posture.summary.KEVCount,
		"malicious_count":           posture.summary.MaliciousCount,
		"sla_breached_count":        posture.summary.SLABreachedCount,
		"expiring_risk_acceptances": posture.summary.ExpiringRiskAcceptances,
	}
	summaryText := fmt.Sprintf("Active findings %d (critical %d, high %d, medium %d, low %d, unknown %d); KEV matched %d; malicious %d; SLA breached %d; expiring risk acceptances (7d) %d.",
		counts["active_findings"], counts["critical"], counts["high"], counts["medium"], counts["low"], counts["unknown"],
		counts["kev_count"], counts["malicious_count"], counts["sla_breached_count"], counts["expiring_risk_acceptances"])
	scanCtx := &notifications.ScanContext{
		ProjectID: orgID, ProjectName: "organization", OccurredAt: now,
		Alert: &notifications.AlertContext{Summary: summaryText, Counts: counts},
	}
	dedupKey := notifications.AlertDedupKey(notifications.EventDigestSummary, orgID, now.UTC().Format("2006-01-02"))
	for _, rule := range rules {
		if rule.ProjectID != nil {
			continue // digests are org-wide; project rules receive per-project alerts
		}
		if !notifications.RuleMatches(nil, nil, nil, rule.Events, rule.MinSeverity, "", notifications.EventDigestSummary, severity) {
			continue
		}
		dest := destinations[rule.DestinationID]
		body, err := notifications.BuildPayload(dest.PayloadMode, notifications.EventDigestSummary, severity, scanCtx, dest.Name, now)
		if err != nil {
			return result, err
		}
		ruleID := rule.ID
		_, created, err := s.Store.EnsureNotificationDeliveryCreated(ctx, store.NotificationDelivery{
			OrgID: orgID, DestinationID: dest.ID, RuleID: &ruleID,
			EventType: notifications.EventDigestSummary, Severity: severity, Payload: body,
			MaxAttempts: notificationMaxAttempts, DedupKey: dedupKey,
		})
		if err != nil {
			return result, err
		}
		if created {
			result.DeliveriesCreated++
		} else {
			result.DeliveriesDuplicate++
		}
	}
	return result, nil
}

func (s *Server) evaluateNotificationAlerts(c *gin.Context) {
	user, _ := currentUser(c)
	result, err := s.runAlertSweep(c.Request.Context(), user.OrgID, time.Now().UTC())
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "notification.alerts.evaluate", fmt.Sprintf("created=%d duplicate=%d", result.DeliveriesCreated, result.DeliveriesDuplicate))
	c.JSON(http.StatusOK, result)
}

func (s *Server) sendNotificationDigest(c *gin.Context) {
	user, _ := currentUser(c)
	result, err := s.runDigest(c.Request.Context(), user.OrgID, time.Now().UTC())
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "notification.digest.send", fmt.Sprintf("created=%d duplicate=%d", result.DeliveriesCreated, result.DeliveriesDuplicate))
	c.JSON(http.StatusOK, result)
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
