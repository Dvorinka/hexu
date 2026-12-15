package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/notifications"
	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/telemetry"
)

func validateSIEMEndpoint(mode, endpoint string) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return errors.New("endpoint is required")
	}
	switch mode {
	case "webhook", "otlp_logs":
		_, _, err := notifications.ValidateWebhookURL(endpoint)
		return err
	case "syslog_tls":
		ep := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(endpoint, "tls://"), "syslog://"), "tcp://")
		host, port, err := net.SplitHostPort(ep)
		if err != nil {
			host = ep
			port = "6514"
		}
		if host == "" {
			return errors.New("syslog endpoint requires a host")
		}
		_, _, err = notifications.ValidateWebhookURL("https://" + net.JoinHostPort(host, port))
		return err
	default:
		return errors.New("mode must be webhook, syslog_tls or otlp_logs")
	}
}

func (s *Server) listSIEMSinks(c *gin.Context) {
	user, _ := currentUser(c)
	sinks, err := s.Store.ListSIEMSinks(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"sinks": sinks})
}

type createSIEMSinkRequest struct {
	Name     string            `json:"name"`
	Mode     string            `json:"mode"`
	Endpoint string            `json:"endpoint"`
	Secret   string            `json:"secret"`
	Headers  map[string]string `json:"headers"`
	Enabled  *bool             `json:"enabled"`
}

func (s *Server) createSIEMSink(c *gin.Context) {
	user, _ := currentUser(c)
	var req createSIEMSinkRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid SIEM sink payload")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Mode = strings.TrimSpace(req.Mode)
	req.Endpoint = strings.TrimSpace(req.Endpoint)
	if req.Name == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "name is required")
		return
	}
	if err := validateSIEMEndpoint(req.Mode, req.Endpoint); err != nil {
		fail(c, http.StatusBadRequest, "invalid_endpoint", "SIEM endpoint is not allowed: "+err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	var ct, nonce []byte
	if req.Secret != "" {
		if s.Cipher == nil {
			s.internalError(c, errors.New("cipher unavailable"))
			return
		}
		var err error
		ct, nonce, err = s.Cipher.Encrypt(req.Secret)
		if err != nil {
			s.internalError(c, err)
			return
		}
	}
	headersRaw := json.RawMessage(`{}`)
	if req.Headers != nil {
		b, err := json.Marshal(req.Headers)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_body", "invalid headers")
			return
		}
		headersRaw = b
	}
	sink, err := s.Store.CreateSIEMSink(c.Request.Context(), store.SIEMSink{
		OrgID: user.OrgID, Name: req.Name, Mode: req.Mode, Endpoint: req.Endpoint,
		SecretCT: ct, SecretNonce: nonce, HeadersJSON: headersRaw, Enabled: enabled,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "siem.sink.create", req.Name)
	c.JSON(http.StatusCreated, gin.H{"sink": sink})
}

func (s *Server) deleteSIEMSink(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "sink id must be a uuid")
		return
	}
	if err := s.Store.DeleteSIEMSink(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "SIEM sink not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "siem.sink.delete", id.String())
	c.Status(http.StatusNoContent)
}

func (s *Server) flushSIEMSink(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "sink id must be a uuid")
		return
	}
	sink, err := s.Store.SIEMSinkByID(ctx, user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "SIEM sink not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	delivered, deliverErr := s.flushSIEMSinkCore(ctx, sink)
	if deliverErr != nil {
		if errors.Is(deliverErr, errSIEMDelivery) {
			fail(c, http.StatusBadGateway, "siem_delivery_failed", "SIEM delivery failed: "+deliverErr.Error())
			return
		}
		s.internalError(c, deliverErr)
		return
	}
	updated, err := s.Store.SIEMSinkByID(ctx, user.OrgID, sink.ID)
	if err != nil {
		updated = sink
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "siem.sink.flush", sink.Name)
	c.JSON(http.StatusOK, gin.H{"delivered": delivered, "sink": updated})
}

var errSIEMDelivery = errors.New("siem delivery failed")

// flushSIEMSinkCore delivers one bounded batch (200 events) for a sink and
// advances its cursor. Delivery failures are recorded on the sink and
// wrapped in errSIEMDelivery so callers can distinguish upstream errors
// from internal ones. Returns delivered count (0 when nothing pending).
func (s *Server) flushSIEMSinkCore(ctx context.Context, sink store.SIEMSink) (int, error) {
	secret := ""
	if s.Cipher != nil && len(sink.SecretCT) > 0 {
		sec, err := s.Cipher.Decrypt(sink.SecretCT, sink.SecretNonce)
		if err != nil {
			return 0, err
		}
		secret = sec
	}
	headers := map[string]string{}
	if len(sink.HeadersJSON) > 0 {
		_ = json.Unmarshal(sink.HeadersJSON, &headers)
	}
	events, err := s.Store.AuditEventsAfterCursor(ctx, sink.OrgID, sink.CursorCreatedAt, sink.CursorEventID, 200)
	if err != nil {
		return 0, err
	}
	if len(events) == 0 {
		return 0, nil
	}
	siemEvents := make([]telemetry.SIEMEvent, 0, len(events))
	for _, e := range events {
		se := telemetry.SIEMEvent{
			ID: e.ID.String(), ActorEmail: e.ActorEmail, ActorName: e.ActorName,
			Action: e.Action, Subject: e.Subject, Metadata: e.Metadata, CreatedAt: e.CreatedAt,
		}
		if e.OrgID != nil {
			se.OrgID = e.OrgID.String()
		}
		if e.UserID != nil {
			uid := e.UserID.String()
			se.UserID = &uid
		}
		siemEvents = append(siemEvents, se)
	}
	cfg := telemetry.SIEMSinkConfig{
		Mode: sink.Mode, Endpoint: sink.Endpoint, Secret: secret, Headers: headers, Timeout: 10 * time.Second,
	}
	if err := telemetry.DeliverSIEM(ctx, nil, cfg, siemEvents); err != nil {
		_ = s.Store.RecordSIEMError(ctx, sink.OrgID, sink.ID, err.Error())
		return 0, fmt.Errorf("%w: %s", errSIEMDelivery, err.Error())
	}
	last := events[len(events)-1]
	if err := s.Store.AdvanceSIEMCursor(ctx, sink.OrgID, sink.ID, last, len(events)); err != nil {
		return 0, err
	}
	return len(events), nil
}

// ProcessDueSIEMFlush delivers pending audit events to enabled SIEM sinks
// on the HexuSIEMFlushInterval cadence (leader tick only). Each tick
// flushes at most one 200-event batch per sink; the next tick continues
// from the advanced cursor.
func (s *Server) ProcessDueSIEMFlush(ctx context.Context) error {
	if s.Cfg == nil || s.Cfg.SIEMFlushInterval <= 0 {
		return nil
	}
	now := time.Now().UTC()
	next := s.nextSIEMFlushUnixNano.Load()
	if next > 0 && now.UnixNano() < next {
		return nil
	}
	s.nextSIEMFlushUnixNano.Store(now.Add(s.Cfg.SIEMFlushInterval).UnixNano())
	sinks, err := s.Store.ListEnabledSIEMSinks(ctx, 100)
	if err != nil {
		return err
	}
	var firstErr error
	for _, sink := range sinks {
		delivered, flushErr := s.flushSIEMSinkCore(ctx, sink)
		if flushErr != nil {
			if firstErr == nil {
				firstErr = flushErr
			}
			continue
		}
		if delivered > 0 {
			s.Store.Audit(ctx, sink.OrgID, nil, "siem.sink.flush_scheduled", sink.Name)
		}
	}
	return firstErr
}
