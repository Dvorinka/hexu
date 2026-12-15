package api

import (
	"encoding/json"
	"errors"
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
	secret := ""
	if s.Cipher != nil && len(sink.SecretCT) > 0 {
		sec, err := s.Cipher.Decrypt(sink.SecretCT, sink.SecretNonce)
		if err != nil {
			s.internalError(c, err)
			return
		}
		secret = sec
	}
	headers := map[string]string{}
	if len(sink.HeadersJSON) > 0 {
		_ = json.Unmarshal(sink.HeadersJSON, &headers)
	}
	events, err := s.Store.AuditEventsAfterCursor(ctx, user.OrgID, sink.CursorCreatedAt, sink.CursorEventID, 200)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if len(events) == 0 {
		c.JSON(http.StatusOK, gin.H{"delivered": 0, "sink": sink})
		return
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
		_ = s.Store.RecordSIEMError(ctx, user.OrgID, sink.ID, err.Error())
		fail(c, http.StatusBadGateway, "siem_delivery_failed", "SIEM delivery failed: "+err.Error())
		return
	}
	last := events[len(events)-1]
	if err := s.Store.AdvanceSIEMCursor(ctx, user.OrgID, sink.ID, last, len(events)); err != nil {
		s.internalError(c, err)
		return
	}
	updated, err := s.Store.SIEMSinkByID(ctx, user.OrgID, sink.ID)
	if err != nil {
		updated = sink
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "siem.sink.flush", sink.Name)
	c.JSON(http.StatusOK, gin.H{"delivered": len(events), "sink": updated})
}
