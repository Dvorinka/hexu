package api

import (
	"bytes"
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/reports"
	"github.com/dvorinka/hexu/internal/store"
)

func parseAuditTime(c *gin.Context, key string) (*time.Time, bool) {
	raw := strings.TrimSpace(c.Query(key))
	if raw == "" {
		return nil, true
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_param", key+" must be an RFC3339 timestamp")
		return nil, false
	}
	return &t, true
}

func (s *Server) listAuditEvents(c *gin.Context) {
	user, _ := currentUser(c)
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "json")))
	if format != "json" && format != "csv" {
		fail(c, http.StatusBadRequest, "invalid_format", "format must be json or csv")
		return
	}
	limit, offset, ok := boundedPageParams(c, 100, 500)
	if !ok {
		return
	}
	var userID *uuid.UUID
	if raw := strings.TrimSpace(c.Query("user_id")); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_user_id", "user_id must be a uuid")
			return
		}
		userID = &parsed
	}
	since, ok := parseAuditTime(c, "since")
	if !ok {
		return
	}
	until, ok := parseAuditTime(c, "until")
	if !ok {
		return
	}
	events, total, err := s.Store.AuditEvents(c.Request.Context(), user.OrgID, store.AuditFilter{
		Action:  strings.TrimSpace(c.Query("action")),
		UserID:  userID,
		Subject: strings.TrimSpace(c.Query("subject")),
		Query:   strings.TrimSpace(c.Query("q")),
		Since:   since,
		Until:   until,
		Limit:   limit,
		Offset:  offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	if format == "csv" {
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		_ = w.Write([]string{"id", "created_at", "action", "subject", "actor_email", "actor_name", "user_id", "metadata"})
		for _, e := range events {
			uid := ""
			if e.UserID != nil {
				uid = e.UserID.String()
			}
			_ = w.Write([]string{
				e.ID.String(),
				e.CreatedAt.UTC().Format(time.RFC3339),
				reports.NeutralizeCSVCell(e.Action),
				reports.NeutralizeCSVCell(e.Subject),
				reports.NeutralizeCSVCell(e.ActorEmail),
				reports.NeutralizeCSVCell(e.ActorName),
				uid,
				reports.NeutralizeCSVCell(string(e.Metadata)),
			})
		}
		w.Flush()
		if err := w.Error(); err != nil {
			s.internalError(c, err)
			return
		}
		c.Header("Content-Disposition", "attachment; filename="+strconv.Quote("hexu-audit-events.csv"))
		c.Header("Cache-Control", "private, no-store")
		c.Data(http.StatusOK, "text/csv; charset=utf-8", buf.Bytes())
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"events": events,
		"page":   gin.H{"limit": limit, "offset": offset, "total": total},
	})
}
