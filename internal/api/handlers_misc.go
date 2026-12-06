package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

func (s *Server) overview(c *gin.Context) {
	user, _ := currentUser(c)
	counts, err := s.Store.Counts(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"overview": counts})
}

func (s *Server) listProjects(c *gin.Context) {
	user, _ := currentUser(c)
	var projects []store.Project
	var err error
	if roleRank(user.Role) >= roleRank("admin") {
		projects, err = s.Store.Projects(c.Request.Context(), user.OrgID)
	} else {
		projects, err = s.Store.VisibleProjectsForUser(c.Request.Context(), user.OrgID, user.ID)
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"projects": projects})
}

func (s *Server) listJobs(c *gin.Context) {
	user, _ := currentUser(c)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	jobs, err := s.Store.Jobs(c.Request.Context(), user.OrgID, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"jobs": jobs})
}

func (s *Server) getJob(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "job id must be a uuid")
		return
	}
	job, err := s.Store.JobByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "job not found")
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"job": job})
}

func (s *Server) listWebhookDeliveries(c *gin.Context) {
	user, _ := currentUser(c)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	rows, err := s.Store.WebhookDeliveries(c.Request.Context(), user.OrgID, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deliveries": rows})
}

func (s *Server) listConnections(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.Connections(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"connections": rows})
}
