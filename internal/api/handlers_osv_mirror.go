package api

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/osvmirror"
	"github.com/dvorinka/hexu/internal/store"
)

type osvMirrorEcosystemStatus struct {
	store.OSVMirrorEcosystem
	Configured bool `json:"configured"`
}

// getOSVMirrorStatus reports the local OSV mirror's settings and the sync
// state of each ecosystem: the configured ones in configured order, then any
// mirrored earlier and no longer configured. The mirror holds public advisory
// data shared by every organisation, so any signed-in user may read it.
func (s *Server) getOSVMirrorStatus(c *gin.Context) {
	cfg := s.Cfg
	if cfg == nil {
		cfg = &config.Config{}
	}
	rows, err := s.Store.ListOSVMirrorEcosystems(c.Request.Context())
	if err != nil {
		s.internalError(c, err)
		return
	}
	byName := make(map[string]store.OSVMirrorEcosystem, len(rows))
	for _, r := range rows {
		byName[r.Ecosystem] = r
	}
	out := make([]osvMirrorEcosystemStatus, 0, len(rows)+len(cfg.OSVMirrorEcosystems))
	configured := map[string]bool{}
	for _, eco := range cfg.OSVMirrorEcosystems {
		configured[eco] = true
		row, ok := byName[eco]
		if !ok {
			row = store.OSVMirrorEcosystem{Ecosystem: eco, Status: "pending"}
		}
		out = append(out, osvMirrorEcosystemStatus{OSVMirrorEcosystem: row, Configured: true})
	}
	for _, r := range rows {
		if !configured[r.Ecosystem] {
			out = append(out, osvMirrorEcosystemStatus{OSVMirrorEcosystem: r})
		}
	}
	enabled := len(cfg.OSVMirrorEcosystems) > 0
	source := ""
	if enabled {
		source = osvmirror.Describe(cfg.OSVMirrorURL)
	}
	c.JSON(http.StatusOK, gin.H{
		"enabled":              enabled,
		"source":               source,
		"interval_seconds":     int64(cfg.OSVMirrorInterval.Seconds()),
		"full_refresh_seconds": int64(cfg.OSVMirrorFullRefresh.Seconds()),
		"ecosystems":           out,
	})
}
