//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
)

func TestPostureTrendsAndExecutiveAPIDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}
	srv := New(cfg, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	// POST snapshot requires write scope; session cookie passes requireScope.
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/reports/trends/snapshot", map[string]any{}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST snapshot = %d: %s", rec.Code, rec.Body.String())
	}
	var snapResp struct {
		Snapshot struct {
			TotalProjects int `json:"total_projects"`
		} `json:"snapshot"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &snapResp); err != nil {
		t.Fatal(err)
	}

	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/reports/trends?days=30", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET trends = %d: %s", rec.Code, rec.Body.String())
	}
	var trends struct {
		Days      int `json:"days"`
		Snapshots []struct {
			SnapshotDate string `json:"snapshot_date"`
		} `json:"snapshots"`
		Summary struct {
			Current *struct {
				TotalProjects int `json:"total_projects"`
			} `json:"current"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &trends); err != nil {
		t.Fatal(err)
	}
	if trends.Days != 30 || len(trends.Snapshots) == 0 || trends.Summary.Current == nil {
		t.Fatalf("trends=%+v", trends)
	}
	// days clamping
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/reports/trends?days=3", nil, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"days":7`) {
		t.Fatalf("clamp low = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/reports/trends?days=9999", nil, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"days":365`) {
		t.Fatalf("clamp high = %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/reports/executive", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET executive = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "hexu.report.executive.v1") {
		t.Fatalf("executive body missing schema: %s", rec.Body.String())
	}

	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/reports/executive?format=html", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET executive html = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("executive html content-type=%q", ct)
	}
	if !strings.Contains(rec.Body.String(), "Executive Security Report") {
		t.Fatalf("html missing heading: %s", rec.Body.String())
	}
	_ = ctx
}
