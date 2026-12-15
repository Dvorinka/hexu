//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
)

func TestWave7BRegistryImageDigestScanDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)

	const wantDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	ociSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case "/v2/library/app/manifests/latest":
			w.Header().Set("Docker-Content-Digest", wantDigest)
			_, _ = w.Write([]byte(`{"schemaVersion":2}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ociSrv.Close()

	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	cfg := &config.Config{
		Env: "development", SessionTTL: time.Hour, ManifestMaxBytes: 4 << 20,
		PublicBaseURL: "http://localhost:18080",
		SecretKey:     []byte("01234567890123456789012345678901"),
	}
	srv := New(cfg, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "w7b-" + uuid.NewString()[:8], Name: "w7b-app",
		Provider: "github", RepoFullName: "acme/w7b-app", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("upsert project: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(ctx, `DELETE FROM orgs WHERE id=$1`, owner.OrgID)
	})

	createRec := doJSONRequest(srv, http.MethodPost, "/api/v1/connections/registries", map[string]any{
		"name": "w7b-reg", "registry_url": ociSrv.URL, "username": "robot", "secret": "oci-secret",
	}, nil, cookie)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create registry = %d: %s", createRec.Code, createRec.Body.String())
	}
	var regOut struct {
		Connection struct {
			ID uuid.UUID `json:"id"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &regOut); err != nil || regOut.Connection.ID == uuid.Nil {
		t.Fatalf("registry response: %v %s", err, createRec.Body.String())
	}
	connID := regOut.Connection.ID.String()

	// 1. Resolve-only records a digest row without queueing a scan.
	resolveRec := doJSONRequest(srv, http.MethodPost, "/api/v1/connections/registries/"+connID+"/resolve", map[string]any{
		"repository": "library/app", "tag": "latest",
	}, nil, cookie)
	if resolveRec.Code != http.StatusOK || !strings.Contains(resolveRec.Body.String(), wantDigest) {
		t.Fatalf("resolve = %d: %s", resolveRec.Code, resolveRec.Body.String())
	}
	var scanCount int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM registry_image_digests WHERE registry_connection_id=$1`, connID).Scan(&scanCount); err != nil {
		t.Fatal(err)
	}
	if scanCount != 1 {
		t.Fatalf("digest rows after resolve = %d, want 1", scanCount)
	}

	// 2. Invalid engine/scan_type combination is rejected before queueing.
	badRec := doJSONRequest(srv, http.MethodPost, "/api/v1/connections/registries/"+connID+"/scan", map[string]any{
		"repository": "library/app", "tag": "latest", "project_id": project.ID.String(),
		"engine": "syft", "scan_type": "container-vulnerabilities",
	}, nil, cookie)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("syft+container-vulnerabilities = %d: %s, want 400", badRec.Code, badRec.Body.String())
	}

	// 3. Syft SBOM scan queues a digest-pinned sbom-analysis request and
	// links last_scan_request_id on the digest row.
	scanRec := doJSONRequest(srv, http.MethodPost, "/api/v1/connections/registries/"+connID+"/scan", map[string]any{
		"repository": "library/app", "tag": "latest", "project_id": project.ID.String(),
		"engine": "syft", "scan_type": "sbom-analysis",
	}, nil, cookie)
	if scanRec.Code != http.StatusOK {
		t.Fatalf("scan syft = %d: %s", scanRec.Code, scanRec.Body.String())
	}
	var targetImageName, targetRef, scanType string
	row := st.Pool().QueryRow(ctx, `
		SELECT sr.target->>'image_name', sr.target->>'reference', sr.scan_type, d.last_scan_request_id IS NOT NULL
		FROM registry_image_digests d JOIN scan_requests sr ON sr.id = d.last_scan_request_id
		WHERE d.registry_connection_id=$1`, connID)
	var linked bool
	if err := row.Scan(&targetImageName, &targetRef, &scanType, &linked); err != nil {
		t.Fatalf("joined scan row: %v", err)
	}
	if !linked || scanType != "sbom-analysis" || targetRef != wantDigest {
		t.Fatalf("linked=%t scan_type=%q ref=%q", linked, scanType, targetRef)
	}
	hostport := strings.TrimPrefix(ociSrv.URL, "http://")
	if targetImageName != hostport+"/library/app" {
		t.Fatalf("image_name = %q, want %q", targetImageName, hostport+"/library/app")
	}

	// 4. GET images returns the tracked digest with scan_status.
	imagesRec := doJSONRequest(srv, http.MethodGet, "/api/v1/connections/registries/"+connID+"/images", nil, nil, cookie)
	if imagesRec.Code != http.StatusOK {
		t.Fatalf("list images = %d: %s", imagesRec.Code, imagesRec.Body.String())
	}
	body := imagesRec.Body.String()
	for _, want := range []string{`"repository":"library/app"`, `"tag":"latest"`, `"digest":"` + wantDigest + `"`, `"scan_status":"queued"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("images response missing %s: %s", want, body)
		}
	}

	// 5. Scan-request listing accepts the container-vulnerabilities filter.
	// (The queued scan above is sbom-analysis; the filter must not 400.)
	listRec := doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests?scan_type=container-vulnerabilities", nil, nil, cookie)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list container scans = %d: %s", listRec.Code, listRec.Body.String())
	}
	badListRec := doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests?scan_type=nope", nil, nil, cookie)
	if badListRec.Code != http.StatusBadRequest {
		t.Fatalf("list bogus scan_type = %d, want 400", badListRec.Code)
	}
}
