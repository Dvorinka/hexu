package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/store"
)

func TestVetFixTarget(t *testing.T) {
	var queries atomic.Int32
	osv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			queries.Add(1)
			var req struct {
				Queries []struct {
					Package struct {
						PURL string `json:"purl"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				switch q.Package.PURL {
				case "pkg:npm/debug@4.3.1":
					results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-later-fix"}}}
				case "pkg:npm/lodash@4.17.21":
					results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-no-fix"}}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/GHSA-later-fix":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "GHSA-later-fix", "summary": "debug bug", "database_specific": map[string]string{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "debug", "ecosystem": "npm"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "4.0.0"}, {"fixed": "4.3.2"}}}},
				}},
			})
		case "/v1/vulns/GHSA-no-fix":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "GHSA-no-fix", "summary": "lodash bug", "database_specific": map[string]string{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "lodash", "ecosystem": "npm"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osv.Close()

	ctx := context.Background()
	srv := &Server{Cfg: &config.Config{OSVBaseURL: osv.URL}}
	noFile := func(string) (string, error) { return "", errors.New("not found") }
	debug := store.PortfolioFinding{PackageName: "debug", Ecosystem: "npm", PackagePURL: "pkg:npm/debug@4.3.0"}

	if _, block := srv.vetFixTarget(ctx, debug, "package-lock.json", "4.3.1", noFile); block == nil || block.code != "lockfile_regeneration_required" || queries.Load() != 0 {
		t.Fatalf("lockfile-sourced bump = %+v after %d OSV queries, want refusal before OSV", block, queries.Load())
	}
	if got, block := srv.vetFixTarget(ctx, debug, "package.json", "4.3.1", noFile); block != nil || got != "4.3.2" {
		t.Fatalf("affected target = %q, %+v; want climb to 4.3.2", got, block)
	}
	lodash := store.PortfolioFinding{PackageName: "lodash", Ecosystem: "npm", PackagePURL: "pkg:npm/lodash@4.17.20"}
	if _, block := srv.vetFixTarget(ctx, lodash, "package.json", "4.17.21", noFile); block == nil || block.code != "fix_target_affected" {
		t.Fatalf("target without later fix = %+v, want fix_target_affected", block)
	}

	pgx := store.PortfolioFinding{PackageName: "github.com/jackc/pgx/v5", Ecosystem: "Go", PackagePURL: "pkg:golang/github.com/jackc/pgx/v5@v5.7.6"}
	if _, block := srv.vetFixTarget(ctx, pgx, "go.mod", "5.9.0", noFile); block == nil || block.code != "lockfile_regeneration_required" || !strings.Contains(block.reason, "go get github.com/jackc/pgx/v5@v5.9.0") {
		t.Fatalf("go.mod bump without go.sum = %+v, want refusal naming go get", block)
	}
	goSum := func(string) (string, error) {
		return "github.com/jackc/pgx/v5 v5.9.0 h1:zip=\ngithub.com/jackc/pgx/v5 v5.9.0/go.mod h1:mod=\n", nil
	}
	if got, block := srv.vetFixTarget(ctx, pgx, "go.mod", "5.9.0", goSum); block != nil || got != "5.9.0" {
		t.Fatalf("go.mod bump with go.sum checksums = %q, %+v", got, block)
	}

	before := queries.Load()
	stdlib := store.PortfolioFinding{PackageName: "stdlib", Ecosystem: "Go", PackagePURL: "pkg:golang/stdlib@1.21.3"}
	if _, block := srv.vetFixTarget(ctx, stdlib, "go.mod", "1.21.4", noFile); block == nil || block.code != "toolchain_upgrade_required" ||
		!strings.Contains(block.reason, "Go 1.21.4") || queries.Load() != before {
		t.Fatalf("stdlib fix = %+v, want toolchain_upgrade_required without OSV calls", block)
	}

	down := &Server{Cfg: &config.Config{OSVBaseURL: "http://127.0.0.1:1"}}
	if _, block := down.vetFixTarget(ctx, debug, "package.json", "4.3.2", noFile); block == nil || block.code != "osv_unavailable" {
		t.Fatalf("unreachable OSV = %+v, want osv_unavailable", block)
	}
}

func TestSplitByInstalledMajor(t *testing.T) {
	findings := []store.PortfolioFinding{
		{VulnerabilityID: "A", PackageVersion: "2.6.9"},
		{VulnerabilityID: "B", PackageVersion: "4.3.1"},
		{VulnerabilityID: "C", PackageVersion: "2.6.8"},
	}
	groups := splitByInstalledMajor(findings)
	if len(groups) != 2 || len(groups[0]) != 2 || groups[0][1].VulnerabilityID != "C" || groups[1][0].VulnerabilityID != "B" {
		t.Fatalf("groups = %+v", groups)
	}
	if majors := installedMajors(findings); strings.Join(majors, ",") != "v2,v4" {
		t.Fatalf("installedMajors = %v", majors)
	}
	if len(splitByInstalledMajor(findings[:1])) != 1 {
		t.Fatal("single major split")
	}
}
