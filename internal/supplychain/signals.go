// Package supplychain evaluates persisted project inventory for supply-chain
// signals: end-of-life runtimes, unexpected install scripts, typosquat
// suspects, and (opt-in only) OpenSSF Scorecard results. Evaluation is
// deterministic and offline-capable; upstream lookups never fail a refresh.
package supplychain

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// Signal kinds persisted in project_supply_chain_signals.
const (
	KindEOLRuntime    = "eol_runtime"
	KindInstallScript = "install_script"
	KindTyposquat     = "typosquat_suspect"
	KindScorecard     = "scorecard"
)

// Signal is one evaluated supply-chain observation for a project.
type Signal struct {
	Kind        string         `json:"signal_kind"`
	PackagePURL string         `json:"package_purl"`
	PackageName string         `json:"package_name"`
	Ecosystem   string         `json:"ecosystem"`
	Severity    string         `json:"severity"`
	Title       string         `json:"title"`
	Detail      map[string]any `json:"detail"`
	Source      string         `json:"source"`
}

// IsEOL reports whether the signal detail marks a runtime truly past EOL.
func (s Signal) IsEOL() bool {
	if s.Kind != KindEOLRuntime {
		return false
	}
	eol, _ := s.Detail["eol"].(bool)
	return eol
}

// PackageRef is one inventoried package used as evaluator input.
type PackageRef struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Ecosystem  string `json:"ecosystem"`
	PURL       string `json:"purl"`
	SourcePath string `json:"source_path"`
}

// Input is the deterministic evaluator input for one project refresh.
type Input struct {
	Packages         []PackageRef
	Files            map[string]string // path -> content (manifests/configs when available)
	RepoFullName     string
	IncludeScorecard bool
	// ScorecardClient fetches OpenSSF Scorecard data; only called when
	// IncludeScorecard is true. Nil uses a bounded default client.
	ScorecardClient *ScorecardClient
	// Offline disables endoflife.date lookups (fallback table only).
	Offline bool
	Now     time.Time
}

// Evaluate runs all signal detectors. Upstream failures degrade to fallback
// data or a structured scorecard note; Evaluate never errors on them.
func Evaluate(ctx context.Context, in Input) []Signal {
	if in.Now.IsZero() {
		in.Now = time.Now().UTC()
	}
	var signals []Signal
	signals = append(signals, evaluateEOL(ctx, in)...)
	signals = append(signals, evaluateInstallScripts(in.Files)...)
	signals = append(signals, evaluateTyposquats(in.Packages)...)
	if in.IncludeScorecard {
		if sig := evaluateScorecard(ctx, in); sig != nil {
			signals = append(signals, *sig)
		}
	}
	// Deduplicate identical (kind, package, title) rows deterministically.
	seen := map[string]bool{}
	out := signals[:0]
	for _, s := range signals {
		key := s.Kind + "\x00" + s.PackageName + "\x00" + s.Title
		if seen[key] {
			continue
		}
		seen[key] = true
		if s.Detail == nil {
			s.Detail = map[string]any{}
		}
		out = append(out, s)
	}
	return out
}

func normalizeEcosystem(eco string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "npm", "node", "javascript", "typescript":
		return "npm"
	case "pypi", "python", "pip":
		return "pypi"
	case "go", "golang":
		return "go"
	case "cargo", "crates.io", "rust":
		return "cargo"
	default:
		return strings.ToLower(strings.TrimSpace(eco))
	}
}

var installHookNames = []string{"preinstall", "install", "postinstall"}

func evaluateInstallScripts(files map[string]string) []Signal {
	var out []Signal
	paths := sortedKeys(files)
	for _, path := range paths {
		content := files[path]
		switch pathBase(path) {
		case "package.json":
			name, scripts := parsePackageJSONScripts(content)
			for _, hook := range installHookNames {
				cmd, ok := scripts[hook]
				if !ok || strings.TrimSpace(cmd) == "" {
					continue
				}
				pkgName := name
				if pkgName == "" {
					pkgName = pathDir(path)
				}
				out = append(out, Signal{
					Kind: KindInstallScript, PackageName: pkgName, Ecosystem: "npm", Severity: "medium",
					Title:  "Install-script hook '" + hook + "' in " + path,
					Source: "package.json",
					Detail: map[string]any{"hook": hook, "script": truncate(cmd, 500), "source_path": path},
				})
			}
		case "setup.py":
			if strings.Contains(content, "cmdclass") || strings.Contains(content, "install_scripts") || strings.Contains(content, "os.system") || strings.Contains(content, "subprocess") {
				out = append(out, Signal{
					Kind: KindInstallScript, PackageName: pathDir(path), Ecosystem: "pypi", Severity: "medium",
					Title:  "Python sdist setup.py execution hook in " + path,
					Source: "setup.py",
					Detail: map[string]any{"hook": "setup.py", "source_path": path},
				})
			}
		}
	}
	return out
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func pathBase(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func pathDir(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[:i]
	}
	return ""
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// Popular package names per ecosystem for bounded typosquat heuristics.
// ponytail: curated snapshot list, refresh manually when stale.
var popularPackages = map[string][]string{
	"npm": {
		"react", "react-dom", "vue", "angular", "lodash", "express", "axios", "moment", "chalk", "debug",
		"uuid", "commander", "yargs", "typescript", "webpack", "vite", "jest", "eslint", "prettier", "next",
		"dotenv", "cors", "async", "fs-extra", "glob", "minimist", "semver", "chokidar", "request", "body-parser",
		"nodemon", "ts-node", "babel-loader", "@babel/core", "core-js", "date-fns", "ramda", "underscore", "jquery", "three",
		"socket.io", "ws", "redis", "mongoose", "sequelize", "prisma", "turbo", "rollup", "esbuild", "swc",
	},
	"pypi": {
		"requests", "flask", "django", "numpy", "pandas", "boto3", "urllib3", "certifi", "idna", "setuptools",
		"wheel", "pip", "pytest", "celery", "redis", "sqlalchemy", "pillow", "click", "tqdm", "pyyaml",
		"jinja2", "werkzeug", "starlette", "fastapi", "uvicorn", "pydantic", "httpx", "aiohttp", "paramiko", "cryptography",
		"bcrypt", "rich", "typer", "black", "flake8", "mypy", "coverage", "lxml", "beautifulsoup4", "scrapy",
		"openpyxl", "matplotlib", "scipy", "gunicorn", "python-dotenv", "marshmallow", "attrs", "six", "packaging", "pluggy",
	},
	"go": {
		"github.com/spf13/cobra", "github.com/gin-gonic/gin", "github.com/gorilla/mux", "github.com/labstack/echo", "github.com/gofiber/fiber",
		"github.com/stretchr/testify", "go.uber.org/zap", "github.com/sirupsen/logrus", "github.com/spf13/viper", "gorm.io/gorm",
		"github.com/jmoiron/sqlx", "github.com/go-redis/redis", "github.com/redis/go-redis", "github.com/golang-jwt/jwt", "golang.org/x/oauth2",
		"google.golang.org/grpc", "google.golang.org/protobuf", "github.com/prometheus/client_golang", "go.opentelemetry.io/otel", "github.com/rs/zerolog",
		"github.com/pkg/errors", "github.com/hashicorp/go-multierror", "github.com/google/uuid", "github.com/google/go-cmp", "github.com/stretchr/objx",
		"github.com/davecgh/go-spew", "github.com/pmezard/go-difflib", "gopkg.in/yaml.v3", "golang.org/x/net", "golang.org/x/text",
		"golang.org/x/crypto", "golang.org/x/sync", "golang.org/x/sys", "github.com/fsnotify/fsnotify", "github.com/onsi/ginkgo",
		"github.com/onsi/gomega", "github.com/mitchellh/mapstructure", "github.com/kelseyhightower/envconfig", "github.com/caarlos0/env", "github.com/subosito/gotenv",
	},
	"cargo": {
		"serde", "tokio", "regex", "anyhow", "thiserror", "clap", "rand", "futures", "reqwest", "hyper",
		"log", "chrono", "uuid", "url", "base64", "syn", "quote", "proc-macro2", "libc", "once_cell",
		"lazy_static", "bitflags", "cfg-if", "memchr", "itoa", "ryu", "async-trait", "bytes", "smallvec", "parking_lot",
		"env_logger", "serde_json", "toml", "libc", "pin-project", "tracing", "thiserror", "rand_core", "rand_chacha", "getrandom",
		"hashbrown", "indexmap", "equivalent", "serde_derive", "unicode-ident", "winnow", "toml_edit", "toml_datetime", "serde_spanned", "colorchoice",
	},
}

func evaluateTyposquats(pkgs []PackageRef) []Signal {
	var out []Signal
	for _, pkg := range pkgs {
		eco := normalizeEcosystem(pkg.Ecosystem)
		popular, ok := popularPackages[eco]
		if !ok {
			continue
		}
		candidate := pkg.Name
		if eco == "go" {
			// Compare the final module segment against popular final segments.
			candidate = candidate[strings.LastIndex(candidate, "/")+1:]
		}
		candidate = strings.ToLower(strings.TrimSpace(candidate))
		// Scoped npm names: compare the full name; also allow bare suffix.
		if len(candidate) < 4 {
			continue
		}
		best := ""
		for _, pop := range popular {
			popName := pop
			if eco == "go" {
				popName = popName[strings.LastIndex(popName, "/")+1:]
			}
			popName = strings.ToLower(popName)
			if candidate == popName {
				best = ""
				break
			}
			if len(popName) < 4 {
				continue
			}
			if absInt(len(candidate)-len(popName)) > 1 {
				continue
			}
			if DamerauLevenshtein(candidate, popName) <= 1 {
				best = pop
				break
			}
		}
		if best == "" {
			continue
		}
		out = append(out, Signal{
			Kind: KindTyposquat, PackagePURL: pkg.PURL, PackageName: pkg.Name, Ecosystem: eco, Severity: "high",
			Title:  "Possible typosquat of '" + best + "': '" + pkg.Name + "'",
			Source: "curated-popular",
			Detail: map[string]any{"suspect": pkg.Name, "popular": best, "distance": 1, "source_path": pkg.SourcePath},
		})
	}
	return out
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// DamerauLevenshtein computes the true Damerau-Levenshtein distance
// (adjacent transpositions cost 1). Inputs are short package names.
func DamerauLevenshtein(a, b string) int {
	ar, br := []rune(a), []rune(b)
	la, lb := len(ar), len(br)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	const maxdist = 1 << 30
	d := make([][]int, la+2)
	for i := range d {
		d[i] = make([]int, lb+2)
	}
	d[0][0] = maxdist
	for i := 0; i <= la; i++ {
		d[i+1][0] = maxdist
		d[i+1][1] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j+1] = maxdist
		d[1][j+1] = j
	}
	lastRow := map[rune]int{}
	for i := 1; i <= la; i++ {
		lastCol := 0
		for j := 1; j <= lb; j++ {
			i1 := lastRow[br[j-1]]
			j1 := lastCol
			cost := 1
			if ar[i-1] == br[j-1] {
				cost = 0
				lastCol = j
			}
			d[i+1][j+1] = min3(
				d[i][j]+cost,
				d[i+1][j]+1,
				d[i][j+1]+1,
			)
			if i1 > 0 && j1 > 0 {
				transposed := d[i1-1][j1-1] + (i - i1 - 1) + 1 + (j - j1 - 1)
				if transposed < d[i+1][j+1] {
					d[i+1][j+1] = transposed
				}
			}
		}
		lastRow[ar[i-1]] = i
	}
	return d[la+1][lb+1]
}

func min3(a, b, c int) int {
	m := a
	if b < m {
		m = b
	}
	if c < m {
		m = c
	}
	return m
}

var defaultHTTPClient = &http.Client{Timeout: 10 * time.Second}

func parsePackageJSONScripts(content string) (string, map[string]string) {
	var doc struct {
		Name    string            `json:"name"`
		Scripts map[string]string `json:"scripts"`
		Engines map[string]string `json:"engines"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return "", nil
	}
	return doc.Name, doc.Scripts
}

func parsePackageJSONEngines(content string) map[string]string {
	var doc struct {
		Engines map[string]string `json:"engines"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil
	}
	return doc.Engines
}
