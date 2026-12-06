package api

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/goccy/go-yaml"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
)

type openAPISpec struct {
	OpenAPI string `yaml:"openapi"`
	Servers []struct {
		URL string `yaml:"url"`
	} `yaml:"servers"`
	Paths map[string]map[string]struct {
		OperationID string `yaml:"operationId"`
	} `yaml:"paths"`
}

var ginParamPattern = regexp.MustCompile(`:([A-Za-z0-9_]+)`)

func init() {
	gin.SetMode(gin.TestMode)
}

func loadOpenAPISpecForTest(t *testing.T) openAPISpec {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}
	var spec openAPISpec
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}
	if spec.OpenAPI == "" {
		t.Fatal("openapi.yaml missing openapi version")
	}
	if len(spec.Servers) == 0 || spec.Servers[0].URL != "/api/v1" {
		t.Fatalf("openapi.yaml servers[0].url = %v, want /api/v1", spec.Servers)
	}
	return spec
}

func normalizeGinAPIPath(fullPath string) string {
	trimmed := strings.TrimPrefix(fullPath, "/api/v1")
	if trimmed == "" {
		return "/"
	}
	return ginParamPattern.ReplaceAllString(trimmed, `{$1}`)
}

func TestOpenAPIRouteParity(t *testing.T) {
	spec := loadOpenAPISpecForTest(t)

	srv := New(&config.Config{Env: "development"}, nil, nil, zap.NewNop(), nil)
	registered := make(map[string]bool)
	var sawHealthz, sawReadyz, sawMetrics bool
	for _, route := range srv.Engine.Routes() {
		if route.Method == "GET" && route.Path == "/healthz" {
			sawHealthz = true
			continue
		}
		if route.Method == "GET" && route.Path == "/readyz" {
			sawReadyz = true
			continue
		}
		if route.Method == "GET" && route.Path == "/metrics" {
			sawMetrics = true
			continue
		}
		if !strings.HasPrefix(route.Path, "/api/v1/") {
			t.Errorf("unexpected non-/api/v1 route registered: %s %s", route.Method, route.Path)
			continue
		}
		registered[route.Method+" "+normalizeGinAPIPath(route.Path)] = true
	}
	if !sawHealthz || !sawReadyz || !sawMetrics {
		t.Fatalf("missing probe/metrics routes: healthz=%v readyz=%v metrics=%v", sawHealthz, sawReadyz, sawMetrics)
	}

	documented := make(map[string]bool)
	operationIDs := make(map[string]string)
	for path, ops := range spec.Paths {
		for method, op := range ops {
			switch strings.ToLower(method) {
			case "get", "post", "put", "patch", "delete":
			default:
				continue
			}
			key := strings.ToUpper(method) + " " + path
			if strings.TrimSpace(op.OperationID) == "" {
				t.Errorf("openapi path %s is missing operationId", key)
			} else if prev, exists := operationIDs[op.OperationID]; exists {
				t.Errorf("duplicate operationId %q on %s and %s", op.OperationID, prev, key)
			} else {
				operationIDs[op.OperationID] = key
			}
			documented[key] = true
		}
	}

	var missingFromOpenAPI, missingFromRouter []string
	for route := range registered {
		if !documented[route] {
			missingFromOpenAPI = append(missingFromOpenAPI, route)
		}
	}
	for docRoute := range documented {
		if !registered[docRoute] {
			missingFromRouter = append(missingFromRouter, docRoute)
		}
	}
	sort.Strings(missingFromOpenAPI)
	sort.Strings(missingFromRouter)
	if len(missingFromOpenAPI) > 0 || len(missingFromRouter) > 0 {
		t.Fatalf("OpenAPI route parity mismatch:\n  missing from openapi.yaml: %v\n  missing from Gin router: %v",
			missingFromOpenAPI, missingFromRouter)
	}
}

func TestOpenAPIGinParamSyntaxParity(t *testing.T) {
	spec := loadOpenAPISpecForTest(t)
	srv := New(&config.Config{Env: "development"}, nil, nil, zap.NewNop(), nil)

	ginByNormalized := make(map[string]string)
	for _, route := range srv.Engine.Routes() {
		if !strings.HasPrefix(route.Path, "/api/v1/") {
			continue
		}
		if strings.Contains(route.Path, "*") {
			t.Errorf("Gin wildcard route cannot be cleanly represented in OpenAPI: %s %s", route.Method, route.Path)
		}
		ginByNormalized[route.Method+" "+normalizeGinAPIPath(route.Path)] = strings.TrimPrefix(route.Path, "/api/v1")
	}

	for docPath, ops := range spec.Paths {
		for method := range ops {
			switch strings.ToLower(method) {
			case "get", "post", "put", "patch", "delete":
			default:
				continue
			}
			key := strings.ToUpper(method) + " " + docPath
			ginPath, ok := ginByNormalized[key]
			if !ok {
				continue
			}
			docSegs := strings.Split(docPath, "/")
			ginSegs := strings.Split(ginPath, "/")
			if len(docSegs) != len(ginSegs) {
				t.Errorf("%s segment count mismatch: openapi=%q gin=%q", key, docPath, ginPath)
				continue
			}
			for i := range docSegs {
				if strings.HasPrefix(docSegs[i], "{") && strings.HasSuffix(docSegs[i], "}") {
					want := ":" + strings.TrimSuffix(strings.TrimPrefix(docSegs[i], "{"), "}")
					if ginSegs[i] != want {
						t.Errorf("%s parameter mismatch at segment %d: openapi=%q want gin=%q got=%q",
							key, i, docSegs[i], want, ginSegs[i])
					}
				} else if docSegs[i] != ginSegs[i] {
					t.Errorf("%s literal mismatch at segment %d: openapi=%q gin=%q", key, i, docSegs[i], ginSegs[i])
				}
			}
		}
	}
}
