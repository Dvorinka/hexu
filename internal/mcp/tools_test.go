package mcp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

const testUUID = "550e8400-e29b-41d4-a716-446655440000"

type upstreamHit struct {
	Path  string
	Query url.Values
	Auth  string
}

type upstreamRecorder struct {
	mu   sync.Mutex
	hits []upstreamHit
}

func (r *upstreamRecorder) add(hit upstreamHit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hits = append(r.hits, hit)
}

func (r *upstreamRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.hits)
}

func callAgainstUpstream(t *testing.T, token string, handler http.HandlerFunc, toolName, arguments string) ([]map[string]any, *upstreamRecorder, func()) {
	t.Helper()
	recorder := &upstreamRecorder{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.add(upstreamHit{Path: r.URL.Path, Query: r.URL.Query(), Auth: r.Header.Get("Authorization")})
		handler(w, r)
	}))
	nameJSON, _ := json.Marshal(toolName)
	if arguments == "" {
		arguments = `{}`
	}
	input := initializeFrame(1, protocolVersion) + initializedFrame() +
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":` + string(nameJSON) + `,"arguments":` + arguments + `}}` + "\n"
	responses := serveInput(t, NewServer(NewClient(server.URL, token)), input)
	return responses, recorder, server.Close
}

func toolResult(t *testing.T, responses []map[string]any) map[string]any {
	t.Helper()
	if len(responses) != 2 {
		t.Fatalf("expected initialize and tool responses, got %d: %#v", len(responses), responses)
	}
	result, ok := responses[1]["result"].(map[string]any)
	if !ok {
		t.Fatalf("tool response has no result: %#v", responses[1])
	}
	return result
}

func resultText(t *testing.T, result map[string]any) string {
	t.Helper()
	content, ok := result["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("tool result has no text content: %#v", result)
	}
	first, ok := content[0].(map[string]any)
	if !ok {
		t.Fatalf("tool result content malformed: %#v", content)
	}
	text, _ := first["text"].(string)
	return text
}

func TestScanFindingsPaginationAndAuthorization(t *testing.T) {
	token := "test-secret"
	responses, recorder, closeServer := callAgainstUpstream(t, token, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"evidence":{"finding_count":0},"findings":[],"page":{"limit":500,"offset":12,"total":0}}`)
	}, "hexu_list_scan_findings", `{"scan_request_id":"`+testUUID+`","limit":500,"offset":12}`)
	defer closeServer()
	result := toolResult(t, responses)
	if result["isError"] != false {
		t.Fatalf("tool returned an error: %#v", result)
	}
	if recorder.count() != 1 {
		t.Fatalf("upstream hits = %d, want 1", recorder.count())
	}
	hit := recorder.hits[0]
	if hit.Path != "/api/v1/scan-requests/"+testUUID+"/findings" {
		t.Fatalf("upstream path = %q", hit.Path)
	}
	if hit.Query.Get("limit") != "500" || hit.Query.Get("offset") != "12" {
		t.Fatalf("pagination query incorrect: %v", hit.Query)
	}
	if hit.Auth != "Bearer "+token {
		t.Fatalf("authorization header incorrect")
	}
	structured, ok := result["structuredContent"].(map[string]any)
	if !ok || structured["findings"] == nil || structured["page"] == nil {
		t.Fatalf("structured content missing upstream evidence: %#v", result)
	}
	if text := resultText(t, result); !strings.Contains(text, "0 of 0 findings") {
		t.Fatalf("summary text incorrect: %q", text)
	}
}

func TestScanPackagesDefaultPagination(t *testing.T) {
	responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"evidence":{"package_count":0},"packages":[],"page":{"limit":200,"offset":0,"total":0}}`)
	}, "hexu_list_scan_packages", `{"scan_request_id":"`+testUUID+`"}`)
	defer closeServer()
	if toolResult(t, responses)["isError"] != false {
		t.Fatalf("tool returned an error: %#v", responses[1])
	}
	hit := recorder.hits[0]
	if hit.Path != "/api/v1/scan-requests/"+testUUID+"/packages" || hit.Query.Get("limit") != "200" || hit.Query.Get("offset") != "0" {
		t.Fatalf("default pagination incorrect: %s %v", hit.Path, hit.Query)
	}
}

func TestArgumentValidationIsToolExecutionError(t *testing.T) {
	tests := []struct {
		name      string
		arguments string
		want      string
	}{
		{"limit above bound", `{"scan_request_id":"` + testUUID + `","limit":501}`, "between 1 and 500"},
		{"negative offset", `{"scan_request_id":"` + testUUID + `","offset":-1}`, "between 0 and 1000000"},
		{"unknown argument", `{"scan_request_id":"` + testUUID + `","surprise":true}`, "unknown argument"},
		{"invalid uuid", `{"scan_request_id":"not-a-uuid"}`, "must be a UUID"},
		{"fractional limit", `{"scan_request_id":"` + testUUID + `","limit":10.5}`, "must be an integer"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
				t.Fatalf("upstream must not be called for invalid arguments")
			}, "hexu_list_scan_findings", tc.arguments)
			defer closeServer()
			result := toolResult(t, responses)
			if result["isError"] != true {
				t.Fatalf("validation failure is not a tool execution error: %#v", result)
			}
			if text := resultText(t, result); !strings.Contains(text, tc.want) {
				t.Fatalf("error %q does not contain %q", text, tc.want)
			}
			if recorder.count() != 0 {
				t.Fatalf("upstream hit count = %d", recorder.count())
			}
		})
	}
}

func TestMalformedArgumentsShapeIsProtocolError(t *testing.T) {
	nameJSON, _ := json.Marshal("hexu_overview")
	input := initializeFrame(1, protocolVersion) + initializedFrame() +
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":` + string(nameJSON) + `,"arguments":[]}}` + "\n"
	responses := serveInput(t, testServer(), input)
	last := responses[len(responses)-1]
	errObject, ok := last["error"].(map[string]any)
	if !ok || errObject["code"] != float64(invalidParams) {
		t.Fatalf("arguments array did not produce invalid params: %#v", last)
	}
}

func TestUpstreamFailuresAndMalformedJSON(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"api status", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"error":{"code":"not_found","message":"scan request not found"}}`)
		}, "status 404: scan request not found"},
		{"malformed json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"scan_request":`)
		}, "malformed JSON"},
		{"non-object json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `[]`)
		}, "instead of an object"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			responses, _, closeServer := callAgainstUpstream(t, "test-secret", tc.handler, "hexu_get_scan_request", `{"scan_request_id":"`+testUUID+`"}`)
			defer closeServer()
			result := toolResult(t, responses)
			if result["isError"] != true {
				t.Fatalf("upstream failure is not a tool execution error: %#v", result)
			}
			if text := resultText(t, result); !strings.Contains(text, tc.want) {
				t.Fatalf("error %q does not contain %q", text, tc.want)
			}
		})
	}
}

func TestTokenIsNeverDisclosedInErrorsOrStructuredContent(t *testing.T) {
	token := "hexu_api_test_secret_value"
	t.Run("upstream error redaction", func(t *testing.T) {
		responses, _, closeServer := callAgainstUpstream(t, token, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprintf(w, `{"error":{"message":"upstream echoed %s"}}`, token)
		}, "hexu_overview", `{}`)
		defer closeServer()
		text := resultText(t, toolResult(t, responses))
		if strings.Contains(text, token) {
			t.Fatalf("tool error disclosed the token: %q", text)
		}
		if !strings.Contains(text, "[redacted]") {
			t.Fatalf("tool error did not prove redaction: %q", text)
		}
	})
	t.Run("structured content redaction", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, token, func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, `{"overview":{"nested":["%s"],"note":"%s"}}`, token, token)
		}, "hexu_overview", `{}`)
		defer closeServer()
		result := toolResult(t, responses)
		structured, _ := json.Marshal(result["structuredContent"])
		if strings.Contains(string(structured), token) {
			t.Fatalf("structured content disclosed the token: %s", structured)
		}
		if !strings.Contains(string(structured), "[redacted]") {
			t.Fatalf("structured content was not redacted: %s", structured)
		}
		if recorder.hits[0].Auth != "Bearer "+token {
			t.Fatalf("upstream did not receive the bearer token")
		}
	})
}

func TestScanArtifactsReturnsMetadataOnly(t *testing.T) {
	responses, _, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"scan_request":{"id":%q,"status":"succeeded"},"artifacts":[{"id":"a","kind":"raw-output","sha256":"abc"}],"runs":[{"id":"hidden"}]}`, testUUID)
	}, "hexu_list_scan_artifacts", `{"scan_request_id":"`+testUUID+`"}`)
	defer closeServer()
	result := toolResult(t, responses)
	if result["isError"] != false {
		t.Fatalf("artifact metadata call failed: %#v", result)
	}
	structured := result["structuredContent"].(map[string]any)
	if structured["count"] != float64(1) || structured["artifacts"] == nil {
		t.Fatalf("artifact metadata missing: %#v", structured)
	}
	if structured["runs"] != nil || structured["scan_request"] != nil {
		t.Fatalf("artifact metadata exposed unrelated detail: %#v", structured)
	}
	if text := resultText(t, result); !strings.Contains(text, "1 artifact returned") {
		t.Fatalf("artifact summary incorrect: %q", text)
	}
}

func TestArtifactMalformedShapeIsToolError(t *testing.T) {
	responses, _, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"scan_request":{"id":%q},"artifacts":null}`, testUUID)
	}, "hexu_list_scan_artifacts", `{"scan_request_id":"`+testUUID+`"}`)
	defer closeServer()
	result := toolResult(t, responses)
	if result["isError"] != true {
		t.Fatalf("malformed artifact metadata did not fail: %#v", result)
	}
}

func TestSBOMCatalogPortfolioAndProjectReportTools(t *testing.T) {
	t.Run("hexu_list_sboms", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"sboms":[{"scan_request_id":"`+testUUID+`"}],"page":{"limit":25,"offset":5,"total":1}}`)
		}, "hexu_list_sboms", `{"project_id":"`+testUUID+`","limit":25,"offset":5}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_list_sboms error: %#v", result)
		}
		hit := recorder.hits[0]
		if hit.Path != "/api/v1/sboms" || hit.Query.Get("project_id") != testUUID || hit.Query.Get("limit") != "25" || hit.Query.Get("offset") != "5" {
			t.Fatalf("unexpected upstream request: %s %v", hit.Path, hit.Query)
		}
		if text := resultText(t, result); !strings.Contains(text, "1 of 1 SBOM") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_get_portfolio_report", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"schema":"hexu.report.portfolio.v1","summary":{"active_projects":3,"scanned_projects":2,"total_findings":4,"kev_exploited_findings":1},"projects":[]}`)
		}, "hexu_get_portfolio_report", `{}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_get_portfolio_report error: %#v", result)
		}
		if recorder.hits[0].Path != "/api/v1/reports/portfolio" {
			t.Fatalf("unexpected path: %s", recorder.hits[0].Path)
		}
		if text := resultText(t, result); !strings.Contains(text, "2 of 3 active projects scanned, 4 findings (1 KEV-exploited)") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_get_project_report", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"schema":"hexu.report.project.v1","summary":{"scanned":true,"total_findings":2,"assessed_findings":1},"findings":[]}`)
		}, "hexu_get_project_report", `{"project_id":"`+testUUID+`"}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_get_project_report error: %#v", result)
		}
		hit := recorder.hits[0]
		if hit.Path != "/api/v1/projects/"+testUUID+"/report" || hit.Query.Get("format") != "json" {
			t.Fatalf("unexpected upstream request: %s %v", hit.Path, hit.Query)
		}
		if text := resultText(t, result); !strings.Contains(text, "scanned with 2 findings (1 assessed)") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_list_project_workspaces_and_portfolio_campaigns", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"workspaces":[{"path":"apps/web","manifest_count":2,"changed_since_last_plan":true}]}`)
		}, "hexu_list_project_workspaces", `{"project_id":"`+testUUID+`"}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false || recorder.hits[0].Path != "/api/v1/projects/"+testUUID+"/workspaces" {
			t.Fatalf("hexu_list_project_workspaces failed: hits=%+v result=%#v", recorder.hits, result)
		}
		if text := resultText(t, result); !strings.Contains(text, "1 workspace") {
			t.Fatalf("unexpected workspace summary: %q", text)
		}

		campRes, campRec, closeCamp := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"campaigns":[{"id":"`+testUUID+`","name":"weekly-mono"}]}`)
		}, "hexu_list_portfolio_campaigns", `{"limit":10}`)
		defer closeCamp()
		cResult := toolResult(t, campRes)
		if cResult["isError"] != false || campRec.hits[0].Path != "/api/v1/updates/portfolio/campaigns" || campRec.hits[0].Query.Get("limit") != "10" {
			t.Fatalf("hexu_list_portfolio_campaigns failed: hits=%+v result=%#v", campRec.hits, cResult)
		}
		if text := resultText(t, cResult); !strings.Contains(text, "1 portfolio campaign") {
			t.Fatalf("unexpected campaign summary: %q", text)
		}
	})

	t.Run("hexu_list_update_requests", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"update_requests":[{"id":"`+testUUID+`","status":"proposed"}]}`)
		}, "hexu_list_update_requests", `{"project_id":"`+testUUID+`","limit":50}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_list_update_requests error: %#v", result)
		}
		hit := recorder.hits[0]
		if hit.Path != "/api/v1/update-requests" || hit.Query.Get("project_id") != testUUID || hit.Query.Get("limit") != "50" {
			t.Fatalf("unexpected upstream request: %s %v", hit.Path, hit.Query)
		}
		if text := resultText(t, result); !strings.Contains(text, "1 update request") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_get_update_schedule", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"update_schedule":{"id":"`+testUUID+`","enabled":true,"grouping":"ecosystem","interval_seconds":3600}}`)
		}, "hexu_get_update_schedule", `{"project_id":"`+testUUID+`"}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_get_update_schedule error: %#v", result)
		}
		hit := recorder.hits[0]
		if hit.Path != "/api/v1/projects/"+testUUID+"/update-schedule" {
			t.Fatalf("unexpected upstream path: %s", hit.Path)
		}
		if text := resultText(t, result); !strings.Contains(text, "enabled, grouping=ecosystem, interval=3600s") {
			t.Fatalf("unexpected summary text: %q", text)
		}

		responsesNull, _, closeNull := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"update_schedule":null}`)
		}, "hexu_get_update_schedule", `{"project_id":"`+testUUID+`"}`)
		defer closeNull()
		resultNull := toolResult(t, responsesNull)
		if resultNull["isError"] != false {
			t.Fatalf("hexu_get_update_schedule null error: %#v", resultNull)
		}
		if text := resultText(t, resultNull); !strings.Contains(text, "none configured") {
			t.Fatalf("unexpected null summary text: %q", text)
		}
	})

	t.Run("hexu_get_fleet_status", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"fleet":{"scheduler_leader":{"holder_id":"api-1"},"pools":[{"pool":"default"}],"workers":[{"name":"w1"}]}}`)
		}, "hexu_get_fleet_status", `{}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_get_fleet_status error: %#v", result)
		}
		if recorder.hits[0].Path != "/api/v1/fleet/status" {
			t.Fatalf("unexpected upstream path: %s", recorder.hits[0].Path)
		}
		if text := resultText(t, result); !strings.Contains(text, "leader=api-1, 1 pool, 1 worker") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_list_credential_grants", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"credential_grants":[{"id":"`+testUUID+`","worker_kind":"update","credential_mode":"brokered-pr-write"}]}`)
		}, "hexu_list_credential_grants", `{"project_id":"`+testUUID+`","limit":25}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_list_credential_grants error: %#v", result)
		}
		hit := recorder.hits[0]
		if hit.Path != "/api/v1/credential-grants" || hit.Query.Get("project_id") != testUUID || hit.Query.Get("limit") != "25" {
			t.Fatalf("unexpected upstream request: %s %v", hit.Path, hit.Query)
		}
		if text := resultText(t, result); !strings.Contains(text, "1 credential grant") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_get_dependency_graph", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"snapshot":{"id":"`+testUUID+`"},"nodes":[{"id":"`+testUUID+`"}],"edges":[{"source_id":"`+testUUID+`","target_id":"`+testUUID+`"}],"license_counts":{"MIT":1},"total_nodes":1,"direct_count":1,"transitive_count":0,"truncated":false}`)
		}, "hexu_get_dependency_graph", `{"project_id":"`+testUUID+`"}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_get_dependency_graph error: %#v", result)
		}
		hit := recorder.hits[0]
		if hit.Path != "/api/v1/projects/"+testUUID+"/dependency-graph" {
			t.Fatalf("unexpected upstream path: %s", hit.Path)
		}
		if text := resultText(t, result); !strings.Contains(text, "1 nodes (1 direct, 0 transitive) and 1 edges") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_list_remediation_plans", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"remediation_plans":[{"id":"`+testUUID+`","status":"verified","verification_status":"passed"}]}`)
		}, "hexu_list_remediation_plans", `{"project_id":"`+testUUID+`","status":"verified","limit":20}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_list_remediation_plans error: %#v", result)
		}
		hit := recorder.hits[0]
		if hit.Path != "/api/v1/remediation-plans" || hit.Query.Get("project_id") != testUUID || hit.Query.Get("status") != "verified" || hit.Query.Get("limit") != "20" {
			t.Fatalf("unexpected upstream request: %s %v", hit.Path, hit.Query)
		}
		if text := resultText(t, result); !strings.Contains(text, "1 remediation plan") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_get_remediation_plan", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"remediation_plan":{"id":"`+testUUID+`","status":"verified","verification_status":"passed","resolved_count":2,"item_count":2},"items":[{"id":"`+testUUID+`"}]}`)
		}, "hexu_get_remediation_plan", `{"remediation_plan_id":"`+testUUID+`"}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_get_remediation_plan error: %#v", result)
		}
		hit := recorder.hits[0]
		if hit.Path != "/api/v1/remediation-plans/"+testUUID {
			t.Fatalf("unexpected upstream path: %s", hit.Path)
		}
		if text := resultText(t, result); !strings.Contains(text, "status=verified, verification=passed (2/2 resolved)") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_get_severity_policy", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"policy":{"org_id":"`+testUUID+`","customized":true,"epss_high_threshold":0.75,"epss_elevated_threshold":0.20,"kev_min_severity":"CRITICAL"}}`)
		}, "hexu_get_severity_policy", `{}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_get_severity_policy error: %#v", result)
		}
		if recorder.hits[0].Path != "/api/v1/intelligence/policy" {
			t.Fatalf("unexpected upstream path: %s", recorder.hits[0].Path)
		}
		if text := resultText(t, result); !strings.Contains(text, "customized") || !strings.Contains(text, "epss_high=0.75") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_list_risk_acceptances", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"risk_acceptances":[{"id":"`+testUUID+`","status":"pending","kind":"risk_acceptance"}]}`)
		}, "hexu_list_risk_acceptances", `{"project_id":"`+testUUID+`","status":"pending","limit":25}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_list_risk_acceptances error: %#v", result)
		}
		hit := recorder.hits[0]
		if hit.Path != "/api/v1/risk-acceptances" || hit.Query.Get("project_id") != testUUID || hit.Query.Get("status") != "pending" || hit.Query.Get("limit") != "25" {
			t.Fatalf("unexpected upstream request: %s %v", hit.Path, hit.Query)
		}
		if text := resultText(t, result); !strings.Contains(text, "1 risk acceptance request") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_get_risk_acceptance", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"risk_acceptance":{"id":"`+testUUID+`","status":"approved","kind":"false_positive","state":"not_affected","item_count":2},"items":[{"id":"`+testUUID+`"}]}`)
		}, "hexu_get_risk_acceptance", `{"risk_acceptance_id":"`+testUUID+`"}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_get_risk_acceptance error: %#v", result)
		}
		hit := recorder.hits[0]
		if hit.Path != "/api/v1/risk-acceptances/"+testUUID {
			t.Fatalf("unexpected upstream path: %s", hit.Path)
		}
		if text := resultText(t, result); !strings.Contains(text, "status=approved, kind=false_positive, state=not_affected (2 findings)") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_list_org_members", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"members":[{"user_id":"`+testUUID+`","email":"admin@hexu.local","role":"owner"}]}`)
		}, "hexu_list_org_members", `{}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_list_org_members error: %#v", result)
		}
		if recorder.hits[0].Path != "/api/v1/org/members" {
			t.Fatalf("unexpected upstream path: %s", recorder.hits[0].Path)
		}
		if text := resultText(t, result); !strings.Contains(text, "1 organization member") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_list_teams", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"teams":[{"id":"`+testUUID+`","slug":"appsec","name":"AppSec"}]}`)
		}, "hexu_list_teams", `{}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_list_teams error: %#v", result)
		}
		if recorder.hits[0].Path != "/api/v1/teams" {
			t.Fatalf("unexpected upstream path: %s", recorder.hits[0].Path)
		}
		if text := resultText(t, result); !strings.Contains(text, "1 team") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_get_team", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"team":{"id":"`+testUUID+`","slug":"appsec","name":"AppSec"},"members":[{"user_id":"`+testUUID+`"}],"project_grants":[{"project_id":"`+testUUID+`"}]}`)
		}, "hexu_get_team", `{"team_id":"`+testUUID+`"}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_get_team error: %#v", result)
		}
		if recorder.hits[0].Path != "/api/v1/teams/"+testUUID {
			t.Fatalf("unexpected upstream path: %s", recorder.hits[0].Path)
		}
		if text := resultText(t, result); !strings.Contains(text, "Team appsec returned: 1 member, 1 repository grant") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_get_observability_status", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"observability":{"service_name":"hexu-api","otlp_enabled":true,"otlp_protocol":"http/protobuf","spans_recorded":12,"spans_exported":10}}`)
		}, "hexu_get_observability_status", `{}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false {
			t.Fatalf("hexu_get_observability_status error: %#v", result)
		}
		if recorder.hits[0].Path != "/api/v1/observability/status" {
			t.Fatalf("unexpected upstream path: %s", recorder.hits[0].Path)
		}
		if text := resultText(t, result); !strings.Contains(text, "OTLP enabled (http/protobuf), recorded=12 exported=10") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("hexu_list_agent_workers_and_tasks", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"workers":[{"id":"`+testUUID+`","name":"agent-w"}]}`)
		}, "hexu_list_agent_workers", `{}`)
		defer closeServer()
		result := toolResult(t, responses)
		if result["isError"] != false || recorder.hits[0].Path != "/api/v1/agent-workers" {
			t.Fatalf("unexpected list_agent_workers: hits=%+v result=%#v", recorder.hits, result)
		}

		resTasks, recTasks, closeTasks := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"agent_tasks":[{"id":"`+testUUID+`","status":"queued"}]}`)
		}, "hexu_list_agent_tasks", `{"project_id":"`+testUUID+`","status":"queued"}`)
		defer closeTasks()
		if toolResult(t, resTasks)["isError"] != false || recTasks.hits[0].Path != "/api/v1/agent-tasks" || recTasks.hits[0].Query.Get("status") != "queued" {
			t.Fatalf("unexpected list_agent_tasks: hits=%+v", recTasks.hits)
		}

		resTask, recTask, closeTask := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"agent_task":{"id":"`+testUUID+`","provider":"command","phase":"propose","status":"proposed"},"runs":[],"credential_grants":[]}`)
		}, "hexu_get_agent_task", `{"agent_task_id":"`+testUUID+`"}`)
		defer closeTask()
		rTask := toolResult(t, resTask)
		if rTask["isError"] != false || recTask.hits[0].Path != "/api/v1/agent-tasks/"+testUUID {
			t.Fatalf("unexpected get_agent_task: hits=%+v result=%#v", recTask.hits, rTask)
		}
		if text := resultText(t, rTask); !strings.Contains(text, "provider=command phase=propose status=proposed") {
			t.Fatalf("unexpected summary text: %q", text)
		}
	})

	t.Run("opt_in_agent_write_tools", func(t *testing.T) {
		var method, path, bodySeen string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			method = r.Method
			path = r.URL.Path
			buf := make([]byte, 4096)
			n, _ := r.Body.Read(buf)
			bodySeen = string(buf[:n])
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprint(w, `{"agent_task":{"id":"`+testUUID+`","provider":"command","phase":"propose","status":"queued"}}`)
		}))
		defer server.Close()

		srv := NewServerWithOptions(NewClient(server.URL, "agent-tok"), ServerOptions{EnableWrite: true})
		input := initializeFrame(1, protocolVersion) + initializedFrame() +
			`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"hexu_queue_agent_task","arguments":{"project_id":"` + testUUID + `","title":"Upgrade lodash","objective":"Upgrade lodash in package.json cleanly","provider":"command","target_paths":"package.json, package-lock.json"}}}` + "\n"
		res := toolResult(t, serveInput(t, srv, input))
		if res["isError"] != false || method != http.MethodPost || path != "/api/v1/projects/"+testUUID+"/agent-tasks" {
			t.Fatalf("queue write tool failed: method=%s path=%s res=%#v", method, path, res)
		}
		if !strings.Contains(bodySeen, `"package-lock.json"`) {
			t.Fatalf("target_paths missing in POST body: %s", bodySeen)
		}

		inputCancel := initializeFrame(1, protocolVersion) + initializedFrame() +
			`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"hexu_cancel_agent_task","arguments":{"agent_task_id":"` + testUUID + `","reason":"abort"}}}` + "\n"
		resCancel := toolResult(t, serveInput(t, srv, inputCancel))
		if resCancel["isError"] != false || path != "/api/v1/agent-tasks/"+testUUID+"/cancel" {
			t.Fatalf("cancel write tool failed: path=%s res=%#v", path, resCancel)
		}
	})

	t.Run("github_app_and_connection_tools", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"apps":[{"id":"`+testUUID+`","slug":"hexu"}],"connections":[{"id":"`+testUUID+`","status":"connected"}]}`)
		}, "hexu_get_github_app_status", `{}`)
		defer closeServer()
		resStatus := toolResult(t, responses)
		if resStatus["isError"] != false || recorder.hits[0].Path != "/api/v1/github-app/status" {
			t.Fatalf("hexu_get_github_app_status failed: hits=%+v res=%#v", recorder.hits, resStatus)
		}
		if text := resultText(t, resStatus); !strings.Contains(text, "1 app, 1 connection") {
			t.Fatalf("unexpected github app status summary: %q", text)
		}

		resConns, recConns, closeConns := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"connections":[{"id":"`+testUUID+`"}]}`)
		}, "hexu_list_connections", `{}`)
		defer closeConns()
		if toolResult(t, resConns)["isError"] != false || recConns.hits[0].Path != "/api/v1/connections" {
			t.Fatalf("hexu_list_connections failed: hits=%+v", recConns.hits)
		}

		resHook, recHook, closeHook := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"deliveries":[{"id":"`+testUUID+`"}]}`)
		}, "hexu_list_webhook_deliveries", `{"limit":15}`)
		defer closeHook()
		if toolResult(t, resHook)["isError"] != false || recHook.hits[0].Path != "/api/v1/webhook-deliveries" || recHook.hits[0].Query.Get("limit") != "15" {
			t.Fatalf("hexu_list_webhook_deliveries failed: hits=%+v", recHook.hits)
		}

		var methodSeen, pathSeen, bodySeen string
		writeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			methodSeen = r.Method
			pathSeen = r.URL.Path
			buf := make([]byte, 4096)
			n, _ := r.Body.Read(buf)
			bodySeen = string(buf[:n])
			if r.URL.Path == "/api/v1/github-app/reconcile" {
				_, _ = fmt.Fprint(w, `{"apps":[],"installations_discovered":1,"connections":[],"jobs":[{"id":"`+testUUID+`","status":"queued"}]}`)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = fmt.Fprint(w, `{"job":{"id":"`+testUUID+`","status":"queued"}}`)
		}))
		defer writeSrv.Close()

		srv := NewServerWithOptions(NewClient(writeSrv.URL, "app-tok"), ServerOptions{EnableWrite: true})
		recFrame := initializeFrame(1, protocolVersion) + initializedFrame() +
			`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"hexu_reconcile_github_app","arguments":{"app_id":"` + testUUID + `"}}}` + "\n"
		resRec := toolResult(t, serveInput(t, srv, recFrame))
		if resRec["isError"] != false || methodSeen != http.MethodPost || pathSeen != "/api/v1/github-app/reconcile" || !strings.Contains(bodySeen, `"sync":true`) {
			t.Fatalf("hexu_reconcile_github_app failed: method=%s path=%s body=%s res=%#v", methodSeen, pathSeen, bodySeen, resRec)
		}
		if text := resultText(t, resRec); !strings.Contains(text, "1 installation discovered, 1 sync job queued") {
			t.Fatalf("unexpected reconcile summary: %q", text)
		}

		syncFrame := initializeFrame(1, protocolVersion) + initializedFrame() +
			`{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"hexu_sync_connection","arguments":{"connection_id":"` + testUUID + `"}}}` + "\n"
		resSync := toolResult(t, serveInput(t, srv, syncFrame))
		if resSync["isError"] != false || methodSeen != http.MethodPost || pathSeen != "/api/v1/connections/"+testUUID+"/sync" {
			t.Fatalf("hexu_sync_connection failed: method=%s path=%s res=%#v", methodSeen, pathSeen, resSync)
		}
		if text := resultText(t, resSync); !strings.Contains(text, "job="+testUUID+" status=queued") {
			t.Fatalf("unexpected sync summary: %q", text)
		}
	})

	t.Run("portfolio_findings_and_automation_tools", func(t *testing.T) {
		responses, recorder, closeServer := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"findings":[{"id":"`+testUUID+`"}],"summary":{"total":1},"page":{"limit":50,"offset":10,"total":1}}`)
		}, "hexu_list_portfolio_findings", `{"project_id":"`+testUUID+`","severity":"CRITICAL","ecosystem":"golang","q":"pgx","limit":50,"offset":10}`)
		defer closeServer()
		res := toolResult(t, responses)
		hit := recorder.hits[0]
		if res["isError"] != false || hit.Path != "/api/v1/findings" || hit.Query.Get("severity") != "CRITICAL" || hit.Query.Get("ecosystem") != "golang" || hit.Query.Get("q") != "pgx" {
			t.Fatalf("hexu_list_portfolio_findings failed: hit=%+v res=%#v", hit, res)
		}

		resItems, recItems, closeItems := callAgainstUpstream(t, "test-secret", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, `{"items":[{"id":"`+testUUID+`","kind":"pull_request","status":"open"}]}`)
		}, "hexu_list_automation_items", `{"project_id":"`+testUUID+`","kind":"pull_request","status":"open","limit":25}`)
		defer closeItems()
		if toolResult(t, resItems)["isError"] != false || recItems.hits[0].Path != "/api/v1/automation/items" || recItems.hits[0].Query.Get("kind") != "pull_request" {
			t.Fatalf("hexu_list_automation_items failed: hits=%+v", recItems.hits)
		}

		var pathSeen, bodySeen string
		writeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pathSeen = r.URL.Path
			buf := make([]byte, 4096)
			n, _ := r.Body.Read(buf)
			bodySeen = string(buf[:n])
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprint(w, `{"item":{"id":"`+testUUID+`","external_number":42,"external_url":"https://github.com/acme/demo/pull/42"},"job":{"id":"`+testUUID+`","status":"queued"}}`)
		}))
		defer writeSrv.Close()
		srv := NewServerWithOptions(NewClient(writeSrv.URL, "auto-tok"), ServerOptions{EnableWrite: true})

		qFrame := initializeFrame(1, protocolVersion) + initializedFrame() +
			`{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"hexu_quick_scan_project","arguments":{"project_id":"` + testUUID + `"}}}` + "\n"
		if r := toolResult(t, serveInput(t, srv, qFrame)); r["isError"] != false || pathSeen != "/api/v1/projects/"+testUUID+"/scans/quick" {
			t.Fatalf("hexu_quick_scan_project failed: path=%s res=%#v", pathSeen, r)
		}

		prFrame := initializeFrame(1, protocolVersion) + initializedFrame() +
			`{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"hexu_open_security_pr","arguments":{"project_id":"` + testUUID + `","package_name":"lodash","source_path":"package.json","ecosystem":"npm"}}}` + "\n"
		if r := toolResult(t, serveInput(t, srv, prFrame)); r["isError"] != false || pathSeen != "/api/v1/projects/"+testUUID+"/automation/open-pr" || !strings.Contains(bodySeen, `"lodash"`) {
			t.Fatalf("hexu_open_security_pr failed: path=%s body=%s res=%#v", pathSeen, bodySeen, r)
		}

		groupFrame := initializeFrame(1, protocolVersion) + initializedFrame() +
			`{"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"hexu_open_security_pr","arguments":{"project_id":"` + testUUID + `","group_ecosystem":"npm"}}}` + "\n"
		if r := toolResult(t, serveInput(t, srv, groupFrame)); r["isError"] != false || pathSeen != "/api/v1/projects/"+testUUID+"/automation/open-pr" || !strings.Contains(bodySeen, `"group_ecosystem":"npm"`) {
			t.Fatalf("hexu_open_security_pr group_ecosystem failed: path=%s body=%s res=%#v", pathSeen, bodySeen, r)
		}

		badPRFrame := initializeFrame(1, protocolVersion) + initializedFrame() +
			`{"jsonrpc":"2.0","id":35,"method":"tools/call","params":{"name":"hexu_open_security_pr","arguments":{"project_id":"` + testUUID + `"}}}` + "\n"
		if r := toolResult(t, serveInput(t, srv, badPRFrame)); r["isError"] != true {
			t.Fatalf("hexu_open_security_pr expected validation error without group_ecosystem or package_name/source_path: %#v", r)
		}

		issFrame := initializeFrame(1, protocolVersion) + initializedFrame() +
			`{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"hexu_open_security_issue","arguments":{"project_id":"` + testUUID + `","mode":"digest","min_severity":"high"}}}` + "\n"
		if r := toolResult(t, serveInput(t, srv, issFrame)); r["isError"] != false || pathSeen != "/api/v1/projects/"+testUUID+"/automation/open-issue" || !strings.Contains(bodySeen, `"digest"`) {
			t.Fatalf("hexu_open_security_issue failed: path=%s body=%s res=%#v", pathSeen, bodySeen, r)
		}
	})
}
