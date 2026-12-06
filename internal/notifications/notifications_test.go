package notifications

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestValidateWebhookURL(t *testing.T) {
	ok := []struct {
		url   string
		local bool
	}{
		{"https://hooks.example.com/services/T/B/X", false},
		{"http://localhost:8080/hook", true},
		{"http://127.0.0.1:9000/hook", true},
		{"http://[::ffff:127.0.0.1]:9000/hook", true},
		{"http://10.0.0.5/hook", true},
		{"http://100.64.0.1/hook", true},
		{"https://hooks.slack.com/services/a/b/c", false},
	}
	for _, tc := range ok {
		_, local, err := ValidateWebhookURL(tc.url)
		if err != nil || local != tc.local {
			t.Errorf("%s: local=%v err=%v want local=%v", tc.url, local, err, tc.local)
		}
	}
	bad := []string{
		"", "ftp://example.com/x", "http://example.com/x", "https://user:pw@example.com/x",
		"https://example.com/x#frag", "http://169.254.169.254/latest", "http://[::ffff:169.254.169.254]/latest",
		"http://[fd00:ec2::254]/latest/meta-data", "http://100.100.100.200/latest",
		"https://metadata.google.internal/x", "https://metadata.goog/x", "http://instance-data/x", "http://metadata/x",
		"https://8.8.8.8/x", "http://0.0.0.0/x", "http://[fe80::1]/x", "https://example.com/a b",
		"/relative/path",
	}
	for _, raw := range bad {
		_, _, err := ValidateWebhookURL(raw)
		var policy *URLPolicyError
		if !errors.As(err, &policy) {
			t.Errorf("%q: expected policy error, got %v", raw, err)
		}
	}
}

func TestSignIsDeterministicAndBodyBound(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	a := Sign("secret", ts, []byte(`{"a":1}`))
	if a != Sign("secret", ts, []byte(`{"a":1}`)) {
		t.Fatal("signature not deterministic")
	}
	if a == Sign("secret", ts, []byte(`{"a":2}`)) || a == Sign("other", ts, []byte(`{"a":1}`)) || a == Sign("secret", ts.Add(time.Second), []byte(`{"a":1}`)) {
		t.Fatal("signature must bind body, secret and timestamp")
	}
}

func TestRuleMatches(t *testing.T) {
	project, other := uuid.New(), uuid.New()
	cases := []struct {
		name        string
		ruleProject *uuid.UUID
		scanTypes   []string
		events      []string
		min         string
		severity    string
		want        bool
	}{
		{"open rule matches", nil, nil, nil, "info", "info", true},
		{"project filter hit", &project, nil, nil, "info", "info", true},
		{"project filter miss", &other, nil, nil, "info", "info", false},
		{"scan type miss", nil, []string{"sbom-analysis"}, nil, "info", "info", false},
		{"event hit", nil, nil, []string{EventScanFailed}, "info", "error", true},
		{"event miss", nil, nil, []string{EventScanFailed}, "info", "info", false},
		{"severity floor blocks", nil, nil, nil, "error", "info", false},
		{"severity floor passes", nil, nil, nil, "warning", "error", true},
	}
	for _, tc := range cases {
		eventType := EventScanSucceeded
		if tc.severity == "error" {
			eventType = EventScanFailed
		}
		if got := RuleMatches(&project, tc.ruleProject, tc.scanTypes, tc.events, tc.min, "dependency-vulnerabilities", eventType, tc.severity); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestRetryDelayAndClassification(t *testing.T) {
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second}
	for i, w := range want {
		if got := RetryDelay(i + 1); got != w {
			t.Errorf("attempt %d: %v want %v", i+1, got, w)
		}
	}
	if RetryDelay(50) != 5*time.Minute || RetryDelay(0) != 5*time.Second {
		t.Error("ceiling or floor wrong")
	}
	for _, code := range []int{408, 409, 425, 429, 500, 503} {
		if !RetryableHTTPStatus(code) {
			t.Errorf("%d should retry", code)
		}
	}
	for _, code := range []int{200, 301, 400, 401, 403, 404, 410} {
		if RetryableHTTPStatus(code) {
			t.Errorf("%d must not retry", code)
		}
	}
}

func TestEventForScanStatus(t *testing.T) {
	if e, s, ok := EventForScanStatus("succeeded"); !ok || e != EventScanSucceeded || s != "info" {
		t.Error("succeeded mapping")
	}
	if e, s, ok := EventForScanStatus("failed"); !ok || e != EventScanFailed || s != "error" {
		t.Error("failed mapping")
	}
	for _, status := range []string{"queued", "running", "cancelled", ""} {
		if _, _, ok := EventForScanStatus(status); ok {
			t.Errorf("%q must not notify", status)
		}
	}
}

func TestBuildPayloadModes(t *testing.T) {
	scan := &ScanContext{ScanRequestID: uuid.New(), ProjectID: uuid.New(), ProjectName: "app", RepoFullName: "o/app", ScanType: "dependency-vulnerabilities", Status: "failed"}
	now := time.Now()
	generic, err := BuildPayload(ModeGeneric, EventScanFailed, "error", scan, "dest", now)
	if err != nil {
		t.Fatal(err)
	}
	var g map[string]any
	if err := json.Unmarshal(generic, &g); err != nil || g["specversion"] != "hexu.notification.v1" || g["type"] != EventScanFailed {
		t.Fatalf("generic payload: %s %v", generic, err)
	}
	slack, err := BuildPayload(ModeSlack, EventScanFailed, "error", scan, "dest", now)
	if err != nil {
		t.Fatal(err)
	}
	var sl map[string]any
	if err := json.Unmarshal(slack, &sl); err != nil || sl["text"] == nil || sl["blocks"] == nil {
		t.Fatalf("slack payload: %s %v", slack, err)
	}
	test, _ := BuildPayload(ModeGeneric, EventTest, "info", nil, "dest", now)
	if !json.Valid(test) || len(test) > MaxPayloadBytes {
		t.Fatal("test payload invalid")
	}
}

func TestResolvedIPPolicy(t *testing.T) {
	cases := []struct {
		ip           string
		allowPrivate bool
		wantErr      bool
	}{
		{"8.8.8.8", false, false},
		{"127.0.0.1", false, true},
		{"::ffff:127.0.0.1", false, true},
		{"10.1.2.3", false, true},
		{"10.1.2.3", true, false},
		{"100.64.0.1", false, true},
		{"100.64.0.1", true, false},
		{"169.254.169.254", true, true},
		{"::ffff:169.254.169.254", true, true},
		{"fd00:ec2::254", true, true},
		{"100.100.100.200", true, true},
		{"0.0.0.0", true, true},
	}
	for _, tc := range cases {
		addr, _ := parseIP(tc.ip)
		if err := validateResolvedIP(addr, tc.allowPrivate); (err != nil) != tc.wantErr {
			t.Errorf("%s private=%v: err=%v wantErr=%v", tc.ip, tc.allowPrivate, err, tc.wantErr)
		}
	}
}
