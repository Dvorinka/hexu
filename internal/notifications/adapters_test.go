package notifications

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func alertScan() *ScanContext {
	return &ScanContext{
		ProjectID: uuid.New(), ProjectName: "app", RepoFullName: "o/app",
		ScanType: "dependency-vulnerabilities", OccurredAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Alert: &AlertContext{
			VulnerabilityID: "CVE-2026-0001",
			PackageName:     "widget",
			PackagePURL:     "pkg:npm/widget@1.0.0",
			SourcePath:      "package-lock.json",
			KEV:             true,
		},
	}
}

func decodePayload(t *testing.T, mode string, scan *ScanContext) map[string]any {
	t.Helper()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	body, err := BuildPayload(mode, EventIntelKEVMatched, "critical", scan, "dest", now)
	if err != nil {
		t.Fatalf("%s: %v", mode, err)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("%s: invalid JSON %s: %v", mode, body, err)
	}
	return out
}

func TestAdapterModesValidAndURLsPassPolicy(t *testing.T) {
	for _, mode := range []string{ModePagerDuty, ModeDiscord, ModeTeams, ModeLinear, ModeJira} {
		if !ValidPayloadMode(mode) || !IsAdapterMode(mode) {
			t.Errorf("%s must be a valid adapter mode", mode)
		}
	}
	if IsAdapterMode(ModeGeneric) || IsAdapterMode(ModeSlack) || IsAdapterMode(ModeEmail) {
		t.Error("generic/slack/email are not Wave 6A adapters")
	}
	if !ValidAlertEvent(EventIntelKEVMatched) || !ValidAlertEvent(EventDigestSummary) ||
		ValidAlertEvent(EventTest) || ValidAlertEvent("bogus") {
		t.Error("ValidAlertEvent mismatch")
	}
	for _, raw := range []string{
		"https://events.pagerduty.com/integration/abc/enqueue",
		"https://discord.com/api/webhooks/1/token",
		"https://outlook.office.com/webhook/abc",
		"https://linear.example.com/hook",
		"https://jira.example.com/rest/api/2/issue",
	} {
		if _, _, err := ValidateWebhookURL(raw); err != nil {
			t.Errorf("%s must pass webhook URL policy: %v", raw, err)
		}
	}
}

func TestPagerDutyPayloadShape(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	scan := alertScan()
	body, err := BuildPagerDutyPayload(EventIntelKEVMatched, "critical", scan, "pd", now, "rk-123")
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if p["event_action"] != "trigger" || p["routing_key"] != "rk-123" || p["dedup_key"] == "" {
		t.Fatalf("pagerduty envelope: %s", body)
	}
	payload, _ := p["payload"].(map[string]any)
	if payload["severity"] != "critical" || payload["source"] != "o/app" ||
		!strings.Contains(payload["summary"].(string), "KEV") ||
		payload["timestamp"] != "2026-01-02T03:04:05Z" {
		t.Fatalf("pagerduty payload: %s", body)
	}
	details, _ := payload["custom_details"].(map[string]any)
	if details["hexu_event"] != EventIntelKEVMatched || details["vulnerability_id"] != "CVE-2026-0001" || details["kev_exploited"] != true {
		t.Fatalf("pagerduty custom_details: %s", body)
	}
	// Deterministic dedup: same alert identity, same key.
	again, _ := BuildPagerDutyPayload(EventIntelKEVMatched, "critical", scan, "pd", now, "")
	var p2 map[string]any
	_ = json.Unmarshal(again, &p2)
	if p2["dedup_key"] != p["dedup_key"] {
		t.Error("pagerduty dedup_key must be deterministic for the same alert")
	}
}

func TestDiscordTeamsPayloadShapes(t *testing.T) {
	d := decodePayload(t, ModeDiscord, alertScan())
	embeds, _ := d["embeds"].([]any)
	if len(embeds) != 1 {
		t.Fatalf("discord embeds: %s", d)
	}
	embed, _ := embeds[0].(map[string]any)
	if embed["color"] != float64(15158332) || embed["timestamp"] == nil ||
		!strings.Contains(embed["title"].(string), "KEV") {
		t.Fatalf("discord embed: %+v", embed)
	}
	teams := decodePayload(t, ModeTeams, alertScan())
	if teams["@type"] != "MessageCard" || teams["themeColor"] != "E74C3C" || teams["summary"] == nil {
		t.Fatalf("teams payload: %+v", teams)
	}
	sections, _ := teams["sections"].([]any)
	if len(sections) != 1 {
		t.Fatalf("teams sections: %+v", teams)
	}
}

func TestLinearJiraPayloadShapes(t *testing.T) {
	lin := decodePayload(t, ModeLinear, alertScan())
	if lin["priority"] != float64(1) || lin["hexu_event"] != EventIntelKEVMatched ||
		lin["project"] != "o/app" || lin["title"] == nil || lin["description"] == nil {
		t.Fatalf("linear payload: %+v", lin)
	}
	labels, _ := lin["labels"].([]any)
	if len(labels) == 0 {
		t.Fatalf("linear labels missing: %+v", lin)
	}
	jira := decodePayload(t, ModeJira, alertScan())
	fields, _ := jira["fields"].(map[string]any)
	if fields == nil || jira["hexu_event"] != EventIntelKEVMatched || jira["severity"] != "critical" {
		t.Fatalf("jira payload: %+v", jira)
	}
	if !strings.Contains(fields["summary"].(string), "CVE-2026-0001") || fields["description"] == nil || len(fields["labels"].([]any)) == 0 {
		t.Fatalf("jira fields: %+v", fields)
	}
}

func TestAdapterPayloadsForTestAndScanEvents(t *testing.T) {
	now := time.Now()
	for _, mode := range []string{ModePagerDuty, ModeDiscord, ModeTeams, ModeLinear, ModeJira, ModeGeneric, ModeSlack, ModeEmail} {
		body, err := BuildPayload(mode, EventTest, "info", nil, "dest", now)
		if err != nil || !json.Valid(body) || strings.Contains(string(body), "CVE-") {
			t.Fatalf("%s test payload: %s err=%v", mode, body, err)
		}
	}
	scan := &ScanContext{ScanRequestID: uuid.New(), ProjectID: uuid.New(), ProjectName: "app",
		RepoFullName: "o/app", ScanType: "dependency-vulnerabilities", Status: "failed", OccurredAt: now}
	for _, mode := range []string{ModePagerDuty, ModeDiscord, ModeTeams, ModeLinear, ModeJira} {
		body, err := BuildPayload(mode, EventScanFailed, "error", scan, "dest", now)
		if err != nil || !json.Valid(body) {
			t.Fatalf("%s scan payload: %s err=%v", mode, body, err)
		}
	}
}

func TestAlertDedupKeyDeterministic(t *testing.T) {
	p := uuid.New()
	a := AlertDedupKey(EventIntelKEVMatched, p, "CVE-1|pkg:npm/a@1|go.mod")
	b := AlertDedupKey(EventIntelKEVMatched, p, "CVE-1|pkg:npm/a@1|go.mod")
	c := AlertDedupKey(EventIntelKEVMatched, p, "CVE-2|pkg:npm/a@1|go.mod")
	if a != b || a == c || !strings.HasPrefix(a, EventIntelKEVMatched+":") {
		t.Fatalf("dedup keys: %q %q %q", a, b, c)
	}
}
