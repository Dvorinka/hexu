package notifications

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Payload modes for the Wave 6A webhook adapters. Every mode is delivered
// through the same redirectless SSRF-safe client and, when the destination
// carries a signing secret, the same HMAC headers as generic destinations.
const (
	ModePagerDuty = "pagerduty"
	ModeDiscord   = "discord"
	ModeTeams     = "teams"
	ModeLinear    = "linear"
	ModeJira      = "jira"
)

// ValidPayloadMode reports whether mode is a supported destination mode.
func ValidPayloadMode(mode string) bool {
	switch mode {
	case ModeGeneric, ModeSlack, ModeEmail, ModePagerDuty, ModeDiscord, ModeTeams, ModeLinear, ModeJira:
		return true
	default:
		return false
	}
}

// IsAdapterMode reports whether mode is one of the five Wave 6A adapters
// (as opposed to generic/slack/email handled in notifications.go).
func IsAdapterMode(mode string) bool {
	switch mode {
	case ModePagerDuty, ModeDiscord, ModeTeams, ModeLinear, ModeJira:
		return true
	default:
		return false
	}
}

// ValidAlertEvent reports whether event is a rule-selectable event.
func ValidAlertEvent(event string) bool {
	switch event {
	case EventScanSucceeded, EventScanFailed,
		EventIntelKEVMatched, EventIntelMaliciousDetected,
		EventRiskAcceptanceExpiring, EventPolicySLABreached, EventDigestSummary:
		return true
	default:
		return false
	}
}

// AlertDedupKey derives the deterministic per-rule deduplication key for one
// alert identity (finding fingerprint, acceptance id, or digest day).
// Repeated sweeps compute the same key, so the unique index on
// (rule_id, dedup_key) guarantees zero duplicate deliveries.
func AlertDedupKey(eventType string, projectID uuid.UUID, identity string) string {
	sum := sha256.Sum256([]byte(eventType + "|" + projectID.String() + "|" + identity))
	return eventType + ":" + hex.EncodeToString(sum[:])
}

// alertTitleDetail renders the shared human title/detail for an alert (or a
// scan/test) notification. Adapters shape it per destination format.
func alertTitleDetail(eventType, severity string, scan *ScanContext, destinationName string, occurredAt time.Time) (string, string) {
	if scan == nil {
		return "HEXU test notification", "destination " + destinationName + " is configured"
	}
	repo := scan.RepoFullName
	if repo == "" {
		repo = scan.ProjectName
	}
	a := scan.Alert
	if a == nil {
		if scan.ScanRequestID != uuid.Nil {
			return "HEXU scan " + scan.Status + ": " + repo,
				scan.ScanType + " scan " + scan.ScanRequestID.String()
		}
		return "HEXU test notification", "destination " + destinationName + " is configured"
	}
	switch eventType {
	case EventIntelKEVMatched:
		return "HEXU KEV finding: " + repo + " — " + a.VulnerabilityID,
			trimDetail(a.PackageName+" "+a.PackagePURL+" in "+a.SourcePath, "Known-exploited vulnerability matched on the default branch.")
	case EventIntelMaliciousDetected:
		return "HEXU malicious package: " + repo + " — " + a.VulnerabilityID,
			trimDetail(a.PackageName+" "+a.PackagePURL+" in "+a.SourcePath, "Malicious package advisory matched on the default branch.")
	case EventRiskAcceptanceExpiring:
		title := a.Title
		if title == "" {
			title = "risk acceptance"
		}
		exp := ""
		if a.ExpiresAt != nil {
			exp = " expires " + a.ExpiresAt.UTC().Format(time.RFC3339) + "."
		}
		return "HEXU risk acceptance expiring: " + title, trimDetail(a.Summary, "Approved risk acceptance for "+repo+" expires within 7 days."+exp)
	case EventPolicySLABreached:
		return "HEXU SLA breached: " + repo + " — " + a.VulnerabilityID,
			trimDetail(a.Summary, a.PackageName+" "+a.PackagePURL+" in "+a.SourcePath+" is older than the organisation SLA.")
	case EventDigestSummary:
		return "HEXU posture digest",
			trimDetail(a.Summary, fmt.Sprintf("Active findings: %d (KEV %d, SLA breached %d, expiring acceptances %d).",
				a.Counts["active_findings"], a.Counts["kev_count"], a.Counts["sla_breached_count"], a.Counts["expiring_risk_acceptances"]))
	default:
		if a.Title != "" {
			return "HEXU alert: " + a.Title, trimDetail(a.Summary, "Event "+eventType+" in "+repo+".")
		}
		return "HEXU alert: " + eventType, trimDetail(a.Summary, "Event "+eventType+" in "+repo+".")
	}
}

func trimDetail(detail, fallback string) string {
	detail = strings.TrimSpace(detail)
	if detail == "" {
		return fallback
	}
	return detail
}

func severityColorDiscord(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 15158332 // 0xE74C3C
	case "error":
		return 15105570 // 0xE67E22
	case "warning":
		return 15844367 // 0xF1C40F
	default:
		return 3447003 // 0x3498DB
	}
}

func severityThemeColor(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "E74C3C"
	case "error":
		return "E67E22"
	case "warning":
		return "F1C40F"
	default:
		return "3498DB"
	}
}

// pagerDutySeverity maps HEXU severities onto PagerDuty's scale.
func pagerDutySeverity(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "critical"
	case "error":
		return "error"
	case "warning":
		return "warning"
	default:
		return "info"
	}
}

// linearPriority maps HEXU severities onto Linear issue priorities
// (1 urgent, 2 high, 3 medium, 4 low; 0 = no priority is avoided here).
func linearPriority(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 1
	case "error":
		return 2
	case "warning":
		return 3
	default:
		return 4
	}
}

// pagerDutyDedupKey is deterministic for one alert identity so PagerDuty
// itself collapses repeats of the same incident.
func pagerDutyDedupKey(eventType string, scan *ScanContext, occurredAt time.Time) string {
	identity := eventType
	if scan != nil && scan.Alert != nil {
		identity += "|" + scan.ProjectID.String() + "|" + scan.Alert.VulnerabilityID + "|" +
			scan.Alert.PackagePURL + "|" + scan.Alert.SourcePath + "|" + scan.Alert.Title
	} else if scan != nil && scan.ScanRequestID != uuid.Nil {
		identity += "|" + scan.ScanRequestID.String()
	} else {
		identity += "|" + occurredAt.UTC().Format(time.RFC3339)
	}
	sum := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(sum[:])
}

// BuildPagerDutyPayload renders a PagerDuty Events API v2 enqueue body. The
// routing key is supplied by the delivery layer from the destination URL
// query (?routing_key=...) when configured; BuildPayload leaves it empty and
// the handler injects it before sending (see handlers_notifications.go).
func BuildPagerDutyPayload(eventType, severity string, scan *ScanContext, destinationName string, occurredAt time.Time, routingKey string) ([]byte, error) {
	title, detail := alertTitleDetail(eventType, severity, scan, destinationName, occurredAt)
	source := "hexu"
	if scan != nil && scan.RepoFullName != "" {
		source = scan.RepoFullName
	}
	payload := map[string]any{
		"event_action": "trigger",
		"dedup_key":    pagerDutyDedupKey(eventType, scan, occurredAt),
		"payload": map[string]any{
			"summary":        title,
			"source":         source,
			"severity":       pagerDutySeverity(severity),
			"timestamp":      occurredAt.UTC().Format(time.RFC3339),
			"custom_details": adapterCustomDetails(eventType, severity, scan, destinationName, occurredAt, detail),
		},
	}
	if routingKey != "" {
		payload["routing_key"] = routingKey
	}
	return json.Marshal(payload)
}

func adapterCustomDetails(eventType, severity string, scan *ScanContext, destinationName string, occurredAt time.Time, detail string) map[string]any {
	out := map[string]any{
		"hexu_event":    eventType,
		"severity":      severity,
		"detail":        detail,
		"destination":   destinationName,
		"occurred_at":   occurredAt.UTC().Format(time.RFC3339),
		"delivery_mode": "at-least-once",
		"specversion":   "hexu.notification.v1",
	}
	if scan != nil {
		out["project_id"] = scan.ProjectID.String()
		out["project_name"] = scan.ProjectName
		out["repo_full_name"] = scan.RepoFullName
		if scan.ScanRequestID != uuid.Nil {
			out["scan_request_id"] = scan.ScanRequestID.String()
			out["scan_type"] = scan.ScanType
			out["scan_status"] = scan.Status
		}
		if scan.Alert != nil {
			a := scan.Alert
			if a.VulnerabilityID != "" {
				out["vulnerability_id"] = a.VulnerabilityID
			}
			if a.PackageName != "" {
				out["package_name"] = a.PackageName
			}
			if a.PackagePURL != "" {
				out["package_purl"] = a.PackagePURL
			}
			if a.SourcePath != "" {
				out["source_path"] = a.SourcePath
			}
			if a.KEV {
				out["kev_exploited"] = true
			}
			if a.Title != "" {
				out["title"] = a.Title
			}
			if a.ExpiresAt != nil {
				out["expires_at"] = a.ExpiresAt.UTC().Format(time.RFC3339)
			}
			if len(a.Counts) > 0 {
				out["counts"] = a.Counts
			}
		}
	}
	return out
}

func buildAdapterPayload(mode, eventType, severity string, scan *ScanContext, destinationName string, occurredAt time.Time) ([]byte, error) {
	title, detail := alertTitleDetail(eventType, severity, scan, destinationName, occurredAt)
	ts := occurredAt.UTC().Format(time.RFC3339)
	switch mode {
	case ModePagerDuty:
		return BuildPagerDutyPayload(eventType, severity, scan, destinationName, occurredAt, "")
	case ModeDiscord:
		fields := []any{
			map[string]any{"name": "Event", "value": eventType, "inline": true},
			map[string]any{"name": "Severity", "value": severity, "inline": true},
			map[string]any{"name": "Destination", "value": destinationName, "inline": true},
		}
		if scan != nil && scan.Alert != nil && scan.Alert.VulnerabilityID != "" {
			fields = append(fields, map[string]any{"name": "Vulnerability", "value": scan.Alert.VulnerabilityID, "inline": false})
		}
		return json.Marshal(map[string]any{
			"username": "HEXU",
			"content":  title,
			"embeds": []any{map[string]any{
				"title":       title,
				"description": detail,
				"color":       severityColorDiscord(severity),
				"timestamp":   ts,
				"footer":      map[string]any{"text": "HEXU · " + eventType},
				"fields":      fields,
			}},
		})
	case ModeTeams:
		facts := []any{
			map[string]any{"name": "Event", "value": eventType},
			map[string]any{"name": "Severity", "value": severity},
			map[string]any{"name": "Destination", "value": destinationName},
		}
		if scan != nil && scan.Alert != nil && scan.Alert.VulnerabilityID != "" {
			facts = append(facts, map[string]any{"name": "Vulnerability", "value": scan.Alert.VulnerabilityID})
		}
		return json.Marshal(map[string]any{
			"@type":      "MessageCard",
			"@context":   "http://schema.org/extensions",
			"themeColor": severityThemeColor(severity),
			"summary":    title,
			"sections": []any{map[string]any{
				"activityTitle":    title,
				"activitySubtitle": ts,
				"text":             detail,
				"facts":            facts,
			}},
		})
	case ModeLinear:
		project := destinationName
		if scan != nil && scan.RepoFullName != "" {
			project = scan.RepoFullName
		}
		labels := []string{"hexu", eventType}
		return json.Marshal(map[string]any{
			"title":       title,
			"description": detail,
			"summary":     detail,
			"priority":    linearPriority(severity),
			"labels":      labels,
			"hexu_event":  eventType,
			"severity":    severity,
			"project":     project,
		})
	case ModeJira:
		project := ""
		if scan != nil {
			project = scan.RepoFullName
		}
		labels := []string{"hexu", "hexu-" + strings.ReplaceAll(eventType, ".", "-")}
		return json.Marshal(map[string]any{
			"fields": map[string]any{
				"summary": title,
				"description": map[string]any{
					"type":    "doc",
					"version": 1,
					"content": []any{map[string]any{
						"type":    "paragraph",
						"content": []any{map[string]any{"type": "text", "text": detail}},
					}},
				},
				"labels": labels,
			},
			"hexu_event": eventType,
			"severity":   severity,
			"project":    project,
		})
	default:
		return nil, fmt.Errorf("unsupported payload mode %q", mode)
	}
}
