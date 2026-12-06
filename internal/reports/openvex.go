package reports

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

// OpenVEXContext is the JSON-LD context URI for OpenVEX v0.2.0 documents.
const OpenVEXContext = "https://openvex.dev/ns/v0.2.0"

var validVEXStates = map[string]bool{
	"under_investigation": true,
	"affected":            true,
	"fixed":               true,
	"not_affected":        true,
}

var validVEXJustifications = map[string]bool{
	"":                                    true,
	"component_not_present":               true,
	"vulnerable_code_not_present":         true,
	"vulnerable_code_not_in_execute_path": true,
	"vulnerable_code_cannot_be_controlled_by_adversary": true,
	"inline_mitigations_already_exist":                  true,
}

// OpenVEXVulnerability names a vulnerability in an OpenVEX statement.
type OpenVEXVulnerability struct {
	Name string `json:"name"`
}

// OpenVEXSubcomponent identifies an affected or assessed package subcomponent.
type OpenVEXSubcomponent struct {
	ID          string            `json:"@id"`
	Identifiers map[string]string `json:"identifiers"`
}

// OpenVEXProduct binds an OpenVEX statement to one HEXU project and package PURL.
type OpenVEXProduct struct {
	ID            string                `json:"@id"`
	Subcomponents []OpenVEXSubcomponent `json:"subcomponents"`
}

// OpenVEXStatement represents one governed assessment statement.
type OpenVEXStatement struct {
	Vulnerability            OpenVEXVulnerability `json:"vulnerability"`
	Timestamp                string               `json:"timestamp"`
	LastUpdated              string               `json:"last_updated"`
	Products                 []OpenVEXProduct     `json:"products"`
	Status                   string               `json:"status"`
	Justification            string               `json:"justification,omitempty"`
	StatusNotes              string               `json:"status_notes,omitempty"`
	ImpactStatement          string               `json:"impact_statement,omitempty"`
	ActionStatement          string               `json:"action_statement,omitempty"`
	ActionStatementTimestamp string               `json:"action_statement_timestamp,omitempty"`
}

// OpenVEXDocument is a deterministic OpenVEX v0.2.0 document exported from
// persisted governed finding assessments.
type OpenVEXDocument struct {
	Context    string             `json:"@context"`
	ID         string             `json:"@id"`
	Author     string             `json:"author"`
	Role       string             `json:"role"`
	Timestamp  string             `json:"timestamp"`
	Version    int                `json:"version"`
	Tooling    string             `json:"tooling"`
	Statements []OpenVEXStatement `json:"statements"`
}

// OpenVEX renders a deterministic OpenVEX v0.2.0 JSON document from persisted
// finding assessments without inventing statements.
func OpenVEX(project store.Project, assessments []store.FindingAssessment, includeExpired bool, now time.Time) ([]byte, error) {
	if project.ID == uuid.Nil {
		return nil, fmt.Errorf("project id is required for OpenVEX export")
	}
	refNow := now.UTC()
	if refNow.IsZero() {
		refNow = time.Now().UTC()
	}

	included := make([]store.FindingAssessment, 0, len(assessments))
	for _, a := range assessments {
		if !includeExpired && a.ExpiresAt != nil && !a.ExpiresAt.After(refNow) {
			continue
		}
		if err := validateVEXAssessment(a); err != nil {
			return nil, err
		}
		included = append(included, a)
	}

	slices.SortFunc(included, func(a, b store.FindingAssessment) int {
		if c := strings.Compare(a.VulnerabilityID, b.VulnerabilityID); c != 0 {
			return c
		}
		if c := strings.Compare(a.PackagePURL, b.PackagePURL); c != 0 {
			return c
		}
		if c := strings.Compare(a.SourcePath, b.SourcePath); c != 0 {
			return c
		}
		return strings.Compare(a.Fingerprint, b.Fingerprint)
	})

	docTimestamp := project.UpdatedAt.UTC()
	if docTimestamp.IsZero() {
		docTimestamp = refNow
	}
	if len(included) > 0 {
		docTimestamp = time.Time{}
		for _, a := range included {
			updated := a.UpdatedAt.UTC()
			if updated.IsZero() {
				updated = refNow
			}
			if docTimestamp.IsZero() || updated.After(docTimestamp) {
				docTimestamp = updated
			}
		}
	}

	hasher := sha256.New()
	_, _ = fmt.Fprintf(hasher, "project:%s\n", project.ID.String())

	statements := make([]OpenVEXStatement, 0, len(included))
	projectIRI := "https://hexu.local/projects/" + project.ID.String()
	for _, a := range included {
		created := a.CreatedAt.UTC()
		if created.IsZero() {
			created = docTimestamp
		}
		updated := a.UpdatedAt.UTC()
		if updated.IsZero() {
			updated = created
		}
		expiresStr := ""
		if a.ExpiresAt != nil {
			expiresStr = a.ExpiresAt.UTC().Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(hasher, "%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n",
			a.Fingerprint, a.State, a.Justification, a.Detail, a.ImpactStatement,
			a.ActionStatement, expiresStr, created.Format(time.RFC3339), updated.Format(time.RFC3339), a.SourcePath)

		stmt := OpenVEXStatement{
			Vulnerability: OpenVEXVulnerability{Name: a.VulnerabilityID},
			Timestamp:     created.Format(time.RFC3339),
			LastUpdated:   updated.Format(time.RFC3339),
			Products: []OpenVEXProduct{{
				ID: projectIRI,
				Subcomponents: []OpenVEXSubcomponent{{
					ID:          a.PackagePURL,
					Identifiers: map[string]string{"purl": a.PackagePURL},
				}},
			}},
			Status:          a.State,
			Justification:   strings.TrimSpace(a.Justification),
			StatusNotes:     strings.TrimSpace(a.Detail),
			ImpactStatement: strings.TrimSpace(a.ImpactStatement),
			ActionStatement: strings.TrimSpace(a.ActionStatement),
		}
		if stmt.ActionStatement != "" {
			stmt.ActionStatementTimestamp = updated.Format(time.RFC3339)
		}
		statements = append(statements, stmt)
	}

	digest := hex.EncodeToString(hasher.Sum(nil))
	doc := OpenVEXDocument{
		Context:    OpenVEXContext,
		ID:         "https://hexu.local/openvex/" + project.ID.String() + "/" + digest[:16],
		Author:     "HEXU 0.1.0",
		Role:       "control-plane",
		Timestamp:  docTimestamp.Format(time.RFC3339),
		Version:    1,
		Tooling:    "HEXU/0.1.0",
		Statements: statements,
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func validateVEXAssessment(a store.FindingAssessment) error {
	if strings.TrimSpace(a.VulnerabilityID) == "" {
		return fmt.Errorf("assessment %s missing vulnerability_id", a.ID)
	}
	if !strings.HasPrefix(a.PackagePURL, "pkg:") {
		return fmt.Errorf("assessment %s has invalid package_purl %q", a.ID, a.PackagePURL)
	}
	if !validVEXStates[a.State] {
		return fmt.Errorf("assessment %s has unsupported OpenVEX state %q", a.ID, a.State)
	}
	if !validVEXJustifications[a.Justification] {
		return fmt.Errorf("assessment %s has unsupported OpenVEX justification %q", a.ID, a.Justification)
	}
	if a.State == "not_affected" && strings.TrimSpace(a.Justification) == "" {
		return fmt.Errorf("assessment %s with state not_affected requires an OpenVEX justification", a.ID)
	}
	if a.State != "not_affected" && strings.TrimSpace(a.Justification) != "" {
		return fmt.Errorf("assessment %s with state %q must not specify justification", a.ID, a.State)
	}
	return nil
}
