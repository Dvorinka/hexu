// Package agentcontract defines HEXU's fail-closed trust boundary (`hexu.agent.v1`)
// between the control plane and isolated write-capable remediation agent workers.
package agentcontract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// Version is the current remediation agent worker contract identifier.
	Version = "hexu.agent.v1"
	// ProposalSchema identifies structured remediation patch proposals.
	ProposalSchema = "hexu.agent.proposal.v1"

	DefaultMaxChangedFiles = 10
	MaxChangedFilesLimit   = 25
	MinDiffBytes           = 1024
	DefaultMaxDiffBytes    = 65536
	MaxDiffBytesLimit      = 262144
	MaxTargetPaths         = 32
	MaxLogExcerptBytes     = 8192
)

// Phase separates credential-free patch proposal from approval-gated PR creation.
type Phase string

const (
	PhasePropose Phase = "propose"
	PhaseApply   Phase = "apply"
)

// Provider identifies the agent adapter executed inside the isolated worker.
type Provider string

const (
	ProviderCommand    Provider = "command"
	ProviderClaudeCode Provider = "claude-code"
	ProviderCodex      Provider = "codex"
)

// ResultStatus records one worker run's terminal outcome.
type ResultStatus string

const (
	ResultSucceeded ResultStatus = "succeeded"
	ResultFailed    ResultStatus = "failed"
	ResultCancelled ResultStatus = "cancelled"
)

var (
	sha256Pattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	gitSHAPattern   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hostnamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	secretPrefixes  = []string{"ghp_", "ghs_", "github_pat_", "hexu_", "-----BEGIN "}
)

// NormalizeProvider validates and returns a canonical agent provider identifier.
func NormalizeProvider(raw string) (Provider, error) {
	trimmed := Provider(strings.TrimSpace(raw))
	if trimmed == "" {
		return ProviderCommand, nil
	}
	switch trimmed {
	case ProviderCommand, ProviderClaudeCode, ProviderCodex:
		return trimmed, nil
	default:
		return "", fmt.Errorf("unsupported agent provider %q", raw)
	}
}

// ValidatePhase checks whether the string is a recognized agent phase.
func ValidatePhase(raw Phase) error {
	if raw != PhasePropose && raw != PhaseApply {
		return fmt.Errorf("unsupported agent phase %q", raw)
	}
	return nil
}

// Policy defines bounded diff, path, egress, and safety guardrails for agent runs.
type Policy struct {
	MaxChangedFiles     int      `json:"max_changed_files"`
	MaxDiffBytes        int      `json:"max_diff_bytes"`
	ForbidWorkflowEdits bool     `json:"forbid_workflow_edits"`
	AutomergeForbidden  bool     `json:"automerge_forbidden"`
	HooksDisabled       bool     `json:"hooks_disabled"`
	AllowedEgressHosts  []string `json:"allowed_egress_hosts,omitempty"`
}

// NormalizePolicy parses optional policy JSON, applies safe bounds, and forces
// workflow/automerge/hook guardrails on while returning explicit warnings.
func NormalizePolicy(raw json.RawMessage) (Policy, []string, error) {
	p := Policy{
		MaxChangedFiles:     DefaultMaxChangedFiles,
		MaxDiffBytes:        DefaultMaxDiffBytes,
		ForbidWorkflowEdits: true,
		AutomergeForbidden:  true,
		HooksDisabled:       true,
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return p, nil, nil
	}
	var input struct {
		MaxChangedFiles     *int     `json:"max_changed_files"`
		MaxDiffBytes        *int     `json:"max_diff_bytes"`
		ForbidWorkflowEdits *bool    `json:"forbid_workflow_edits"`
		AutomergeForbidden  *bool    `json:"automerge_forbidden"`
		HooksDisabled       *bool    `json:"hooks_disabled"`
		AllowedEgressHosts  []string `json:"allowed_egress_hosts"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		return Policy{}, nil, fmt.Errorf("invalid agent policy JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Policy{}, nil, fmt.Errorf("invalid agent policy JSON: trailing data")
	}

	if input.MaxChangedFiles != nil {
		if *input.MaxChangedFiles < 1 || *input.MaxChangedFiles > MaxChangedFilesLimit {
			return Policy{}, nil, fmt.Errorf("policy.max_changed_files must be between 1 and %d", MaxChangedFilesLimit)
		}
		p.MaxChangedFiles = *input.MaxChangedFiles
	}
	if input.MaxDiffBytes != nil {
		if *input.MaxDiffBytes < MinDiffBytes || *input.MaxDiffBytes > MaxDiffBytesLimit {
			return Policy{}, nil, fmt.Errorf("policy.max_diff_bytes must be between %d and %d", MinDiffBytes, MaxDiffBytesLimit)
		}
		p.MaxDiffBytes = *input.MaxDiffBytes
	}

	var warnings []string
	if input.ForbidWorkflowEdits != nil && !*input.ForbidWorkflowEdits {
		warnings = append(warnings, "forbid_workflow_edits=false was overridden to true by HEXU policy")
	}
	if input.AutomergeForbidden != nil && !*input.AutomergeForbidden {
		warnings = append(warnings, "automerge_forbidden=false was overridden to true by HEXU policy")
	}
	if input.HooksDisabled != nil && !*input.HooksDisabled {
		warnings = append(warnings, "hooks_disabled=false was overridden to true by HEXU policy")
	}

	if len(input.AllowedEgressHosts) > 8 {
		return Policy{}, nil, fmt.Errorf("policy.allowed_egress_hosts accepts at most 8 hostnames")
	}
	seenHosts := map[string]bool{}
	for _, host := range input.AllowedEgressHosts {
		h := strings.ToLower(strings.TrimSpace(host))
		if h == "" || len(h) > 253 || strings.ContainsAny(h, "/:@ \t\r\n\x00") || net.ParseIP(h) != nil || !hostnamePattern.MatchString(h) {
			return Policy{}, nil, fmt.Errorf("policy.allowed_egress_hosts entry %q must be a bare lowercase hostname", host)
		}
		if !seenHosts[h] {
			seenHosts[h] = true
			p.AllowedEgressHosts = append(p.AllowedEgressHosts, h)
		}
	}
	sort.Strings(p.AllowedEgressHosts)
	return p, warnings, nil
}

// Validate returns an error if policy safety invariants are violated.
func (p Policy) Validate() error {
	if p.MaxChangedFiles < 1 || p.MaxChangedFiles > MaxChangedFilesLimit {
		return fmt.Errorf("max_changed_files must be between 1 and %d", MaxChangedFilesLimit)
	}
	if p.MaxDiffBytes < MinDiffBytes || p.MaxDiffBytes > MaxDiffBytesLimit {
		return fmt.Errorf("max_diff_bytes must be between %d and %d", MinDiffBytes, MaxDiffBytesLimit)
	}
	if !p.ForbidWorkflowEdits || !p.AutomergeForbidden || !p.HooksDisabled {
		return fmt.Errorf("forbid_workflow_edits, automerge_forbidden, and hooks_disabled must be true")
	}
	if len(p.AllowedEgressHosts) > 8 {
		return fmt.Errorf("allowed_egress_hosts accepts at most 8 hostnames")
	}
	for _, h := range p.AllowedEgressHosts {
		if h == "" || len(h) > 253 || net.ParseIP(h) != nil || !hostnamePattern.MatchString(h) {
			return fmt.Errorf("allowed_egress_hosts contains invalid hostname %q", h)
		}
	}
	return nil
}

// ValidateRepoPath validates a clean relative repository file path and blocks
// traversal, git internals, and CI workflow definitions when forbidWorkflows holds.
func ValidateRepoPath(raw string, forbidWorkflows bool) error {
	if raw == "" || len(raw) > 300 {
		return fmt.Errorf("repository path length must be 1..300")
	}
	if strings.ContainsAny(raw, "\\\x00\r\n") || strings.TrimSpace(raw) != raw {
		return fmt.Errorf("repository path %q contains invalid characters or padding", raw)
	}
	if strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, "/") {
		return fmt.Errorf("repository path %q must be relative without leading or trailing slash", raw)
	}
	cleaned := path.Clean(raw)
	if cleaned != raw || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return fmt.Errorf("repository path %q must be clean without traversal", raw)
	}
	lower := strings.ToLower(cleaned)
	if lower == ".git" || strings.HasPrefix(lower, ".git/") {
		return fmt.Errorf("repository path %q targets .git internals", raw)
	}
	if forbidWorkflows && (lower == ".github/workflows" || strings.HasPrefix(lower, ".github/workflows/") || lower == ".github/actions" || strings.HasPrefix(lower, ".github/actions/")) {
		return fmt.Errorf("repository path %q is blocked by forbid_workflow_edits", raw)
	}
	return nil
}

// NormalizeTargetPaths validates, deduplicates, and sorts optional target paths.
func NormalizeTargetPaths(paths []string) ([]string, error) {
	if len(paths) > MaxTargetPaths {
		return nil, fmt.Errorf("target_paths supports at most %d paths", MaxTargetPaths)
	}
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if err := ValidateRepoPath(p, true); err != nil {
			return nil, err
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// IsolationPolicy defines mandatory worker sandbox, credential, and resource bounds.
type IsolationPolicy struct {
	Backend             string `json:"backend"`
	WorkspaceMode       string `json:"workspace_mode"`
	CredentialMode      string `json:"credential_mode"`
	AutomergeForbidden  bool   `json:"automerge_forbidden"`
	HooksDisabled       bool   `json:"hooks_disabled"`
	ForbidWorkflowEdits bool   `json:"forbid_workflow_edits"`
	MaxMemoryMiB        int    `json:"max_memory_mib"`
	MaxPIDs             int    `json:"max_pids"`
	MaxDiskMiB          int    `json:"max_disk_mib"`
}

// DefaultIsolation returns standard isolation policy for propose or apply phases.
func DefaultIsolation(phase Phase) IsolationPolicy {
	credMode := "none"
	if phase == PhaseApply {
		credMode = "brokered-pr-write"
	}
	return IsolationPolicy{
		Backend:             "isolated",
		WorkspaceMode:       "ephemeral-0700",
		CredentialMode:      credMode,
		AutomergeForbidden:  true,
		HooksDisabled:       true,
		ForbidWorkflowEdits: true,
		MaxMemoryMiB:        2048,
		MaxPIDs:             256,
		MaxDiskMiB:          1024,
	}
}

// Validate checks phase-specific credential and safety invariants on isolation settings.
func (i IsolationPolicy) Validate(phase Phase) error {
	if i.Backend != "isolated" || i.WorkspaceMode != "ephemeral-0700" {
		return fmt.Errorf("isolated backend and ephemeral-0700 workspace_mode are required")
	}
	if !i.AutomergeForbidden || !i.HooksDisabled || !i.ForbidWorkflowEdits {
		return fmt.Errorf("automerge_forbidden, hooks_disabled, and forbid_workflow_edits are mandatory")
	}
	switch phase {
	case PhasePropose:
		if i.CredentialMode != "none" {
			return fmt.Errorf("propose phase forbids credentials (got %q)", i.CredentialMode)
		}
	case PhaseApply:
		if i.CredentialMode != "brokered-pr-write" {
			return fmt.Errorf("apply phase requires brokered-pr-write credential_mode (got %q)", i.CredentialMode)
		}
	default:
		return fmt.Errorf("unsupported agent phase %q", phase)
	}
	if i.MaxMemoryMiB < 256 || i.MaxMemoryMiB > 32768 || i.MaxPIDs < 16 || i.MaxPIDs > 4096 || i.MaxDiskMiB < 128 || i.MaxDiskMiB > 65536 {
		return fmt.Errorf("isolation resource limits are out of bounds")
	}
	return nil
}

// Lease captures active worker run ownership bounds.
type Lease struct {
	ID                       uuid.UUID `json:"id"`
	ExpiresAt                time.Time `json:"expires_at"`
	HeartbeatIntervalSeconds int       `json:"heartbeat_interval_seconds"`
}

func (l Lease) validate() error {
	if l.ID == uuid.Nil || l.ExpiresAt.IsZero() {
		return fmt.Errorf("lease id and expires_at are required")
	}
	if l.HeartbeatIntervalSeconds < 5 || l.HeartbeatIntervalSeconds > 60 {
		return fmt.Errorf("heartbeat_interval_seconds must be between 5 and 60")
	}
	return nil
}

// WorkEnvelope is the signed-digest work item claimed by an isolated agent worker.
type WorkEnvelope struct {
	Contract               string            `json:"contract"`
	AgentTaskID            uuid.UUID         `json:"agent_task_id"`
	AgentRunID             uuid.UUID         `json:"agent_run_id"`
	OrgID                  uuid.UUID         `json:"org_id"`
	ProjectID              uuid.UUID         `json:"project_id"`
	RemediationPlanID      *uuid.UUID        `json:"remediation_plan_id,omitempty"`
	SnapshotID             *uuid.UUID        `json:"snapshot_id,omitempty"`
	CommitSHA              string            `json:"commit_sha"`
	Provider               Provider          `json:"provider"`
	Phase                  Phase             `json:"phase"`
	IdempotencyKey         string            `json:"idempotency_key"`
	Title                  string            `json:"title"`
	Objective              string            `json:"objective"`
	TargetPaths            []string          `json:"target_paths,omitempty"`
	Policy                 Policy            `json:"policy"`
	Isolation              IsolationPolicy   `json:"isolation"`
	ApprovedProposalDigest string            `json:"approved_proposal_digest,omitempty"`
	ApprovedProposal       *ProposalArtifact `json:"approved_proposal,omitempty"`
	TimeoutSeconds         int               `json:"timeout_seconds"`
	Lease                  Lease             `json:"lease"`
	Attempt                int               `json:"attempt"`
	InputDigest            string            `json:"input_digest"`
}

// ComputeInputDigest computes a phase-independent SHA-256 over immutable inputs.
func (w WorkEnvelope) ComputeInputDigest() (string, error) {
	normTargets, err := NormalizeTargetPaths(w.TargetPaths)
	if err != nil {
		return "", err
	}
	if err := w.Policy.Validate(); err != nil {
		return "", err
	}
	canonical := struct {
		Contract          string     `json:"contract"`
		OrgID             uuid.UUID  `json:"org_id"`
		ProjectID         uuid.UUID  `json:"project_id"`
		RemediationPlanID *uuid.UUID `json:"remediation_plan_id,omitempty"`
		SnapshotID        *uuid.UUID `json:"snapshot_id,omitempty"`
		CommitSHA         string     `json:"commit_sha"`
		Provider          Provider   `json:"provider"`
		Title             string     `json:"title"`
		Objective         string     `json:"objective"`
		TargetPaths       []string   `json:"target_paths,omitempty"`
		Policy            Policy     `json:"policy"`
	}{
		Contract:          Version,
		OrgID:             w.OrgID,
		ProjectID:         w.ProjectID,
		RemediationPlanID: w.RemediationPlanID,
		SnapshotID:        w.SnapshotID,
		CommitSHA:         w.CommitSHA,
		Provider:          w.Provider,
		Title:             w.Title,
		Objective:         w.Objective,
		TargetPaths:       normTargets,
		Policy:            w.Policy,
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// SealInputDigest computes and assigns InputDigest on the envelope.
func (w *WorkEnvelope) SealInputDigest() error {
	digest, err := w.ComputeInputDigest()
	if err != nil {
		return err
	}
	w.InputDigest = digest
	return nil
}

// Validate checks full structural, phase, digest, and isolation integrity.
func (w WorkEnvelope) Validate() error {
	if w.Contract != Version {
		return fmt.Errorf("unsupported agent contract %q", w.Contract)
	}
	if w.AgentTaskID == uuid.Nil || w.AgentRunID == uuid.Nil || w.OrgID == uuid.Nil || w.ProjectID == uuid.Nil {
		return fmt.Errorf("agent_task_id, agent_run_id, org_id, and project_id are required")
	}
	if !gitSHAPattern.MatchString(w.CommitSHA) {
		return fmt.Errorf("commit_sha must be a 40-hex commit sha")
	}
	if _, err := NormalizeProvider(string(w.Provider)); err != nil || w.Provider == "" {
		return fmt.Errorf("invalid agent provider %q", w.Provider)
	}
	if err := ValidatePhase(w.Phase); err != nil {
		return err
	}
	if len(w.IdempotencyKey) < 8 || len(w.IdempotencyKey) > 128 || strings.ContainsAny(w.IdempotencyKey, " \t\r\n\x00") {
		return fmt.Errorf("idempotency_key is invalid")
	}
	if l := len(w.Title); l < 3 || l > 140 || strings.ContainsAny(w.Title, "\x00\r\n") {
		return fmt.Errorf("title length must be 3..140 single-line chars")
	}
	if l := len(w.Objective); l < 10 || l > 4000 || strings.ContainsRune(w.Objective, 0) {
		return fmt.Errorf("objective length must be 10..4000 chars")
	}
	if _, err := NormalizeTargetPaths(w.TargetPaths); err != nil {
		return err
	}
	if err := w.Policy.Validate(); err != nil {
		return err
	}
	if err := w.Isolation.Validate(w.Phase); err != nil {
		return err
	}
	switch w.Phase {
	case PhasePropose:
		if w.ApprovedProposalDigest != "" {
			return fmt.Errorf("propose phase must not carry approved_proposal_digest")
		}
	case PhaseApply:
		if !sha256Pattern.MatchString(w.ApprovedProposalDigest) {
			return fmt.Errorf("apply phase requires valid 64-hex approved_proposal_digest")
		}
	}
	if w.TimeoutSeconds < 30 || w.TimeoutSeconds > 7200 {
		return fmt.Errorf("timeout_seconds must be between 30 and 7200")
	}
	if err := w.Lease.validate(); err != nil {
		return err
	}
	if w.Attempt < 1 || w.Attempt > 10 {
		return fmt.Errorf("attempt out of range")
	}
	digest, err := w.ComputeInputDigest()
	if err != nil {
		return err
	}
	if w.InputDigest != digest {
		return fmt.Errorf("input_digest mismatch")
	}
	return nil
}

// ProposedChange describes one bounded patch file change proposed by an agent.
type ProposedChange struct {
	Path       string `json:"path"`
	ChangeType string `json:"change_type"`
	Summary    string `json:"summary"`
	Diff       string `json:"diff"`
}

func containsSecretMaterial(text string) bool {
	for _, prefix := range secretPrefixes {
		if strings.Contains(text, prefix) {
			return true
		}
	}
	return false
}

// ProposalArtifact captures the complete patch plan awaiting human operator approval.
type ProposalArtifact struct {
	Schema             string           `json:"schema"`
	Summary            string           `json:"summary"`
	Rationale          string           `json:"rationale"`
	Provider           Provider         `json:"provider"`
	Model              string           `json:"model,omitempty"`
	Changes            []ProposedChange `json:"changes"`
	ValidationCommands []string         `json:"validation_commands,omitempty"`
}

// Validate enforces file bounds, diff byte limits, target-path scoping, workflow
// protection, and secret rejection on an agent's proposal artifact.
func (p ProposalArtifact) Validate(policy Policy, targetPaths []string) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	if p.Schema != ProposalSchema {
		return fmt.Errorf("unsupported proposal schema %q", p.Schema)
	}
	if s := strings.TrimSpace(p.Summary); s == "" || len(s) > 600 || strings.ContainsRune(s, 0) {
		return fmt.Errorf("proposal summary must be 1..600 chars")
	}
	if r := strings.TrimSpace(p.Rationale); r == "" || len(r) > 2000 || strings.ContainsRune(r, 0) {
		return fmt.Errorf("proposal rationale must be 1..2000 chars")
	}
	if _, err := NormalizeProvider(string(p.Provider)); err != nil || p.Provider == "" {
		return fmt.Errorf("proposal provider %q is unsupported", p.Provider)
	}
	if len(p.Model) > 120 || strings.ContainsAny(p.Model, "\x00\r\n") {
		return fmt.Errorf("proposal model identifier is invalid")
	}
	if len(p.Changes) == 0 || len(p.Changes) > policy.MaxChangedFiles {
		return fmt.Errorf("proposal changes count %d outside 1..%d", len(p.Changes), policy.MaxChangedFiles)
	}
	allowedTargets := map[string]bool{}
	for _, tp := range targetPaths {
		allowedTargets[tp] = true
	}

	seenPaths := map[string]bool{}
	totalDiff := 0
	for _, ch := range p.Changes {
		if err := ValidateRepoPath(ch.Path, policy.ForbidWorkflowEdits); err != nil {
			return err
		}
		if seenPaths[ch.Path] {
			return fmt.Errorf("proposal duplicates path %q", ch.Path)
		}
		seenPaths[ch.Path] = true
		if len(allowedTargets) > 0 && !allowedTargets[ch.Path] {
			return fmt.Errorf("proposal path %q is outside task target_paths", ch.Path)
		}
		switch ch.ChangeType {
		case "modify", "create", "delete":
		default:
			return fmt.Errorf("unsupported change_type %q on %q", ch.ChangeType, ch.Path)
		}
		if sm := strings.TrimSpace(ch.Summary); sm == "" || len(sm) > 240 || strings.ContainsAny(sm, "\x00\r\n") {
			return fmt.Errorf("change summary invalid on %q", ch.Path)
		}
		if strings.TrimSpace(ch.Diff) == "" || strings.ContainsRune(ch.Diff, 0) {
			return fmt.Errorf("diff is required on %q", ch.Path)
		}
		if containsSecretMaterial(ch.Diff) || containsSecretMaterial(ch.Summary) {
			return fmt.Errorf("proposal diff or summary on %q appears to contain secret material", ch.Path)
		}
		totalDiff += len(ch.Diff)
		if totalDiff > policy.MaxDiffBytes {
			return fmt.Errorf("aggregate proposal diff bytes exceed limit %d", policy.MaxDiffBytes)
		}
	}
	if len(p.ValidationCommands) > 10 {
		return fmt.Errorf("validation_commands exceeds limit 10")
	}
	for _, cmd := range p.ValidationCommands {
		if strings.TrimSpace(cmd) == "" || len(cmd) > 200 || strings.ContainsAny(cmd, "\x00\r\n") {
			return fmt.Errorf("validation command entry is invalid")
		}
	}
	return nil
}

// CanonicalDigest computes the order-independent SHA-256 of the proposal artifact.
func (p ProposalArtifact) CanonicalDigest() (string, error) {
	changes := slices.Clone(p.Changes)
	slices.SortFunc(changes, func(a, b ProposedChange) int {
		for _, pair := range [][2]string{{a.Path, b.Path}, {a.ChangeType, b.ChangeType}, {a.Summary, b.Summary}} {
			if c := strings.Compare(pair[0], pair[1]); c != 0 {
				return c
			}
		}
		return 0
	})
	canonical := ProposalArtifact{
		Schema:             ProposalSchema,
		Summary:            p.Summary,
		Rationale:          p.Rationale,
		Provider:           p.Provider,
		Model:              p.Model,
		Changes:            changes,
		ValidationCommands: p.ValidationCommands,
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// PullRequestEvidence proves PR creation during an approved apply run.
type PullRequestEvidence struct {
	Number  int    `json:"number"`
	URL     string `json:"url"`
	Branch  string `json:"branch"`
	HeadSHA string `json:"head_sha"`
}

// Validate checks PR number, HTTPS URL, non-default branch, and commit SHA.
func (pr PullRequestEvidence) Validate() error {
	if pr.Number <= 0 {
		return fmt.Errorf("pull_request.number must be positive")
	}
	if !strings.HasPrefix(pr.URL, "https://") || len(pr.URL) > 1024 || strings.ContainsAny(pr.URL, "@ \t\r\n\x00") {
		return fmt.Errorf("pull_request.url must be an https URL without credentials")
	}
	b := strings.TrimSpace(pr.Branch)
	if b == "" || len(b) > 256 || strings.ContainsAny(b, " \t\r\n\x00") || strings.EqualFold(b, "main") || strings.EqualFold(b, "master") {
		return fmt.Errorf("pull_request.branch must be a valid non-default branch")
	}
	if !gitSHAPattern.MatchString(pr.HeadSHA) {
		return fmt.Errorf("pull_request.head_sha must be a 40-hex SHA")
	}
	return nil
}

// ResultEnvelope reports one isolated agent worker run's terminal evidence.
type ResultEnvelope struct {
	Contract           string               `json:"contract"`
	AgentTaskID        uuid.UUID            `json:"agent_task_id"`
	AgentRunID         uuid.UUID            `json:"agent_run_id"`
	OrgID              uuid.UUID            `json:"org_id"`
	Phase              Phase                `json:"phase"`
	InputDigest        string               `json:"input_digest"`
	Status             ResultStatus         `json:"status"`
	Provider           Provider             `json:"provider"`
	ProviderProvenance string               `json:"provider_provenance,omitempty"`
	StartedAt          time.Time            `json:"started_at"`
	FinishedAt         time.Time            `json:"finished_at"`
	ProposalDigest     string               `json:"proposal_digest,omitempty"`
	Proposal           *ProposalArtifact    `json:"proposal,omitempty"`
	PullRequest        *PullRequestEvidence `json:"pull_request,omitempty"`
	LogExcerpt         string               `json:"log_excerpt,omitempty"`
	Error              string               `json:"error,omitempty"`
	CancellationReason string               `json:"cancellation_reason,omitempty"`
}

// ValidateAgainst verifies full terminal contract compliance against the leased work.
func (r ResultEnvelope) ValidateAgainst(work WorkEnvelope) error {
	if r.Contract != Version {
		return fmt.Errorf("unsupported agent contract %q", r.Contract)
	}
	if r.AgentTaskID != work.AgentTaskID || r.AgentRunID != work.AgentRunID || r.OrgID != work.OrgID {
		return fmt.Errorf("result IDs do not match leased agent run")
	}
	if r.Phase != work.Phase {
		return fmt.Errorf("result phase %q does not match leased phase %q", r.Phase, work.Phase)
	}
	if r.InputDigest != work.InputDigest {
		return fmt.Errorf("result input_digest does not match leased work")
	}
	if r.Provider != work.Provider {
		return fmt.Errorf("result provider %q does not match leased provider %q", r.Provider, work.Provider)
	}
	if len(r.ProviderProvenance) > 512 || strings.ContainsRune(r.ProviderProvenance, 0) {
		return fmt.Errorf("provider_provenance invalid")
	}
	if r.StartedAt.IsZero() || r.FinishedAt.IsZero() || r.FinishedAt.Before(r.StartedAt) {
		return fmt.Errorf("invalid start/finish timestamps")
	}
	if len(r.LogExcerpt) > MaxLogExcerptBytes || strings.ContainsRune(r.LogExcerpt, 0) {
		return fmt.Errorf("log_excerpt exceeds %d byte bound or contains null byte", MaxLogExcerptBytes)
	}
	if len(r.Error) > 1024 || strings.ContainsRune(r.Error, 0) {
		return fmt.Errorf("error text invalid")
	}
	switch r.Status {
	case ResultSucceeded:
		if !sha256Pattern.MatchString(r.ProposalDigest) {
			return fmt.Errorf("succeeded agent result requires 64-hex proposal_digest")
		}
		if r.Phase == PhasePropose {
			if r.PullRequest != nil {
				return fmt.Errorf("propose phase cannot carry pull_request evidence")
			}
			if r.Proposal == nil {
				return fmt.Errorf("succeeded propose result requires proposal artifact")
			}
			if r.Proposal.Provider != work.Provider {
				return fmt.Errorf("proposal provider %q does not match leased provider %q", r.Proposal.Provider, work.Provider)
			}
			if err := r.Proposal.Validate(work.Policy, work.TargetPaths); err != nil {
				return fmt.Errorf("invalid proposal: %w", err)
			}
			computed, err := r.Proposal.CanonicalDigest()
			if err != nil {
				return fmt.Errorf("digest proposal: %w", err)
			}
			if computed != r.ProposalDigest {
				return fmt.Errorf("proposal_digest %s does not match proposal content %s", r.ProposalDigest, computed)
			}
		} else {
			if r.ProposalDigest != work.ApprovedProposalDigest {
				return fmt.Errorf("apply proposal_digest does not match approved_proposal_digest")
			}
			if r.PullRequest == nil {
				return fmt.Errorf("succeeded apply result requires pull_request evidence")
			}
			if err := r.PullRequest.Validate(); err != nil {
				return err
			}
		}
	case ResultFailed:
		if strings.TrimSpace(r.Error) == "" {
			return fmt.Errorf("failed agent result requires non-empty error message")
		}
	case ResultCancelled:
		if strings.TrimSpace(r.CancellationReason) == "" || len(r.CancellationReason) > 512 {
			return fmt.Errorf("cancelled agent result requires bounded cancellation_reason")
		}
	default:
		return fmt.Errorf("unsupported agent result status %q", r.Status)
	}
	return nil
}
