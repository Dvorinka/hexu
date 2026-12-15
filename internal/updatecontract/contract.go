// Package updatecontract defines HEXU's versioned trust boundary (`hexu.update.v1`)
// between the control plane and isolated Renovate update workers per ADR 0002.
// It holds zero AGPL-3.0 code and executes no package managers or Renovate binaries.
package updatecontract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	// Version is the only update-worker contract version currently accepted.
	Version = "hexu.update.v1"
	// PlanArtifactSchema identifies dry-run update plan payloads.
	PlanArtifactSchema = "hexu.update.plan.v1"
	// EngineRenovate is the AGPL Renovate engine run only in the isolated worker.
	EngineRenovate = "renovate"
	// EngineLockfileRegen is the dependency-free MIT lockfile-regeneration engine.
	EngineLockfileRegen = "lockfile-regen"
	// MaxPlanDiffBytes caps unified diffs carried in plan reports (256 KiB).
	MaxPlanDiffBytes = 256 * 1024
	// MaxTargetPatches bounds explicit lockfile-regen patch sets.
	MaxTargetPatches = 512
)

// Phase separates credential-free dry-run resolution from approval-gated PR apply.
type Phase string

const (
	PhasePlan  Phase = "plan"
	PhaseApply Phase = "apply"
)

// Status tracks the end-to-end lifecycle of an update request.
type Status string

const (
	StatusQueued    Status = "queued"
	StatusRunning   Status = "running"
	StatusProposed  Status = "proposed"
	StatusApproved  Status = "approved"
	StatusRejected  Status = "rejected"
	StatusPROpened  Status = "pr_opened"
	StatusFailed    Status = "failed"
	StatusCancelled Status = "cancelled"
)

// ResultStatus captures terminal attempt outcome from a worker.
type ResultStatus string

const (
	ResultSucceeded ResultStatus = "succeeded"
	ResultFailed    ResultStatus = "failed"
	ResultCancelled ResultStatus = "cancelled"
)

var (
	sha256Pattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	gitSHAPattern    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	errorCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)
	hostnamePattern  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// IsolationPolicy enforces mandatory ADR 0002 execution bounds.
// AutomergeForbidden and HooksDisabled are strictly required true.
type IsolationPolicy struct {
	DisposableWorkspace    bool     `json:"disposable_workspace"`
	NetworkPolicy          string   `json:"network_policy"`
	CredentialMode         string   `json:"credential_mode"`
	AllowedEgress          []string `json:"allowed_egress,omitempty"`
	ReadOnlyRootFilesystem bool     `json:"read_only_root_filesystem"`
	NoNewPrivileges        bool     `json:"no_new_privileges"`
	AutomergeForbidden     bool     `json:"automerge_forbidden"`
	HooksDisabled          bool     `json:"hooks_disabled"`
	MaxMemoryMiB           int      `json:"max_memory_mib"`
	MaxPIDs                int      `json:"max_pids"`
	MaxCPUMillicores       int      `json:"max_cpu_millicores"`
	MaxDiskMiB             int      `json:"max_disk_mib"`
}

// Validate proves the isolation policy conforms to phase-specific least privilege.
func (p IsolationPolicy) Validate(phase Phase) error {
	if !p.DisposableWorkspace || !p.ReadOnlyRootFilesystem || !p.NoNewPrivileges {
		return fmt.Errorf("disposable_workspace, read_only_root_filesystem, and no_new_privileges are mandatory")
	}
	if !p.AutomergeForbidden || !p.HooksDisabled {
		return fmt.Errorf("automerge_forbidden and hooks_disabled are mandatory per ADR 0002")
	}
	switch p.NetworkPolicy {
	case "none", "artifact-only":
		if len(p.AllowedEgress) != 0 {
			return fmt.Errorf("allowed_egress is valid only for controlled-egress network policy")
		}
	case "controlled-egress":
		if len(p.AllowedEgress) == 0 || len(p.AllowedEgress) > 16 {
			return fmt.Errorf("controlled-egress requires 1-16 allowed egress hostnames")
		}
		for _, host := range p.AllowedEgress {
			if !hostnamePattern.MatchString(host) {
				return fmt.Errorf("allowed egress host %q is not a bare lowercase hostname", host)
			}
		}
	default:
		return fmt.Errorf("unsupported network policy %q", p.NetworkPolicy)
	}
	switch p.CredentialMode {
	case "none", "brokered-read-only":
	case "brokered-pr-write":
		if phase == PhasePlan {
			return fmt.Errorf("plan phase forbids write credentials")
		}
	default:
		return fmt.Errorf("unsupported credential mode %q", p.CredentialMode)
	}
	if p.MaxMemoryMiB < 128 || p.MaxMemoryMiB > 32768 || p.MaxPIDs < 16 || p.MaxPIDs > 4096 {
		return fmt.Errorf("memory or pid limits are outside contract bounds")
	}
	if p.MaxCPUMillicores < 100 || p.MaxCPUMillicores > 64000 {
		return fmt.Errorf("max_cpu_millicores must be between 100 and 64000")
	}
	if p.MaxDiskMiB < 64 || p.MaxDiskMiB > 65536 {
		return fmt.Errorf("max_disk_mib must be between 64 and 65536")
	}
	return nil
}

// EngineSpec identifies the external update engine and sanitized policy hash.
type EngineSpec struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	PolicySHA256 string `json:"policy_sha256"`
}

// TargetPatch is one explicit dependency bump for the lockfile-regen engine.
type TargetPatch struct {
	Ecosystem     string `json:"ecosystem"`
	PackageName   string `json:"package_name"`
	TargetVersion string `json:"target_version"`
	SourcePath    string `json:"source_path"`
}

func (p TargetPatch) validate() error {
	for _, field := range []string{p.Ecosystem, p.PackageName, p.TargetVersion, p.SourcePath} {
		if strings.TrimSpace(field) == "" || len(field) > 512 || strings.ContainsAny(field, "\x00\r\n") {
			return fmt.Errorf("target patch contains empty or invalid fields")
		}
	}
	if strings.Contains(p.SourcePath, "\\") || strings.HasPrefix(strings.TrimSpace(p.SourcePath), "/") {
		return fmt.Errorf("target patch source_path must be repository-relative")
	}
	for _, seg := range strings.Split(p.SourcePath, "/") {
		if seg == ".." {
			return fmt.Errorf("target patch source_path escapes repository root")
		}
	}
	return nil
}

// NormalizeTargetPatches validates, deduplicates, and sorts target patches.
func NormalizeTargetPatches(patches []TargetPatch) ([]TargetPatch, error) {
	if len(patches) == 0 {
		return nil, nil
	}
	if len(patches) > MaxTargetPatches {
		return nil, fmt.Errorf("target_patches cannot exceed %d entries", MaxTargetPatches)
	}
	seen := make(map[TargetPatch]bool, len(patches))
	out := make([]TargetPatch, 0, len(patches))
	for _, p := range patches {
		p.Ecosystem = strings.ToLower(strings.TrimSpace(p.Ecosystem))
		p.PackageName = strings.TrimSpace(p.PackageName)
		p.TargetVersion = strings.TrimSpace(p.TargetVersion)
		p.SourcePath = path.Clean(strings.TrimPrefix(strings.TrimSpace(p.SourcePath), "./"))
		if err := p.validate(); err != nil {
			return nil, err
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		for _, pair := range [][2]string{{a.SourcePath, b.SourcePath}, {a.Ecosystem, b.Ecosystem}, {a.PackageName, b.PackageName}, {a.TargetVersion, b.TargetVersion}} {
			if c := strings.Compare(pair[0], pair[1]); c != 0 {
				return c < 0
			}
		}
		return false
	})
	return out, nil
}

// TruncatePlanDiff caps a unified diff at MaxPlanDiffBytes on a UTF-8 boundary.
func TruncatePlanDiff(diff string) string {
	if len(diff) <= MaxPlanDiffBytes {
		return diff
	}
	cut := diff[:MaxPlanDiffBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

func (e EngineSpec) validate() error {
	if e.Name != EngineRenovate && e.Name != EngineLockfileRegen {
		return fmt.Errorf("unsupported update engine %q (expected %s or %s)", e.Name, EngineRenovate, EngineLockfileRegen)
	}
	if strings.TrimSpace(e.Version) == "" || len(e.Version) > 64 || strings.ContainsAny(e.Version, "\x00\r\n") {
		return fmt.Errorf("engine version is required")
	}
	if !sha256Pattern.MatchString(e.PolicySHA256) {
		return fmt.Errorf("engine policy_sha256 must be a 64-hex digest")
	}
	return nil
}

// GroupingPolicy is control-plane grouping intent leased to the isolated worker.
// Workers must not broaden or weaken it locally; grouping evidence returns in candidates.
type GroupingPolicy string

const (
	GroupingNone      GroupingPolicy = "none"
	GroupingEcosystem GroupingPolicy = "ecosystem"
	GroupingAll       GroupingPolicy = "all"
)

// NormalizeGroupingPolicy applies the backward-compatible empty-is-none default.
func NormalizeGroupingPolicy(value string) (GroupingPolicy, error) {
	switch GroupingPolicy(strings.TrimSpace(value)) {
	case "", GroupingNone:
		return GroupingNone, nil
	case GroupingEcosystem:
		return GroupingEcosystem, nil
	case GroupingAll:
		return GroupingAll, nil
	default:
		return "", fmt.Errorf("unsupported update grouping policy %q", value)
	}
}

// PlanCandidate represents one deterministic dependency update proposed during dry-run plan.
type PlanCandidate struct {
	PackageName string `json:"package_name"`
	Ecosystem   string `json:"ecosystem"`
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
	UpdateType  string `json:"update_type"`
	Branch      string `json:"branch"`
	SourcePath  string `json:"source_path"`
	RiskNotes   string `json:"risk_notes,omitempty"`
	GroupName   string `json:"group_name,omitempty"`
}

var validUpdateTypes = map[string]bool{
	"patch": true, "minor": true, "major": true, "digest": true, "pin": true, "unknown": true,
}

func (c PlanCandidate) validate() error {
	for _, field := range []string{c.PackageName, c.Ecosystem, c.FromVersion, c.ToVersion, c.Branch, c.SourcePath} {
		if strings.TrimSpace(field) == "" || len(field) > 512 || strings.ContainsAny(field, "\x00\r\n") {
			return fmt.Errorf("plan candidate contains empty or invalid identity fields")
		}
	}
	if !validUpdateTypes[c.UpdateType] {
		return fmt.Errorf("unsupported candidate update_type %q", c.UpdateType)
	}
	if len(c.RiskNotes) > 2000 || strings.ContainsRune(c.RiskNotes, 0) {
		return fmt.Errorf("plan candidate risk_notes invalid")
	}
	if len(c.GroupName) > 256 || strings.ContainsAny(c.GroupName, "\x00\r\n") {
		return fmt.Errorf("plan candidate group_name invalid")
	}
	return nil
}

// PlanArtifact captures dry-run candidate output for operator approval.
type PlanArtifact struct {
	Schema     string          `json:"schema"`
	Candidates []PlanCandidate `json:"candidates"`
	Warnings   []string        `json:"warnings,omitempty"`
	PlanDiff   string          `json:"plan_diff,omitempty"`
}

// Validate checks schema and candidate fields fail-closed.
func (p PlanArtifact) Validate() error {
	if p.Schema != PlanArtifactSchema {
		return fmt.Errorf("unsupported plan schema %q", p.Schema)
	}
	if p.Candidates == nil {
		return fmt.Errorf("plan candidates array is required")
	}
	if len(p.Candidates) > 2000 {
		return fmt.Errorf("plan candidates exceed 2000 bound")
	}
	for _, c := range p.Candidates {
		if err := c.validate(); err != nil {
			return err
		}
	}
	if len(p.Warnings) > 64 {
		return fmt.Errorf("plan warnings exceed 64 bound")
	}
	for _, w := range p.Warnings {
		if strings.TrimSpace(w) == "" || len(w) > 512 || strings.ContainsRune(w, 0) {
			return fmt.Errorf("plan warning invalid")
		}
	}
	if len(p.PlanDiff) > MaxPlanDiffBytes || strings.ContainsRune(p.PlanDiff, 0) {
		return fmt.Errorf("plan_diff exceeds %d byte bound", MaxPlanDiffBytes)
	}
	return nil
}

// ComputePlanDigest computes an order-independent SHA-256 digest of the plan.
func (p PlanArtifact) ComputePlanDigest() (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	candidates := slices.Clone(p.Candidates)
	slices.SortFunc(candidates, func(a, b PlanCandidate) int {
		for _, pair := range [][2]string{
			{a.SourcePath, b.SourcePath},
			{a.Ecosystem, b.Ecosystem},
			{a.PackageName, b.PackageName},
			{a.FromVersion, b.FromVersion},
			{a.ToVersion, b.ToVersion},
			{a.Branch, b.Branch},
			{a.GroupName, b.GroupName},
		} {
			if c := strings.Compare(pair[0], pair[1]); c != 0 {
				return c
			}
		}
		return 0
	})
	warnings := slices.Clone(p.Warnings)
	sort.Strings(warnings)
	canonical := PlanArtifact{
		Schema:     PlanArtifactSchema,
		Candidates: candidates,
		Warnings:   warnings,
		PlanDiff:   p.PlanDiff,
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// PullRequestEvidence records immutable PR proof from apply phase completion.
type PullRequestEvidence struct {
	Number  int    `json:"number"`
	URL     string `json:"url"`
	HeadSHA string `json:"head_sha"`
	Branch  string `json:"branch"`
}

// Validate ensures PR metadata is syntactically valid.
func (pr PullRequestEvidence) Validate() error {
	if pr.Number <= 0 {
		return fmt.Errorf("pull_request number must be positive")
	}
	if (!strings.HasPrefix(pr.URL, "https://") && !strings.HasPrefix(pr.URL, "http://")) || len(pr.URL) > 1024 || strings.ContainsAny(pr.URL, " \t\r\n\x00") {
		return fmt.Errorf("pull_request url is invalid")
	}
	if !gitSHAPattern.MatchString(pr.HeadSHA) {
		return fmt.Errorf("pull_request head_sha must be a 40-hex commit sha")
	}
	if strings.TrimSpace(pr.Branch) == "" || len(pr.Branch) > 256 || strings.ContainsAny(pr.Branch, "\x00\r\n") {
		return fmt.Errorf("pull_request branch is invalid")
	}
	return nil
}

// Lease specifies worker execution lease timing.
type Lease struct {
	ID                       uuid.UUID `json:"id"`
	ExpiresAt                time.Time `json:"expires_at"`
	HeartbeatIntervalSeconds int       `json:"heartbeat_interval_seconds"`
}

func (l Lease) validate() error {
	if l.ID == uuid.Nil || l.ExpiresAt.IsZero() {
		return fmt.Errorf("lease id and expiry are required")
	}
	if l.HeartbeatIntervalSeconds < 5 || l.HeartbeatIntervalSeconds > 60 {
		return fmt.Errorf("heartbeat interval must be between 5 and 60 seconds")
	}
	return nil
}

// WorkEnvelope is leased to an external update worker for plan or approved apply.
type WorkEnvelope struct {
	Contract           string          `json:"contract"`
	UpdateRequestID    uuid.UUID       `json:"update_request_id"`
	UpdateRunID        uuid.UUID       `json:"update_run_id"`
	OrgID              uuid.UUID       `json:"org_id"`
	ProjectID          uuid.UUID       `json:"project_id"`
	Phase              Phase           `json:"phase"`
	IdempotencyKey     string          `json:"idempotency_key"`
	SnapshotID         *uuid.UUID      `json:"snapshot_id,omitempty"`
	CommitSHA          string          `json:"commit_sha"`
	Engine             EngineSpec      `json:"engine"`
	ApprovedPlanDigest string          `json:"approved_plan_digest,omitempty"`
	Isolation          IsolationPolicy `json:"isolation"`
	TimeoutSeconds     int             `json:"timeout_seconds"`
	Lease              Lease           `json:"lease"`
	Attempt            int             `json:"attempt"`
	InputDigest        string          `json:"input_digest"`
	Policy             json.RawMessage `json:"policy,omitempty"`
	Grouping           GroupingPolicy  `json:"grouping,omitempty"`
	TargetPaths        []string        `json:"target_paths,omitempty"`
	TargetPatches      []TargetPatch   `json:"target_patches,omitempty"`
}

// Validate checks complete envelope integrity including phase-specific plan digests.
func (w WorkEnvelope) Validate() error {
	if w.Contract != Version {
		return fmt.Errorf("unsupported update contract %q", w.Contract)
	}
	if w.UpdateRequestID == uuid.Nil || w.UpdateRunID == uuid.Nil || w.OrgID == uuid.Nil || w.ProjectID == uuid.Nil {
		return fmt.Errorf("update request, run, org, and project ids are required")
	}
	if w.Phase != PhasePlan && w.Phase != PhaseApply {
		return fmt.Errorf("unsupported update phase %q", w.Phase)
	}
	if len(w.IdempotencyKey) < 8 || len(w.IdempotencyKey) > 128 || strings.ContainsAny(w.IdempotencyKey, " \t\r\n\x00") {
		return fmt.Errorf("idempotency key invalid")
	}
	if !gitSHAPattern.MatchString(w.CommitSHA) {
		return fmt.Errorf("commit_sha must be a 40-hex commit sha")
	}
	if err := w.Engine.validate(); err != nil {
		return err
	}
	switch w.Phase {
	case PhasePlan:
		if w.ApprovedPlanDigest != "" {
			return fmt.Errorf("plan envelope must not set approved_plan_digest")
		}
	case PhaseApply:
		if !sha256Pattern.MatchString(w.ApprovedPlanDigest) {
			return fmt.Errorf("apply phase requires valid 64-hex approved_plan_digest")
		}
	}
	if err := w.Isolation.Validate(w.Phase); err != nil {
		return err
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
	if _, err := NormalizeGroupingPolicy(string(w.Grouping)); err != nil {
		return err
	}
	if _, err := NormalizeTargetPaths(w.TargetPaths); err != nil {
		return err
	}
	patches, err := NormalizeTargetPatches(w.TargetPatches)
	if err != nil {
		return err
	}
	if w.Engine.Name == EngineLockfileRegen && len(patches) == 0 {
		return fmt.Errorf("lockfile-regen engine requires at least one target patch")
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

// SealInputDigest computes and sets InputDigest on the envelope.
func (w *WorkEnvelope) SealInputDigest() error {
	digest, err := w.ComputeInputDigest()
	if err != nil {
		return err
	}
	w.InputDigest = digest
	return nil
}

// ComputeInputDigest hashes phase-independent input target and engine policy.
func (w WorkEnvelope) ComputeInputDigest() (string, error) {
	grouping, err := NormalizeGroupingPolicy(string(w.Grouping))
	if err != nil {
		return "", err
	}
	canonicalGrouping := ""
	if grouping != GroupingNone {
		canonicalGrouping = string(grouping)
	}
	egress := slices.Clone(w.Isolation.AllowedEgress)
	sort.Strings(egress)
	targets, err := NormalizeTargetPaths(w.TargetPaths)
	if err != nil {
		return "", err
	}
	patches, err := NormalizeTargetPatches(w.TargetPatches)
	if err != nil {
		return "", err
	}
	canonical := struct {
		Contract      string        `json:"contract"`
		OrgID         uuid.UUID     `json:"org_id"`
		ProjectID     uuid.UUID     `json:"project_id"`
		SnapshotID    *uuid.UUID    `json:"snapshot_id,omitempty"`
		CommitSHA     string        `json:"commit_sha"`
		Engine        EngineSpec    `json:"engine"`
		NetworkPolicy string        `json:"network_policy"`
		AllowedEgress []string      `json:"allowed_egress,omitempty"`
		Grouping      string        `json:"grouping,omitempty"`
		TargetPaths   []string      `json:"target_paths,omitempty"`
		TargetPatches []TargetPatch `json:"target_patches,omitempty"`
	}{
		Contract:      Version,
		OrgID:         w.OrgID,
		ProjectID:     w.ProjectID,
		SnapshotID:    w.SnapshotID,
		CommitSHA:     w.CommitSHA,
		Engine:        w.Engine,
		NetworkPolicy: w.Isolation.NetworkPolicy,
		AllowedEgress: egress,
		Grouping:      canonicalGrouping,
		TargetPaths:   targets,
		TargetPatches: patches,
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// ValidatePlanGrouping verifies that returned plan candidate group names conform
// to the requested grouping policy without allowing workers to weaken grouping.
func ValidatePlanGrouping(policy GroupingPolicy, plan PlanArtifact) error {
	normalized, err := NormalizeGroupingPolicy(string(policy))
	if err != nil {
		return err
	}
	if len(plan.Candidates) == 0 || normalized == GroupingNone {
		return nil
	}
	switch normalized {
	case GroupingEcosystem:
		groupEcosystems := make(map[string]string)
		for _, c := range plan.Candidates {
			group := strings.TrimSpace(c.GroupName)
			if group == "" {
				return fmt.Errorf("ecosystem grouping requires group_name on candidate %q", c.PackageName)
			}
			eco := strings.ToLower(strings.TrimSpace(c.Ecosystem))
			if prev, exists := groupEcosystems[group]; exists && prev != eco {
				return fmt.Errorf("ecosystem grouping group_name %q mixes ecosystems %q and %q", group, prev, eco)
			}
			groupEcosystems[group] = eco
		}
	case GroupingAll:
		sharedGroup := ""
		for _, c := range plan.Candidates {
			group := strings.TrimSpace(c.GroupName)
			if group == "" {
				return fmt.Errorf("all grouping requires group_name on candidate %q", c.PackageName)
			}
			if sharedGroup == "" {
				sharedGroup = group
			} else if group != sharedGroup {
				return fmt.Errorf("all grouping requires one shared group_name across candidates (%q vs %q)", sharedGroup, group)
			}
		}
	}
	return nil
}

// NormalizeTargetPaths validates, cleans, deduplicates, and sorts monorepo workspace target paths.
func NormalizeTargetPaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	if len(paths) > 64 {
		return nil, fmt.Errorf("target_paths cannot exceed 64 workspace directories")
	}
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		if strings.ContainsAny(raw, "\x00\r\n\\") {
			return nil, fmt.Errorf("target path %q contains forbidden characters", raw)
		}
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "/") {
			return nil, fmt.Errorf("target path %q must be repository-relative", raw)
		}
		trimmed = strings.Trim(trimmed, "/")
		for _, seg := range strings.Split(trimmed, "/") {
			if seg == ".." {
				return nil, fmt.Errorf("target path %q escapes repository root", raw)
			}
		}
		var cleaned string
		if trimmed == "" || trimmed == "." {
			cleaned = "."
		} else {
			cleaned = path.Clean(trimmed)
		}
		if cleaned == ".." || strings.HasPrefix(cleaned, "../") || len(cleaned) > 256 {
			return nil, fmt.Errorf("target path %q escapes repository root or exceeds 256 characters", raw)
		}
		if !seen[cleaned] {
			seen[cleaned] = true
			out = append(out, cleaned)
		}
	}
	sort.Strings(out)
	return out, nil
}

func stripRelDotSlash(p string) string {
	cleaned := strings.TrimSpace(p)
	for strings.HasPrefix(cleaned, "./") {
		cleaned = strings.TrimPrefix(cleaned, "./")
	}
	return strings.TrimPrefix(cleaned, "/")
}

// WorkspaceDirForPath derives the normalized monorepo workspace directory for a manifest file path.
func WorkspaceDirForPath(filePath string) string {
	cleaned := path.Clean(stripRelDotSlash(filePath))
	if cleaned == "" || cleaned == "." {
		return "."
	}
	dir := path.Dir(cleaned)
	if dir == "" || dir == "." {
		return "."
	}
	return dir
}

// MatchesTargetPaths reports whether filePath belongs to one of the scoped target workspace directories.
func MatchesTargetPaths(filePath string, targetPaths []string) bool {
	if len(targetPaths) == 0 {
		return true
	}
	cleaned := path.Clean(stripRelDotSlash(filePath))
	dir := WorkspaceDirForPath(cleaned)
	for _, target := range targetPaths {
		if target == "." {
			if dir == "." {
				return true
			}
			continue
		}
		if dir == target || strings.HasPrefix(cleaned, target+"/") {
			return true
		}
	}
	return false
}

// ValidatePlanTargetPaths ensures plan candidates stay confined inside the leased TargetPaths scope.
func ValidatePlanTargetPaths(targetPaths []string, plan PlanArtifact) error {
	normalized, err := NormalizeTargetPaths(targetPaths)
	if err != nil {
		return err
	}
	if len(normalized) == 0 || len(plan.Candidates) == 0 {
		return nil
	}
	for _, c := range plan.Candidates {
		if !MatchesTargetPaths(c.SourcePath, normalized) {
			return fmt.Errorf("candidate source_path %q is outside leased target_paths %v", c.SourcePath, normalized)
		}
	}
	return nil
}

// UpdateError describes structured terminal worker failure.
type UpdateError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

// ResultEnvelope is submitted by an update worker on completion of a run.
type ResultEnvelope struct {
	Contract           string               `json:"contract"`
	UpdateRequestID    uuid.UUID            `json:"update_request_id"`
	UpdateRunID        uuid.UUID            `json:"update_run_id"`
	OrgID              uuid.UUID            `json:"org_id"`
	Phase              Phase                `json:"phase"`
	InputDigest        string               `json:"input_digest"`
	Status             ResultStatus         `json:"status"`
	Engine             EngineSpec           `json:"engine"`
	StartedAt          time.Time            `json:"started_at"`
	FinishedAt         time.Time            `json:"finished_at"`
	PlanDigest         string               `json:"plan_digest,omitempty"`
	Plan               *PlanArtifact        `json:"plan,omitempty"`
	PlanDiff           string               `json:"plan_diff,omitempty"`
	PullRequest        *PullRequestEvidence `json:"pull_request,omitempty"`
	Errors             []UpdateError        `json:"errors,omitempty"`
	CancellationReason string               `json:"cancellation_reason,omitempty"`
}

// Validate verifies terminal result contract compliance fail-closed.
func (r ResultEnvelope) Validate() error {
	if r.Contract != Version {
		return fmt.Errorf("unsupported update contract %q", r.Contract)
	}
	if r.UpdateRequestID == uuid.Nil || r.UpdateRunID == uuid.Nil || r.OrgID == uuid.Nil {
		return fmt.Errorf("update request, run, and org ids are required")
	}
	if r.Phase != PhasePlan && r.Phase != PhaseApply {
		return fmt.Errorf("unsupported update phase %q", r.Phase)
	}
	if !sha256Pattern.MatchString(r.InputDigest) {
		return fmt.Errorf("input_digest must be a 64-hex digest")
	}
	if r.Status != ResultSucceeded && r.Status != ResultFailed && r.Status != ResultCancelled {
		return fmt.Errorf("unsupported terminal status %q", r.Status)
	}
	if err := r.Engine.validate(); err != nil {
		return err
	}
	if r.StartedAt.IsZero() || r.FinishedAt.IsZero() || r.FinishedAt.Before(r.StartedAt) {
		return fmt.Errorf("invalid start/finish timestamps")
	}
	for _, e := range r.Errors {
		if !errorCodePattern.MatchString(e.Code) || strings.TrimSpace(e.Message) == "" || len(e.Message) > 1024 || strings.ContainsRune(e.Message, 0) {
			return fmt.Errorf("invalid error payload")
		}
	}
	if len(r.PlanDiff) > MaxPlanDiffBytes || strings.ContainsRune(r.PlanDiff, 0) {
		return fmt.Errorf("plan_diff exceeds %d byte bound", MaxPlanDiffBytes)
	}
	switch r.Status {
	case ResultSucceeded:
		if !sha256Pattern.MatchString(r.PlanDigest) {
			return fmt.Errorf("succeeded update result requires 64-hex plan_digest")
		}
		if r.Phase == PhasePlan {
			if r.Plan == nil {
				return fmt.Errorf("succeeded plan result requires plan payload")
			}
			computed, err := r.Plan.ComputePlanDigest()
			if err != nil {
				return fmt.Errorf("invalid plan payload: %w", err)
			}
			if computed != r.PlanDigest {
				return fmt.Errorf("plan_digest %s does not match plan content %s", r.PlanDigest, computed)
			}
		} else {
			if r.PullRequest == nil {
				return fmt.Errorf("succeeded apply result requires pull_request evidence")
			}
			if err := r.PullRequest.Validate(); err != nil {
				return err
			}
		}
	case ResultFailed:
		if len(r.Errors) == 0 {
			return fmt.Errorf("failed update requires at least one error")
		}
	case ResultCancelled:
		if strings.TrimSpace(r.CancellationReason) == "" || len(r.CancellationReason) > 512 {
			return fmt.Errorf("cancelled update requires cancellation_reason")
		}
	}
	return nil
}

// DefaultIsolation returns standard baseline isolation settings for plan or apply.
func DefaultIsolation(phase Phase) IsolationPolicy {
	credMode := "none"
	allowedEgress := []string{"registry.npmjs.org", "proxy.golang.org", "pypi.org", "index.crates.io"}
	if phase == PhaseApply {
		credMode = "brokered-pr-write"
		allowedEgress = append(allowedEgress, "api.github.com", "github.com")
	}
	return IsolationPolicy{
		DisposableWorkspace:    true,
		NetworkPolicy:          "controlled-egress",
		CredentialMode:         credMode,
		AllowedEgress:          allowedEgress,
		ReadOnlyRootFilesystem: true,
		NoNewPrivileges:        true,
		AutomergeForbidden:     true,
		HooksDisabled:          true,
		MaxMemoryMiB:           1024,
		MaxPIDs:                64,
		MaxCPUMillicores:       1000,
		MaxDiskMiB:             512,
	}
}
