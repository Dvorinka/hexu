// Package scancontract defines the versioned trust boundary between HEXU's
// control plane and isolated scan workers. It contains no scanner execution.
package scancontract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Version is the only scan-worker contract version currently accepted.
const Version = "hexu.scan.v1"

type ScanType string

const (
	ScanDependencyVulnerabilities ScanType = "dependency-vulnerabilities"
	ScanContainerVulnerabilities  ScanType = "container-vulnerabilities"
	ScanFilesystemVulnerabilities ScanType = "filesystem-vulnerabilities"
	ScanSBOM                      ScanType = "sbom-analysis"
	ScanLicenseRisks              ScanType = "license-risks"
	ScanSecretDetection           ScanType = "secret-detection"
	ScanMisconfiguration          ScanType = "misconfiguration-detection"
	ScanRepositoryPosture         ScanType = "repository-security-posture"
	ScanPackageSupplyChain        ScanType = "package-supply-chain-risks"
	ScanMaliciousPackage          ScanType = "malicious-package-intelligence"
)

// ValidScanType reports whether a scan type is part of hexu.scan.v1.
func ValidScanType(scanType ScanType) bool { return scanTypes[scanType] }

var scanTypes = map[ScanType]bool{
	ScanDependencyVulnerabilities: true,
	ScanContainerVulnerabilities:  true,
	ScanFilesystemVulnerabilities: true,
	ScanSBOM:                      true,
	ScanLicenseRisks:              true,
	ScanSecretDetection:           true,
	ScanMisconfiguration:          true,
	ScanRepositoryPosture:         true,
	ScanPackageSupplyChain:        true,
	ScanMaliciousPackage:          true,
}

type TargetKind string

const (
	TargetRepositorySnapshot TargetKind = "repository-snapshot"
	TargetRepositoryBlob     TargetKind = "repository-blob"
	TargetSBOM               TargetKind = "sbom-artifact"
	TargetContainerImage     TargetKind = "container-image"
	TargetFilesystemArchive  TargetKind = "filesystem-archive"
)

type ArtifactKind string

const (
	ArtifactInput            ArtifactKind = "input"
	ArtifactInputSBOM        ArtifactKind = "input-sbom"
	ArtifactRawOutput        ArtifactKind = "raw-output"
	ArtifactNormalizedOutput ArtifactKind = "normalized-output"
	ArtifactLog              ArtifactKind = "execution-log"
	ArtifactErrorOutput      ArtifactKind = "error-output"
)

var artifactKinds = map[ArtifactKind]bool{
	ArtifactInput: true, ArtifactInputSBOM: true, ArtifactRawOutput: true, ArtifactNormalizedOutput: true,
	ArtifactLog: true, ArtifactErrorOutput: true,
}

var (
	sha256Pattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	gitSHAPattern    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	namePattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9.+_-]{1,63}$`)
	keyPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{1,511}$`)
	errorCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)
	hostnamePattern  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// ArtifactRef is a content-addressed reference to immutable bytes. It never
// carries inline content, signed URLs, usernames, passwords, or tokens.
type ArtifactRef struct {
	Kind      ArtifactKind `json:"kind"`
	Storage   string       `json:"storage"`
	Key       string       `json:"key"`
	SHA256    string       `json:"sha256"`
	SizeBytes int64        `json:"size_bytes"`
	MediaType string       `json:"media_type"`
	Schema    string       `json:"schema,omitempty"`
}

// ValidateArtifactRef validates one artifact reference against the contract.
func ValidateArtifactRef(a ArtifactRef, field string) error {
	if !artifactKinds[a.Kind] {
		return fmt.Errorf("%s has unsupported artifact kind %q", field, a.Kind)
	}
	if a.Storage != "control-plane" && a.Storage != "object-store" {
		return fmt.Errorf("%s has unsupported artifact storage %q", field, a.Storage)
	}
	if err := validateArtifactKey(a.Key); err != nil {
		return fmt.Errorf("%s key: %w", field, err)
	}
	if !sha256Pattern.MatchString(a.SHA256) {
		return fmt.Errorf("%s sha256 must be 64 lowercase hex characters", field)
	}
	if a.SizeBytes < 0 || a.SizeBytes > 512*1024*1024 {
		return fmt.Errorf("%s size_bytes must be between 0 and 512 MiB", field)
	}
	if strings.TrimSpace(a.MediaType) == "" || len(a.MediaType) > 128 || strings.ContainsAny(a.MediaType, "\x00\r\n") {
		return fmt.Errorf("%s media_type is invalid", field)
	}
	if len(a.Schema) > 128 || strings.ContainsAny(a.Schema, "\x00\r\n") {
		return fmt.Errorf("%s schema is invalid", field)
	}
	return nil
}

func (a ArtifactRef) validate(field string) error {
	return ValidateArtifactRef(a, field)
}

func validateArtifactKey(key string) error {
	if strings.HasPrefix(key, "/") || strings.Contains(key, "\\") || strings.Contains(key, "\x00") {
		return fmt.Errorf("must be a relative storage key")
	}
	for _, part := range strings.Split(key, "/") {
		if part == "." || part == ".." || part == "" {
			return fmt.Errorf("must not contain empty or traversal segments")
		}
	}
	if !keyPattern.MatchString(key) {
		return fmt.Errorf("must be 2-512 lowercase key characters")
	}
	return nil
}

// ScanTarget identifies immutable scan input. Branch names, mutable tags,
// repository URLs, and credentials are deliberately absent.
type ScanTarget struct {
	Kind       TargetKind `json:"kind"`
	SnapshotID *uuid.UUID `json:"snapshot_id,omitempty"`
	Reference  string     `json:"reference"`
	// ImageName is the normalized registry/repository for container-image
	// targets (no scheme, no tag, no digest), e.g. "ghcr.io/library/nginx"
	// or "registry.example.com:5000/team/app". It is included in
	// ComputeInputDigest via the canonical target JSON. Empty means the
	// worker consumes an uploaded OCI tarball ArtifactInput instead of a
	// digest-pinned remote pull.
	ImageName string `json:"image_name,omitempty"`
}

func (t ScanTarget) validate() error {
	if t.ImageName != "" && t.Kind != TargetContainerImage {
		return fmt.Errorf("image_name is valid only for container-image targets")
	}
	switch t.Kind {
	case TargetRepositorySnapshot:
		if t.SnapshotID == nil || *t.SnapshotID == uuid.Nil {
			return fmt.Errorf("repository snapshot target requires snapshot_id")
		}
		if !gitSHAPattern.MatchString(t.Reference) {
			return fmt.Errorf("repository snapshot reference must be the commit git sha")
		}
	case TargetRepositoryBlob:
		if !gitSHAPattern.MatchString(t.Reference) {
			return fmt.Errorf("repository blob reference must be the git blob sha")
		}
	case TargetSBOM, TargetFilesystemArchive:
		if !sha256Pattern.MatchString(t.Reference) {
			return fmt.Errorf("%s reference must be a lowercase sha256 digest", t.Kind)
		}
	case TargetContainerImage:
		if !strings.HasPrefix(t.Reference, "sha256:") || !sha256Pattern.MatchString(strings.TrimPrefix(t.Reference, "sha256:")) {
			return fmt.Errorf("container image reference must be a sha256 content digest")
		}
		if err := validateImageName(t.ImageName); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported scan target kind %q", t.Kind)
	}
	return nil
}

var (
	imageHostPortPattern = regexp.MustCompile(`^[0-9]{1,5}$`)
	imageRepoSegment     = regexp.MustCompile(`^[a-z0-9]+([._-]+[a-z0-9]+)*$`)
)

// validateImageName validates the optional normalized registry/repository
// name for a container-image target. Empty is valid (offline tarball mode).
// A host port before the first slash ("registry:5000/repo") is allowed; a
// tag colon after the last slash is not - the digest lives in Reference.
func validateImageName(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 512 {
		return fmt.Errorf("container image_name exceeds 512 characters")
	}
	if strings.Contains(name, "://") {
		return fmt.Errorf("container image_name must not contain a scheme")
	}
	if strings.ContainsAny(name, " \t\r\n\x00@") {
		return fmt.Errorf("container image_name must not contain whitespace, NUL, or '@' (digest belongs in reference)")
	}
	slash := strings.IndexByte(name, '/')
	if slash <= 0 || slash == len(name)-1 {
		return fmt.Errorf("container image_name must be <registry-host>/<repository>")
	}
	// Tag colon after the last slash is rejected outright.
	if strings.Contains(name[strings.LastIndexByte(name, '/'):], ":") {
		return fmt.Errorf("container image_name must not contain a tag; reference must be the sha256 digest")
	}
	hostport := name[:slash]
	host := hostport
	if idx := strings.LastIndexByte(hostport, ':'); idx >= 0 {
		host = hostport[:idx]
		port := hostport[idx+1:]
		if !imageHostPortPattern.MatchString(port) {
			return fmt.Errorf("container image_name registry port is invalid")
		}
		portNum := 0
		for _, ch := range port {
			portNum = portNum*10 + int(ch-'0')
		}
		if portNum < 1 || portNum > 65535 {
			return fmt.Errorf("container image_name registry port is invalid")
		}
		if strings.Contains(host, ":") {
			return fmt.Errorf("container image_name registry host is invalid")
		}
	}
	if !hostnamePattern.MatchString(host) {
		return fmt.Errorf("container image_name registry host %q is not a valid lowercase hostname", host)
	}
	repo := name[slash+1:]
	if strings.Contains(repo, ":") {
		return fmt.Errorf("container image_name must not contain a tag; reference must be the sha256 digest")
	}
	for _, segment := range strings.Split(repo, "/") {
		if segment == "" || segment == "." || segment == ".." || !imageRepoSegment.MatchString(segment) {
			return fmt.Errorf("container image_name repository segment %q is invalid", segment)
		}
	}
	return nil
}

// ImageHost returns the bare registry hostname (without port) of a validated
// ImageName, for use in Isolation.AllowedEgress. Empty when ImageName is empty.
func (t ScanTarget) ImageHost() string {
	if t.ImageName == "" {
		return ""
	}
	slash := strings.IndexByte(t.ImageName, '/')
	if slash < 0 {
		return ""
	}
	hostport := t.ImageName[:slash]
	if idx := strings.LastIndexByte(hostport, ':'); idx >= 0 {
		return hostport[:idx]
	}
	return hostport
}

type EngineSpec struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	ConfigSHA256 string `json:"config_sha256"`
}

func (e EngineSpec) validate(field string) error {
	if !namePattern.MatchString(e.Name) {
		return fmt.Errorf("%s name must be a lowercase engine identifier", field)
	}
	if strings.TrimSpace(e.Version) == "" || len(e.Version) > 96 || strings.ContainsAny(e.Version, "\x00\r\n") {
		return fmt.Errorf("%s version is required", field)
	}
	if !sha256Pattern.MatchString(e.ConfigSHA256) {
		return fmt.Errorf("%s config_sha256 must be a lowercase sha256 digest", field)
	}
	return nil
}

// Record-only execution labels. validate rejects them, so a scan request can
// never select them; they describe scans HEXU did not run in an isolated
// worker: control-plane quick scans and client-attested CI uploads.
const (
	NetworkControlPlaneInProcess = "control-plane-in-process"
	NetworkClientAttested        = "client-attested"
	CredentialControlPlane       = "control-plane"
	CredentialClientAttested     = "client-attested"
)

// IsolationPolicy is mandatory. The control plane must not offer a mode that
// executes scanner input in-process or passes raw provider credentials through.
type IsolationPolicy struct {
	DisposableWorkspace    bool     `json:"disposable_workspace"`
	NetworkPolicy          string   `json:"network_policy"`
	CredentialMode         string   `json:"credential_mode"`
	AllowedEgress          []string `json:"allowed_egress,omitempty"`
	ReadOnlyRootFilesystem bool     `json:"read_only_root_filesystem"`
	NoNewPrivileges        bool     `json:"no_new_privileges"`
	MaxOutputBytes         int64    `json:"max_output_bytes"`
	MaxArtifactBytes       int64    `json:"max_artifact_bytes"`
	MaxMemoryMiB           int      `json:"max_memory_mib"`
	MaxPIDs                int      `json:"max_pids"`
	MaxCPUMillicores       int      `json:"max_cpu_millicores"`
	MaxDiskMiB             int      `json:"max_disk_mib"`
}

func (p IsolationPolicy) validate() error {
	if !p.DisposableWorkspace || !p.ReadOnlyRootFilesystem || !p.NoNewPrivileges {
		return fmt.Errorf("disposable workspace, read-only root filesystem, and no-new-privileges are mandatory")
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
	if p.CredentialMode != "none" && p.CredentialMode != "brokered-read-only" {
		return fmt.Errorf("credential mode must be none or brokered-read-only")
	}
	if p.MaxOutputBytes < 1024*1024 || p.MaxOutputBytes > 128*1024*1024 {
		return fmt.Errorf("max_output_bytes must be between 1 MiB and 128 MiB")
	}
	if p.MaxArtifactBytes < 1024*1024 || p.MaxArtifactBytes > 512*1024*1024 {
		return fmt.Errorf("max_artifact_bytes must be between 1 MiB and 512 MiB")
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

// WorkEnvelope is the complete instruction sent to one isolated worker for one
// scan attempt. It is signed/immutable once input_digest is sealed.
//
// Container-image targets (TargetContainerImage) arrive in one of two modes:
// an uploaded OCI tarball ArtifactInput (artifact-only/none offline mode), or
// a digest-pinned remote pull (controlled-egress, ImageName host listed in
// Isolation.AllowedEgress, Reference = sha256:... only). InputArtifacts is
// optional when ImageName is set so remote registry scans need no tarball.
type WorkEnvelope struct {
	Contract       string          `json:"contract"`
	ScanRequestID  uuid.UUID       `json:"scan_request_id"`
	ScanRunID      uuid.UUID       `json:"scan_run_id"`
	OrgID          uuid.UUID       `json:"org_id"`
	ProjectID      uuid.UUID       `json:"project_id"`
	IdempotencyKey string          `json:"idempotency_key"`
	ScanType       ScanType        `json:"scan_type"`
	Engine         EngineSpec      `json:"engine"`
	Target         ScanTarget      `json:"target"`
	InputArtifacts []ArtifactRef   `json:"input_artifacts,omitempty"`
	Isolation      IsolationPolicy `json:"isolation"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	Lease          Lease           `json:"lease"`
	Priority       int             `json:"priority"`
	Attempt        int             `json:"attempt"`
	InputDigest    string          `json:"input_digest"`
}

func (w WorkEnvelope) Validate() error {
	if w.Contract != Version {
		return fmt.Errorf("unsupported contract %q", w.Contract)
	}
	if w.ScanRequestID == uuid.Nil || w.ScanRunID == uuid.Nil || w.OrgID == uuid.Nil || w.ProjectID == uuid.Nil {
		return fmt.Errorf("scan request, run, org, and project ids are required")
	}
	if len(w.IdempotencyKey) < 8 || len(w.IdempotencyKey) > 128 || strings.ContainsAny(w.IdempotencyKey, " \t\r\n\x00") {
		return fmt.Errorf("idempotency key must be 8-128 non-whitespace characters")
	}
	if !scanTypes[w.ScanType] {
		return fmt.Errorf("unsupported scan type %q", w.ScanType)
	}
	if err := w.Engine.validate("engine"); err != nil {
		return err
	}
	if err := w.Target.validate(); err != nil {
		return err
	}
	if len(w.InputArtifacts) > 16 {
		return fmt.Errorf("at most 16 input artifacts are allowed")
	}
	seen := map[string]bool{}
	for i, artifact := range w.InputArtifacts {
		if err := artifact.validate(fmt.Sprintf("input_artifacts[%d]", i)); err != nil {
			return err
		}
		identity := artifact.Storage + "/" + artifact.Key + "/" + artifact.SHA256
		if seen[identity] {
			return fmt.Errorf("duplicate input artifact %q", artifact.Key)
		}
		seen[identity] = true
	}
	if err := w.Isolation.validate(); err != nil {
		return err
	}
	if w.TimeoutSeconds < 30 || w.TimeoutSeconds > 7200 {
		return fmt.Errorf("timeout_seconds must be between 30 and 7200")
	}
	if err := w.Lease.validate(); err != nil {
		return err
	}
	if w.Priority < 1 || w.Priority > 1000 || w.Attempt < 1 || w.Attempt > 10 {
		return fmt.Errorf("priority or attempt is outside contract bounds")
	}
	digest, err := w.ComputeInputDigest()
	if err != nil {
		return err
	}
	if w.InputDigest != digest {
		return fmt.Errorf("input_digest does not match immutable scan input")
	}
	return nil
}

// SealInputDigest writes the canonical digest of the mutable-scan-independent
// input. It must be called before dispatch and then validated by the worker.
func (w *WorkEnvelope) SealInputDigest() error {
	digest, err := w.ComputeInputDigest()
	if err != nil {
		return err
	}
	w.InputDigest = digest
	return nil
}

// ComputeInputDigest canonicalizes scan-relevant input while excluding run,
// lease, timeout, priority, and attempt metadata. Artifact order is irrelevant.
func (w WorkEnvelope) ComputeInputDigest() (string, error) {
	artifacts := append([]ArtifactRef(nil), w.InputArtifacts...)
	sort.Slice(artifacts, func(i, j int) bool {
		if artifacts[i].Key == artifacts[j].Key {
			return artifacts[i].SHA256 < artifacts[j].SHA256
		}
		return artifacts[i].Key < artifacts[j].Key
	})
	canonical := struct {
		Contract       string        `json:"contract"`
		OrgID          uuid.UUID     `json:"org_id"`
		ProjectID      uuid.UUID     `json:"project_id"`
		ScanType       ScanType      `json:"scan_type"`
		Engine         EngineSpec    `json:"engine"`
		Target         ScanTarget    `json:"target"`
		InputArtifacts []ArtifactRef `json:"input_artifacts,omitempty"`
		NetworkPolicy  string        `json:"network_policy"`
		CredentialMode string        `json:"credential_mode"`
		AllowedEgress  []string      `json:"allowed_egress,omitempty"`
	}{
		Contract: Version, OrgID: w.OrgID, ProjectID: w.ProjectID, ScanType: w.ScanType,
		Engine: w.Engine, Target: w.Target, InputArtifacts: artifacts,
		NetworkPolicy: w.Isolation.NetworkPolicy, CredentialMode: w.Isolation.CredentialMode,
		AllowedEgress: append([]string(nil), w.Isolation.AllowedEgress...),
	}
	sort.Strings(canonical.AllowedEgress)
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// CancellationNotice is the control-plane cancellation message. Workers must
// treat missing heartbeats or lease expiry as cancellation even if this notice
// is never delivered.
type CancellationNotice struct {
	Contract  string    `json:"contract"`
	ScanRunID uuid.UUID `json:"scan_run_id"`
	LeaseID   uuid.UUID `json:"lease_id"`
	Reason    string    `json:"reason"`
	Deadline  time.Time `json:"deadline"`
}

func (c CancellationNotice) Validate() error {
	if c.Contract != Version {
		return fmt.Errorf("unsupported contract %q", c.Contract)
	}
	if c.ScanRunID == uuid.Nil || c.LeaseID == uuid.Nil || c.Deadline.IsZero() {
		return fmt.Errorf("cancellation run, lease, and deadline are required")
	}
	if strings.TrimSpace(c.Reason) == "" || len(c.Reason) > 512 || strings.ContainsAny(c.Reason, "\x00\r\n") {
		return fmt.Errorf("cancellation reason is invalid")
	}
	return nil
}

type ResultStatus string

const (
	ResultSucceeded ResultStatus = "succeeded"
	ResultFailed    ResultStatus = "failed"
	ResultCancelled ResultStatus = "cancelled"
)

type EngineEvidence struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	DatabaseVersion string `json:"database_version,omitempty"`
	ConfigSHA256    string `json:"config_sha256"`
}

func (e EngineEvidence) validate() error {
	return EngineSpec{Name: e.Name, Version: e.Version, ConfigSHA256: e.ConfigSHA256}.validate("engine evidence")
}

type ScanError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

type ScanSummary struct {
	PackageCount int      `json:"package_count"`
	FindingCount int      `json:"finding_count"`
	WarningCount int      `json:"warning_count"`
	Truncated    bool     `json:"truncated"`
	Warnings     []string `json:"warnings,omitempty"`
}

// ResultEnvelope is the worker's terminal output contract. Raw output is
// immutable evidence; normalized output is the adapter-owned stable schema.
type ResultEnvelope struct {
	Contract           string         `json:"contract"`
	ScanRequestID      uuid.UUID      `json:"scan_request_id"`
	ScanRunID          uuid.UUID      `json:"scan_run_id"`
	OrgID              uuid.UUID      `json:"org_id"`
	InputDigest        string         `json:"input_digest"`
	Status             ResultStatus   `json:"status"`
	Engine             EngineEvidence `json:"engine"`
	StartedAt          time.Time      `json:"started_at"`
	FinishedAt         time.Time      `json:"finished_at"`
	RawOutput          *ArtifactRef   `json:"raw_output,omitempty"`
	NormalizedOutput   *ArtifactRef   `json:"normalized_output,omitempty"`
	Log                *ArtifactRef   `json:"log,omitempty"`
	Summary            ScanSummary    `json:"summary"`
	Errors             []ScanError    `json:"errors,omitempty"`
	CancellationReason string         `json:"cancellation_reason,omitempty"`
}

func (r ResultEnvelope) Validate() error {
	if r.Contract != Version {
		return fmt.Errorf("unsupported contract %q", r.Contract)
	}
	if r.ScanRequestID == uuid.Nil || r.ScanRunID == uuid.Nil || r.OrgID == uuid.Nil {
		return fmt.Errorf("scan request, run, and org ids are required")
	}
	if !sha256Pattern.MatchString(r.InputDigest) {
		return fmt.Errorf("input_digest must be a lowercase sha256 digest")
	}
	if r.Status != ResultSucceeded && r.Status != ResultFailed && r.Status != ResultCancelled {
		return fmt.Errorf("unsupported terminal scan status %q", r.Status)
	}
	if err := r.Engine.validate(); err != nil {
		return err
	}
	if r.StartedAt.IsZero() || r.FinishedAt.IsZero() || r.FinishedAt.Before(r.StartedAt) {
		return fmt.Errorf("scan start/finish timestamps are invalid")
	}
	for name, artifact := range map[string]*ArtifactRef{"raw_output": r.RawOutput, "normalized_output": r.NormalizedOutput, "log": r.Log} {
		if artifact == nil {
			continue
		}
		if err := artifact.validate(name); err != nil {
			return err
		}
		expected := map[string]ArtifactKind{"raw_output": ArtifactRawOutput, "normalized_output": ArtifactNormalizedOutput, "log": ArtifactLog}[name]
		if artifact.Kind != expected {
			return fmt.Errorf("%s must use artifact kind %q", name, expected)
		}
	}
	if r.Summary.PackageCount < 0 || r.Summary.FindingCount < 0 || r.Summary.WarningCount < 0 {
		return fmt.Errorf("summary counts must be non-negative")
	}
	if len(r.Summary.Warnings) > 32 {
		return fmt.Errorf("at most 32 warnings are allowed in result summary")
	}
	for _, warning := range r.Summary.Warnings {
		if strings.TrimSpace(warning) == "" || len(warning) > 512 || strings.ContainsAny(warning, "\x00") {
			return fmt.Errorf("summary warning is invalid")
		}
	}
	for _, scanErr := range r.Errors {
		if !errorCodePattern.MatchString(scanErr.Code) || strings.TrimSpace(scanErr.Message) == "" || len(scanErr.Message) > 1024 || strings.ContainsAny(scanErr.Message, "\x00") {
			return fmt.Errorf("scan error is invalid")
		}
	}
	switch r.Status {
	case ResultSucceeded:
		if r.RawOutput == nil || r.NormalizedOutput == nil {
			return fmt.Errorf("successful scans require immutable raw and normalized output artifacts")
		}
	case ResultFailed:
		if len(r.Errors) == 0 {
			return fmt.Errorf("failed scans require at least one structured error")
		}
	case ResultCancelled:
		if strings.TrimSpace(r.CancellationReason) == "" || len(r.CancellationReason) > 512 {
			return fmt.Errorf("cancelled scans require a cancellation reason")
		}
	}
	return nil
}
