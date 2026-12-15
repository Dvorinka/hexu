package scancontract

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func testArtifact(kind ArtifactKind, key, digest string) ArtifactRef {
	return ArtifactRef{
		Kind: kind, Storage: "object-store", Key: key, SHA256: digest,
		SizeBytes: 1024, MediaType: "application/json", Schema: "test-schema/1",
	}
}

func uuidPtr(value string) *uuid.UUID {
	id := uuid.MustParse(value)
	return &id
}

func testEnvelope(t *testing.T) WorkEnvelope {
	t.Helper()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	envelope := WorkEnvelope{
		Contract:       Version,
		ScanRequestID:  uuid.MustParse("11111111-1111-1111-1111-111111111111"),
		ScanRunID:      uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		OrgID:          uuid.MustParse("33333333-3333-3333-3333-333333333333"),
		ProjectID:      uuid.MustParse("44444444-4444-4444-4444-444444444444"),
		IdempotencyKey: "scan-request-test",
		ScanType:       ScanDependencyVulnerabilities,
		Engine:         EngineSpec{Name: "osv-scanner", Version: "2.3.1", ConfigSHA256: strings.Repeat("a", 64)},
		Target: ScanTarget{
			Kind:       TargetRepositorySnapshot,
			SnapshotID: uuidPtr("55555555-5555-5555-5555-555555555555"),
			Reference:  strings.Repeat("b", 40),
		},
		InputArtifacts: []ArtifactRef{
			testArtifact(ArtifactInputSBOM, "scan/input/sbom.cdx.json", strings.Repeat("c", 64)),
			testArtifact(ArtifactInputSBOM, "scan/input/extra.cdx.json", strings.Repeat("d", 64)),
		},
		Isolation: IsolationPolicy{
			DisposableWorkspace:    true,
			NetworkPolicy:          "controlled-egress",
			CredentialMode:         "brokered-read-only",
			AllowedEgress:          []string{"api.osv.dev", "objects.internal"},
			ReadOnlyRootFilesystem: true,
			NoNewPrivileges:        true,
			MaxOutputBytes:         16 * 1024 * 1024,
			MaxArtifactBytes:       64 * 1024 * 1024,
			MaxMemoryMiB:           1024,
			MaxPIDs:                256,
			MaxCPUMillicores:       1000,
			MaxDiskMiB:             256,
		},
		TimeoutSeconds: 900,
		Lease:          Lease{ID: uuid.MustParse("66666666-6666-6666-6666-666666666666"), ExpiresAt: now.Add(15 * time.Minute), HeartbeatIntervalSeconds: 10},
		Priority:       50,
		Attempt:        1,
	}
	if err := envelope.SealInputDigest(); err != nil {
		t.Fatalf("seal input digest: %v", err)
	}
	return envelope
}

func TestWorkEnvelopeValidatesAndDigestIsStable(t *testing.T) {
	envelope := testEnvelope(t)
	if err := envelope.Validate(); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	originalDigest := envelope.InputDigest

	envelope.InputArtifacts[0], envelope.InputArtifacts[1] = envelope.InputArtifacts[1], envelope.InputArtifacts[0]
	envelope.Isolation.AllowedEgress[0], envelope.Isolation.AllowedEgress[1] = envelope.Isolation.AllowedEgress[1], envelope.Isolation.AllowedEgress[0]
	envelope.Attempt = 2
	envelope.Priority = 99
	envelope.TimeoutSeconds = 1200
	if err := envelope.SealInputDigest(); err != nil {
		t.Fatalf("reseal input digest: %v", err)
	}
	if envelope.InputDigest != originalDigest {
		t.Fatalf("digest changed for non-input metadata/order: %s != %s", envelope.InputDigest, originalDigest)
	}
	if err := envelope.Validate(); err != nil {
		t.Fatalf("reordered valid envelope rejected: %v", err)
	}
}

func TestWorkEnvelopeDigestChangesWithScanInput(t *testing.T) {
	envelope := testEnvelope(t)
	original := envelope.InputDigest
	envelope.Engine.ConfigSHA256 = strings.Repeat("e", 64)
	if err := envelope.SealInputDigest(); err != nil {
		t.Fatalf("seal changed input: %v", err)
	}
	if envelope.InputDigest == original {
		t.Fatal("engine configuration change did not change input digest")
	}
}

func TestWorkEnvelopeRejectsUnsafeArtifacts(t *testing.T) {
	envelope := testEnvelope(t)
	envelope.InputArtifacts[0].Key = "../secret"
	if err := envelope.Validate(); err == nil || !strings.Contains(err.Error(), "traversal") {
		t.Fatalf("expected artifact traversal rejection, got %v", err)
	}
	envelope = testEnvelope(t)
	envelope.InputArtifacts[0].Key = "https://user:pass@example.invalid/artifact"
	if err := envelope.Validate(); err == nil {
		t.Fatal("expected URL-like artifact key rejection")
	}
}

func TestWorkEnvelopeRequiresIsolationAndImmutableTarget(t *testing.T) {
	envelope := testEnvelope(t)
	envelope.Isolation.DisposableWorkspace = false
	if err := envelope.Validate(); err == nil || !strings.Contains(err.Error(), "disposable") {
		t.Fatalf("expected mandatory isolation rejection, got %v", err)
	}
	envelope = testEnvelope(t)
	envelope.Target.Reference = "main"
	if err := envelope.Validate(); err == nil {
		t.Fatal("mutable target reference must be rejected")
	}
}

func TestWorkEnvelopeRejectsUncontrolledEgress(t *testing.T) {
	envelope := testEnvelope(t)
	envelope.Isolation.NetworkPolicy = "none"
	if err := envelope.Validate(); err == nil {
		t.Fatal("egress list outside controlled-egress must be rejected")
	}
	envelope = testEnvelope(t)
	envelope.Isolation.AllowedEgress = []string{"https://api.osv.dev"}
	if err := envelope.Validate(); err == nil {
		t.Fatal("egress entries must be bare hostnames")
	}
}

func TestCancellationNoticeValidates(t *testing.T) {
	notice := CancellationNotice{
		Contract:  Version,
		ScanRunID: uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		LeaseID:   uuid.MustParse("66666666-6666-6666-6666-666666666666"),
		Reason:    "operator requested cancellation",
		Deadline:  time.Now().Add(time.Minute),
	}
	if err := notice.Validate(); err != nil {
		t.Fatalf("valid cancellation rejected: %v", err)
	}
	notice.Reason = ""
	if err := notice.Validate(); err == nil {
		t.Fatal("empty cancellation reason accepted")
	}
}

func testResult(t *testing.T, envelope WorkEnvelope) ResultEnvelope {
	raw := testArtifact(ArtifactRawOutput, "scan/output/raw.json", strings.Repeat("1", 64))
	normalized := testArtifact(ArtifactNormalizedOutput, "scan/output/normalized.json", strings.Repeat("2", 64))
	start := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	return ResultEnvelope{
		Contract:         Version,
		ScanRequestID:    envelope.ScanRequestID,
		ScanRunID:        envelope.ScanRunID,
		OrgID:            envelope.OrgID,
		InputDigest:      envelope.InputDigest,
		Status:           ResultSucceeded,
		Engine:           EngineEvidence{Name: envelope.Engine.Name, Version: envelope.Engine.Version, ConfigSHA256: envelope.Engine.ConfigSHA256, DatabaseVersion: "osv-db-2026-12-04"},
		StartedAt:        start,
		FinishedAt:       start.Add(20 * time.Second),
		RawOutput:        &raw,
		NormalizedOutput: &normalized,
		Summary:          ScanSummary{PackageCount: 6, FindingCount: 2},
	}
}

func TestResultEnvelopeValidatesSuccess(t *testing.T) {
	envelope := testEnvelope(t)
	result := testResult(t, envelope)
	if err := result.Validate(); err != nil {
		t.Fatalf("valid result rejected: %v", err)
	}
	result.NormalizedOutput = nil
	if err := result.Validate(); err == nil {
		t.Fatal("successful scan without normalized output accepted")
	}
}

func TestResultEnvelopeValidatesFailureAndCancellation(t *testing.T) {
	envelope := testEnvelope(t)
	result := testResult(t, envelope)
	result.Status = ResultFailed
	result.RawOutput = nil
	result.NormalizedOutput = nil
	if err := result.Validate(); err == nil {
		t.Fatal("failed scan without structured error accepted")
	}
	result.Errors = []ScanError{{Code: "engine_exit", Message: "scanner exited nonzero", Retryable: true}}
	if err := result.Validate(); err != nil {
		t.Fatalf("valid failed result rejected: %v", err)
	}

	result.Status = ResultCancelled
	result.CancellationReason = "operator requested cancellation"
	if err := result.Validate(); err != nil {
		t.Fatalf("valid cancelled result rejected: %v", err)
	}
	result.CancellationReason = ""
	if err := result.Validate(); err == nil {
		t.Fatal("cancelled scan without reason accepted")
	}
}

func TestResultEnvelopeRejectsMislabeledArtifacts(t *testing.T) {
	envelope := testEnvelope(t)
	result := testResult(t, envelope)
	result.RawOutput.Kind = ArtifactInput
	if err := result.Validate(); err == nil || !strings.Contains(err.Error(), "raw-output") {
		t.Fatalf("expected raw artifact kind rejection, got %v", err)
	}
	result = testResult(t, envelope)
	result.NormalizedOutput.Kind = ArtifactRawOutput
	if err := result.Validate(); err == nil || !strings.Contains(err.Error(), "normalized-output") {
		t.Fatalf("expected normalized artifact kind rejection, got %v", err)
	}
}

func TestWorkEnvelopeRejectsInvalidCPUAndDiskLimits(t *testing.T) {
	for _, cpu := range []int{0, 99, 64001} {
		envelope := testEnvelope(t)
		envelope.Isolation.MaxCPUMillicores = cpu
		if err := envelope.Validate(); err == nil || !strings.Contains(err.Error(), "max_cpu_millicores") {
			t.Fatalf("expected max_cpu_millicores=%d rejection, got %v", cpu, err)
		}
	}
	for _, cpu := range []int{100, 64000} {
		envelope := testEnvelope(t)
		envelope.Isolation.MaxCPUMillicores = cpu
		if err := envelope.Validate(); err != nil {
			t.Fatalf("expected max_cpu_millicores=%d acceptance, got %v", cpu, err)
		}
	}
	for _, disk := range []int{0, 63, 65537} {
		envelope := testEnvelope(t)
		envelope.Isolation.MaxDiskMiB = disk
		if err := envelope.Validate(); err == nil || !strings.Contains(err.Error(), "max_disk_mib") {
			t.Fatalf("expected max_disk_mib=%d rejection, got %v", disk, err)
		}
	}
	for _, disk := range []int{64, 65536} {
		envelope := testEnvelope(t)
		envelope.Isolation.MaxDiskMiB = disk
		if err := envelope.Validate(); err != nil {
			t.Fatalf("expected max_disk_mib=%d acceptance, got %v", disk, err)
		}
	}
}

func containerTestEnvelope(t *testing.T, imageName, reference string) WorkEnvelope {
	t.Helper()
	envelope := testEnvelope(t)
	envelope.ScanType = ScanContainerVulnerabilities
	envelope.Engine = EngineSpec{Name: "grype", Version: "0.122.1", ConfigSHA256: strings.Repeat("a", 64)}
	envelope.Target = ScanTarget{Kind: TargetContainerImage, Reference: reference, ImageName: imageName}
	envelope.InputArtifacts = nil
	envelope.Isolation.NetworkPolicy = "controlled-egress"
	envelope.Isolation.AllowedEgress = []string{"ghcr.io"}
	if envelope.Target.ImageHost() != "" {
		host := envelope.Target.ImageHost()
		found := false
		for _, h := range envelope.Isolation.AllowedEgress {
			if h == host {
				found = true
			}
		}
		if !found {
			envelope.Isolation.AllowedEgress = []string{host}
		}
	}
	if err := envelope.SealInputDigest(); err != nil {
		t.Fatalf("seal container envelope: %v", err)
	}
	return envelope
}

func TestContainerImageTargetValidation(t *testing.T) {
	goodDigest := "sha256:" + strings.Repeat("a", 64)
	good := containerTestEnvelope(t, "ghcr.io/library/nginx", goodDigest)
	if err := good.Validate(); err != nil {
		t.Fatalf("valid container target rejected: %v", err)
	}
	// Offline tarball mode: no ImageName is valid.
	offline := containerTestEnvelope(t, "", goodDigest)
	offline.Isolation.NetworkPolicy = "artifact-only"
	offline.Isolation.AllowedEgress = nil
	if err := offline.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if err := offline.Validate(); err != nil {
		t.Fatalf("offline container target (no image_name) rejected: %v", err)
	}
	// Host with port is valid.
	port := containerTestEnvelope(t, "registry.example.com:5000/team/app", goodDigest)
	if err := port.Validate(); err != nil {
		t.Fatalf("registry host:port image name rejected: %v", err)
	}
	for name, imageName := range map[string]string{
		"tag floating":        "ghcr.io/library/nginx:latest",
		"digest in name":      "ghcr.io/library/nginx@" + goodDigest,
		"scheme":              "https://ghcr.io/library/nginx",
		"whitespace":          "ghcr.io/library/ng inx",
		"uppercase host":      "GHCR.IO/library/nginx",
		"uppercase repo":      "ghcr.io/Library/Nginx",
		"missing host":        "/library/nginx",
		"missing repository":  "ghcr.io/",
		"no slash":            "nginx",
		"traversal segment":   "ghcr.io/library/../etc",
		"bad port":            "registry.example.com:notaport/team/app",
		"port out of range":   "registry.example.com:99999/team/app",
		"empty segment":       "ghcr.io/library//nginx",
		"tag-like colon repo": "ghcr.io/library/nginx:1.25",
	} {
		env := containerTestEnvelope(t, imageName, goodDigest)
		if err := env.Validate(); err == nil {
			t.Fatalf("%s: image_name %q accepted, want rejection", name, imageName)
		}
	}
	// Floating tags and malformed digests as Reference are rejected.
	for _, ref := range []string{"latest", "nginx:latest", strings.Repeat("a", 64), "sha256:xyz", "sha256:" + strings.Repeat("A", 64), ""} {
		env := containerTestEnvelope(t, "ghcr.io/library/nginx", ref)
		if err := env.Validate(); err == nil {
			t.Fatalf("reference %q accepted, want sha256 rejection", ref)
		}
	}
	// ImageName on a non-container target is rejected.
	env := testEnvelope(t)
	env.Target.ImageName = "ghcr.io/library/nginx"
	if err := env.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if err := env.Validate(); err == nil {
		t.Fatal("image_name on repository-snapshot target accepted")
	}
}

func TestContainerImageDigestSensitivity(t *testing.T) {
	goodDigest := "sha256:" + strings.Repeat("a", 64)
	base := containerTestEnvelope(t, "ghcr.io/library/nginx", goodDigest)
	changedName := containerTestEnvelope(t, "ghcr.io/library/nginx2", goodDigest)
	if changedName.InputDigest == base.InputDigest {
		t.Fatal("changing image_name did not change input digest")
	}
	changedRef := containerTestEnvelope(t, "ghcr.io/library/nginx", "sha256:"+strings.Repeat("b", 64))
	if changedRef.InputDigest == base.InputDigest {
		t.Fatal("changing digest reference did not change input digest")
	}
	if base.Target.ImageHost() != "ghcr.io" {
		t.Fatalf("ImageHost = %q, want ghcr.io", base.Target.ImageHost())
	}
	port := containerTestEnvelope(t, "registry.example.com:5000/team/app", goodDigest)
	if port.Target.ImageHost() != "registry.example.com" {
		t.Fatalf("ImageHost with port = %q, want registry.example.com", port.Target.ImageHost())
	}
}
