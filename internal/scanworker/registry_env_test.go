package scanworker

import (
	"reflect"
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
)

func TestRegistryScannerEnv(t *testing.T) {
	cred := RegistryCredential{Registry: "ghcr.io", Username: "robot", Password: "s3cr3t", GrantID: uuid.New()}
	cases := map[string][]string{
		"trivy":       {"TRIVY_USERNAME=robot", "TRIVY_PASSWORD=s3cr3t"},
		"grype":       {"GRYPE_REGISTRY_AUTH_USERNAME=robot", "GRYPE_REGISTRY_AUTH_PASSWORD=s3cr3t"},
		"syft":        {"SYFT_REGISTRY_AUTH_USERNAME=robot", "SYFT_REGISTRY_AUTH_PASSWORD=s3cr3t"},
		"osv-scanner": nil,
		"":            nil,
	}
	for engine, want := range cases {
		if got := registryScannerEnv(engine, cred); !reflect.DeepEqual(got, want) {
			t.Fatalf("registryScannerEnv(%q) = %v, want %v", engine, got, want)
		}
	}
	// Empty or control-char-bearing passwords are never injected.
	for _, bad := range []RegistryCredential{
		{Username: "robot", Password: ""},
		{Username: "robot", Password: "bad\npass"},
		{Username: "ro\nbot", Password: "s3cr3t"},
	} {
		if got := registryScannerEnv("trivy", bad); got != nil {
			t.Fatalf("registryScannerEnv(%+v) = %v, want nil", bad, got)
		}
	}
}

func TestRemoteBrokeredImage(t *testing.T) {
	base := scancontract.WorkEnvelope{
		Target: scancontract.ScanTarget{
			Kind:      scancontract.TargetContainerImage,
			Reference: "sha256:abc",
			ImageName: "ghcr.io/owner/app",
		},
	}
	base.Isolation.CredentialMode = "brokered-read-only"
	if !remoteBrokeredImage(base, "ghcr.io/owner/app@sha256:abc") {
		t.Fatal("expected brokered remote pull")
	}
	// Tarball path (input tar) must not broker.
	if remoteBrokeredImage(base, "/work/image.tar") {
		t.Fatal("tarball input must not broker credentials")
	}
	// Credential mode none must not broker.
	noneMode := base
	noneMode.Isolation.CredentialMode = "none"
	if remoteBrokeredImage(noneMode, "ghcr.io/owner/app@sha256:abc") {
		t.Fatal("credential_mode=none must not broker")
	}
	// Repository targets never broker registry credentials.
	repo := base
	repo.Target.Kind = scancontract.TargetRepositorySnapshot
	if remoteBrokeredImage(repo, "ghcr.io/owner/app@sha256:abc") {
		t.Fatal("repository target must not broker registry credentials")
	}
}
