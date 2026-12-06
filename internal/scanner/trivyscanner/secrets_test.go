package trivyscanner

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dvorinka/hexu/internal/scancontract"
)

const secretFixture = `{
  "SchemaVersion": 2,
  "Trivy": {"Version": "0.76.2"},
  "Results": [
    {
      "Target": "config/settings.env",
      "Class": "secret",
      "Secrets": [
        {
          "RuleID": "github-pat",
          "Category": "GitHub",
          "Severity": "CRITICAL",
          "Title": "GitHub Personal Access Token",
          "StartLine": 1,
          "EndLine": 1,
          "Code": {"Lines": [
            {"Number": 1, "Content": "GITHUB_TOKEN=****************************************", "IsCause": true, "Highlighted": "GITHUB_TOKEN=****************************************"},
            {"Number": 2, "Content": "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "IsCause": false, "Highlighted": "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
          ]},
          "Match": "GITHUB_TOKEN=****************************************",
          "Offset": 13
        }
      ]
    }
  ]
}`

func secretWork(t *testing.T) scancontract.WorkEnvelope {
	t.Helper()
	work := testWork(t)
	work.ScanType = scancontract.ScanSecretDetection
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	return work
}

func TestSecretSourceCommandPlansOfflineScan(t *testing.T) {
	argv, err := SecretSourceCommand(secretWork(t), "/work/input", "/work/trivy-raw.json")
	if err != nil {
		t.Fatalf("secret command failed: %v", err)
	}
	joined := strings.Join(argv, " ")
	for _, want := range []string{"trivy", "fs", "--scanners", "secret", "--offline-scan", "--skip-db-update", "--format", "json", "/work/input"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv %q lacks %q", joined, want)
		}
	}
	if strings.Contains(joined, "--scanners vuln") {
		t.Fatalf("secret scan must not select vulnerability scanner: %q", joined)
	}
}

func TestNormalizeSecretsEmitsObservationsWithoutPackages(t *testing.T) {
	out, summary, err := NormalizeSecrets([]byte(secretFixture))
	if err != nil {
		t.Fatalf("normalize secrets failed: %v", err)
	}
	if out.Schema != "hexu.scan.observations.v1" || out.ScanType != string(scancontract.ScanSecretDetection) {
		t.Fatalf("wrong observation schema identity: %+v", out)
	}
	if len(out.Observations) != 1 {
		t.Fatalf("expected one observation: %+v", out.Observations)
	}
	observation := out.Observations[0]
	if observation.ID != "github-pat" || observation.Kind != "secret" || observation.SourcePath != "config/settings.env" || observation.StartLine != 1 {
		t.Fatalf("observation identity wrong: %+v", observation)
	}
	if observation.RedactedMatch != "[redacted]" {
		t.Fatalf("match must use canonical redaction: %q", observation.RedactedMatch)
	}
	if summary.PackageCount != 0 || summary.FindingCount != 1 {
		t.Fatalf("summary mismatch: %+v", summary)
	}
	if len(out.Warnings) == 0 || !strings.Contains(out.Warnings[0], "not a whole-repository") {
		t.Fatalf("limited input scope warning missing: %v", out.Warnings)
	}
}

func TestRedactSecretOutputRemovesContextLines(t *testing.T) {
	redacted, err := RedactSecretOutput([]byte(secretFixture))
	if err != nil {
		t.Fatalf("redaction failed: %v", err)
	}
	text := string(redacted)
	if strings.Contains(text, "wJalrXUtn") || strings.Contains(text, "AWS_SECRET_ACCESS_KEY=wJalr") {
		t.Fatalf("adjacent unmasked secret survived redaction: %s", text)
	}
	if !strings.Contains(text, "hexu.secret-evidence.v1") || !strings.Contains(text, "github-pat") {
		t.Fatalf("redaction marker or rule evidence missing: %s", text)
	}
	var decoded map[string]any
	if err := json.Unmarshal(redacted, &decoded); err != nil {
		t.Fatalf("redacted artifact is not valid json: %v", err)
	}
}

func TestSafeRedactedMatchCollapsesUnmaskedText(t *testing.T) {
	if got := safeRedactedMatch("TOKEN=abc123"); got != "[redacted]" {
		t.Fatalf("unmasked match was trusted: %q", got)
	}
	if got := safeRedactedMatch("TOKEN=***abc"); got != "[redacted]" {
		t.Fatalf("match text must not be trusted even when partly masked: %q", got)
	}
}

func TestSecretFullRepositoryArchiveCommandAndScope(t *testing.T) {
	work := secretWork(t)
	work.Target = scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: strings.Repeat("b", 64)}
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := SecretSourceCommand(work, "/work/input", "/work/trivy-raw.json"); err != nil {
		t.Fatalf("SecretSourceCommand filesystem-archive failed: %v", err)
	}
	out, _, err := NormalizeSecretsWithScope([]byte(secretFixture), "full-repository")
	if err != nil {
		t.Fatalf("NormalizeSecretsWithScope full-repository: %v", err)
	}
	if out.InputScope != "full-repository" || len(out.Warnings) != 0 {
		t.Fatalf("unexpected full-repository output: scope=%q warnings=%v", out.InputScope, out.Warnings)
	}
}
