package trivyscanner

import (
	"strings"
	"testing"

	"github.com/dvorinka/hexu/internal/scancontract"
)

func TestNormalizeMisconfigurations(t *testing.T) {
	raw := []byte(`{"SchemaVersion":2,"Results":[{"Target":"Dockerfile","Class":"config","Type":"dockerfile","Misconfigurations":[{"Type":"Dockerfile Security Check","ID":"DS-0002","Title":"Image user should not be 'root'","Severity":"HIGH","Status":"FAIL","CauseMetadata":{"Provider":"Dockerfile","Service":"general","StartLine":3,"EndLine":3}},{"Type":"Dockerfile Security Check","ID":"DS-0026","Title":"No HEALTHCHECK defined","Severity":"LOW","Status":"FAIL","CauseMetadata":{"Provider":"Dockerfile","Service":"general"}}]}]}`)
	out, summary, err := NormalizeMisconfigurations(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Observations) != 2 || summary.FindingCount != 2 || summary.PackageCount != 0 {
		t.Fatalf("unexpected observations/summary: %+v %+v", out.Observations, summary)
	}
	byID := map[string]int{}
	for _, row := range out.Observations {
		byID[row.ID] = row.StartLine
		if row.Kind != "misconfiguration" || row.RedactedMatch != "[redacted]" || row.SourcePath != "Dockerfile" {
			t.Fatalf("bad observation row: %+v", row)
		}
	}
	if byID["DS-0002"] != 3 || byID["DS-0026"] != 0 {
		t.Fatalf("line evidence wrong: %+v", byID)
	}
}

func TestRedactMisconfigOutput(t *testing.T) {
	raw := []byte(`{"SchemaVersion":2,"Results":[{"Target":"Dockerfile","Misconfigurations":[{"ID":"DS-0029","Message":"secret-prefix command text","CauseMetadata":{"Code":{"Lines":[{"Content":"RUN echo secret-prefix"}]}}}]}]}`)
	redacted, err := RedactMisconfigOutput(raw)
	if err != nil {
		t.Fatal(err)
	}
	text := string(redacted)
	if strings.Contains(text, "secret-prefix") || !strings.Contains(text, "hexu.misconfig-evidence.v1") {
		t.Fatalf("redaction failed: %s", text)
	}
}

func TestMisconfigSourceCommandRejectsWrongType(t *testing.T) {
	work := scancontract.WorkEnvelope{ScanType: scancontract.ScanSecretDetection}
	if _, err := MisconfigSourceCommand(work, "/in", "/out"); err == nil {
		t.Fatal("wrong scan type accepted")
	}
}

func TestMisconfigFullRepositoryArchiveCommandAndScope(t *testing.T) {
	work := testWork(t)
	work.ScanType = scancontract.ScanMisconfiguration
	work.Target = scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: strings.Repeat("c", 64)}
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	if _, err := MisconfigSourceCommand(work, "/work/input", "/work/trivy-raw.json"); err != nil {
		t.Fatalf("MisconfigSourceCommand filesystem-archive failed: %v", err)
	}
	raw := []byte(`{"SchemaVersion":2,"Results":[{"Target":"infra/main.tf","Class":"config","Type":"terraform","Misconfigurations":[{"Type":"Terraform Security","ID":"AVD-AWS-0001","Title":"Public ACL","Severity":"HIGH","Status":"FAIL","CauseMetadata":{"Provider":"AWS","Service":"s3","StartLine":4,"EndLine":6}}]}]}`)
	out, _, err := NormalizeMisconfigurationsWithScope(raw, "full-repository")
	if err != nil {
		t.Fatalf("NormalizeMisconfigurationsWithScope full-repository: %v", err)
	}
	if out.InputScope != "full-repository" || len(out.Warnings) != 0 || len(out.Observations) != 1 {
		t.Fatalf("unexpected full-repository misconfig output: %+v", out)
	}
}
