package scanworker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dvorinka/hexu/internal/scancontract"
)

func TestSandboxedProcessExecutesNonRoot(t *testing.T) {
	if os.Getenv("HEXU_TEST_SANDBOX") != "1" {
		t.Skip("set HEXU_TEST_SANDBOX=1 after building bin/hexu-sandbox to run namespace integration test")
	}
	engine, err := filepath.Abs("../../.cache/tools/osv-scanner")
	if err != nil || os.Getenv("HEXU_TEST_OSV") != "" {
		engine = os.Getenv("HEXU_TEST_OSV")
	}
	if engine == "" {
		engine = ".cache/tools/osv-scanner"
	}
	if _, statErr := os.Stat(engine); statErr != nil {
		t.Skip("pinned osv-scanner test binary unavailable")
	}
	sandbox, err := filepath.Abs("../../bin/hexu-sandbox")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sandbox); err != nil {
		t.Skip("bin/hexu-sandbox is not built")
	}
	workspace := t.TempDir()
	result := executeSandboxedProcess(context.Background(), Config{EnginePath: engine, SandboxPath: sandbox}, []string{"osv-scanner", "--version"}, workspace, "", 65536, scancontract.IsolationPolicy{NetworkPolicy: "controlled-egress", AllowedEgress: []string{"api.osv.dev"}, MaxMemoryMiB: 512, MaxPIDs: 128, MaxCPUMillicores: 1000, MaxDiskMiB: 256}, "", nil)
	if result.ExitCode != 0 || result.Err != nil {
		t.Fatalf("sandbox execution failed: %+v", result)
	}
	if !strings.Contains(result.Stdout, "osv-scanner version: 2.3.1") {
		t.Fatalf("sandbox did not execute pinned osv version: %q", result.Stdout)
	}
}

func TestSandboxedProcessRunsOSVThroughAllowlistedProxy(t *testing.T) {
	if os.Getenv("HEXU_TEST_SANDBOX_NETWORK") != "1" {
		t.Skip("set HEXU_TEST_SANDBOX_NETWORK=1 after building bin/hexu-sandbox to run live OSV sandbox test")
	}
	engine, err := filepath.Abs("../../.cache/tools/osv-scanner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(engine); err != nil {
		t.Skip("pinned osv-scanner test binary unavailable")
	}
	sandbox, err := filepath.Abs("../../bin/hexu-sandbox")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sandbox); err != nil {
		t.Skip("bin/hexu-sandbox is not built")
	}
	workspace := t.TempDir()
	input := filepath.Join(workspace, "input")
	if err := os.Mkdir(input, 0o700); err != nil {
		t.Fatal(err)
	}
	goMod := "module example.com/scanfixture\n\ngo 1.22\n\nrequire github.com/gogo/protobuf v1.3.1\n"
	if err := os.WriteFile(filepath.Join(input, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	argv := []string{"osv-scanner", "scan", "source", "--format", "json", "--output", "/work/osv-raw.json", "--no-ignore", "--no-resolve", "--all-packages", "-r", "/work/input"}
	result := executeSandboxedProcess(context.Background(), Config{EnginePath: engine, SandboxPath: sandbox}, argv, workspace, "osv-raw.json", 1024*1024, scancontract.IsolationPolicy{NetworkPolicy: "controlled-egress", AllowedEgress: []string{"api.osv.dev"}, MaxMemoryMiB: 512, MaxPIDs: 128, MaxCPUMillicores: 1000, MaxDiskMiB: 256}, "", nil)
	if result.ExitCode != 1 {
		t.Fatalf("sandboxed osv scan exit = %d, want vulnerability-evidence exit 1: %+v", result.ExitCode, result)
	}
	raw, err := os.ReadFile(filepath.Join(workspace, "osv-raw.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "github.com/gogo/protobuf") {
		t.Fatalf("sandboxed scan did not produce fixture package evidence: %.500s", raw)
	}
}
