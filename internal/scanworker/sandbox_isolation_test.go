package scanworker

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"encoding/json"

	"github.com/dvorinka/hexu/internal/scancontract"
)

// These tests execute a purpose-built probe as the scanner inside the real
// production sandbox backend and assert the observed boundaries. They require
// the namespace/cgroup prerequisites documented in
// docs/development/scan-isolation-design.md and are enabled with
// HEXU_TEST_SANDBOX=1 (scripts/verify --runtime sets it).

type probeResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

var (
	probeOnce sync.Once
	probePath string
	probeErr  error
)

func sandboxTestEnv(t *testing.T) (sandbox, probe string) {
	t.Helper()
	if os.Getenv("HEXU_TEST_SANDBOX") != "1" {
		t.Skip("set HEXU_TEST_SANDBOX=1 after building bin/hexu-sandbox to run sandbox isolation tests")
	}
	sandbox, err := filepath.Abs("../../bin/hexu-sandbox")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sandbox); err != nil {
		t.Fatalf("bin/hexu-sandbox is not built: %v", err)
	}
	probeOnce.Do(func() {
		out, err := filepath.Abs("../../.cache/sandboxprobe-test")
		if err != nil {
			probeErr = err
			return
		}
		cmd := exec.Command("go", "build", "-o", out, "./testdata/sandboxprobe")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if output, err := cmd.CombinedOutput(); err != nil {
			probeErr = err
			t.Logf("probe build: %s", output)
			return
		}
		probePath = out
	})
	if probeErr != nil {
		t.Fatalf("build sandbox probe: %v", probeErr)
	}
	return sandbox, probePath
}

func probePolicy(memMiB, pids int) scancontract.IsolationPolicy {
	return scancontract.IsolationPolicy{NetworkPolicy: "controlled-egress", AllowedEgress: []string{"api.osv.dev"}, MaxMemoryMiB: memMiB, MaxPIDs: pids, MaxCPUMillicores: 1000, MaxDiskMiB: 128}
}

func runProbe(t *testing.T, ctx context.Context, policy scancontract.IsolationPolicy, args ...string) processResult {
	t.Helper()
	sandbox, probe := sandboxTestEnv(t)
	workspace, err := os.MkdirTemp(filepath.Join("..", "..", ".cache"), "sandbox-probe-")
	if err != nil {
		t.Fatal(err)
	}
	workspace, _ = filepath.Abs(workspace)
	t.Cleanup(func() { _ = os.RemoveAll(workspace) })
	inputDir := filepath.Join(workspace, "input")
	if err := os.MkdirAll(inputDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inputDir, "manifest.txt"), []byte("probe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	argv := append([]string{"probe"}, args...)
	return executeSandboxedProcess(ctx, Config{EnginePath: probe, SandboxPath: sandbox}, argv, workspace, "", 1<<20, policy, "", nil)
}

func parseProbe(t *testing.T, stdout string) map[string]probeResult {
	t.Helper()
	results := map[string]probeResult{}
	scanner := bufio.NewScanner(strings.NewReader(stdout))
	for scanner.Scan() {
		var r probeResult
		if err := json.Unmarshal(scanner.Bytes(), &r); err == nil && r.Name != "" {
			results[r.Name] = r
		}
	}
	return results
}

func scopesLeft(t *testing.T) []string {
	t.Helper()
	out, err := exec.Command("systemctl", "--user", "list-units", "--all", "--no-legend", "--plain", "hexu-scan-*").Output()
	if err != nil {
		t.Fatalf("list scopes: %v", err)
	}
	var left []string
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			left = append(left, f[0])
		}
	}
	return left
}

func pgrepCount(pattern string) int {
	out, err := exec.Command("pgrep", "-f", pattern).Output()
	if err != nil {
		return 0
	}
	return len(strings.Fields(string(out)))
}

func TestSandboxIsolationBoundaries(t *testing.T) {
	// A host listener on loopback must be unreachable from the scan namespace
	// through the slirp gateway address, even though that gateway maps to host
	// loopback for the one proxy port.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, hostPort, _ := net.SplitHostPort(listener.Addr().String())
	args := []string{"isolation", hostPort}
	if os.Getenv("HEXU_TEST_SANDBOX_NETWORK") == "1" {
		args = append(args, "live")
	}
	process := runProbe(t, context.Background(), probePolicy(512, 128), args...)
	if process.ExitCode != 0 || process.Err != nil {
		t.Fatalf("probe failed: %+v", process)
	}
	r := parseProbe(t, process.Stdout)
	for name, r := range r {
		t.Logf("%-34s ok=%-5t %s", name, r.OK, r.Detail)
	}
	mustBlock := []string{
		// network
		"tcp_external_ip", "tcp_external_ip_alt", "tcp_slirp_dns", "tcp_host_loopback_other_port", "tcp_metadata",
		"udp_dns_slirp", "udp_dns_public", "dns_lookup",
		"proxy_connect_example", "proxy_connect_loopback", "proxy_connect_metadata", "proxy_connect_osv_wrong_port",
		// filesystem
		"write_etc", "write_usr", "write_root", "write_scanbin", "write_tmp", "write_work_input", "exec_written__work", "exec_written__work_tmp",
		// privilege and seccomp
		"nft_mutation", "ip_mutation", "nested_userns", "mount_syscall",
		"seccomp_io_uring", "seccomp_keyctl", "seccomp_ptrace",
		// breakout surfaces
		"exists_/var/run/docker.sock", "exists_/run/docker.sock", "exists_/run/podman/podman.sock", "exists_/run/user", "exists_/home",
		"exists_/root", "exists_/var", "exists_/mnt", "exists_/media", "exists_/opt", "exists_/srv", "exists_/sys", "exists_/boot",
		"exists_/etc/passwd", "exists_/etc/shadow", "env_leak",
	}
	for _, name := range mustBlock {
		got, ok := r[name]
		if !ok {
			t.Errorf("probe did not report %s", name)
		} else if got.OK {
			t.Errorf("%s was permitted inside the sandbox: %s", name, got.Detail)
		}
	}
	mustAllow := []string{"write_workspace", "write_workspace_tmp", "uid_1000", "cap_eff_zero", "cap_prm_zero", "cap_inh_zero", "cap_amb_zero", "cap_bnd_zero", "no_new_privs", "seccomp_filter"}
	if os.Getenv("HEXU_TEST_SANDBOX_NETWORK") == "1" {
		mustAllow = append(mustAllow, "proxy_connect_osv")
	}
	for _, name := range mustAllow {
		got, ok := r[name]
		if !ok {
			t.Errorf("probe did not report %s", name)
		} else if !got.OK {
			t.Errorf("%s failed inside the sandbox: %s", name, got.Detail)
		}
	}
	allowedRoot := map[string]bool{"scanbin": true, "etc": true, "work": true, "proc": true, "dev": true}
	for _, entry := range strings.Split(r["root_entries"].Detail, ",") {
		if entry != "" && !allowedRoot[entry] {
			t.Errorf("unexpected root filesystem entry %q in sandbox", entry)
		}
	}
	if count, _ := strconv.Atoi(r["proc_pid_count"].Detail); count > 4 {
		t.Errorf("sandbox can see %d PIDs; expected an isolated PID namespace", count)
	}
}

func TestSandboxMemoryLimitKillsScannerNotWorker(t *testing.T) {
	started := time.Now()
	process := runProbe(t, context.Background(), probePolicy(64, 128), "memory")
	if process.ExitCode == 0 && process.Err == nil {
		t.Fatalf("memory hog exited successfully: %+v", process)
	}
	lines := strings.Split(strings.TrimSpace(process.Stdout), "\n")
	last := 0
	if len(lines) > 0 {
		fields := strings.Fields(lines[len(lines)-1])
		if len(fields) == 3 {
			last, _ = strconv.Atoi(fields[2])
		}
	}
	t.Logf("memory probe reached %d MiB under a 64 MiB limit in %s (exit=%d err=%v stderr=%q)", last, time.Since(started), process.ExitCode, process.Err, tail(process.Stderr, 400))
	if last > 96 {
		t.Fatalf("memory probe reached %d MiB despite 64 MiB cgroup limit", last)
	}
	if left := scopesLeft(t); len(left) != 0 {
		t.Fatalf("scopes leaked after memory kill: %v", left)
	}
}

func TestSandboxPIDLimitBoundsForkBomb(t *testing.T) {
	process := runProbe(t, context.Background(), probePolicy(256, 32), "fork")
	t.Logf("fork probe: exit=%d stdout=%q stderr=%q", process.ExitCode, process.Stdout, tail(process.Stderr, 300))
	var started, failed int
	for _, line := range strings.Split(process.Stdout, "\n") {
		if strings.HasPrefix(line, "fork started=") {
			_, _ = fmtSscan(line, &started, &failed)
		}
	}
	if failed == 0 || started >= 32 {
		t.Fatalf("fork bomb was not bounded by TasksMax=32: started=%d failed=%d", started, failed)
	}
	time.Sleep(500 * time.Millisecond)
	if n := pgrepCount("/scanbin/sandboxprobe-test sleep"); n != 0 {
		t.Fatalf("%d fork-probe children survived scan completion", n)
	}
	if left := scopesLeft(t); len(left) != 0 {
		t.Fatalf("scopes leaked after fork probe: %v", left)
	}
}

func fmtSscan(line string, started, failed *int) (int, error) {
	fields := strings.Fields(line)
	for _, f := range fields {
		if v, ok := strings.CutPrefix(f, "started="); ok {
			*started, _ = strconv.Atoi(v)
		}
		if v, ok := strings.CutPrefix(f, "failed="); ok {
			*failed, _ = strconv.Atoi(v)
		}
	}
	return 0, nil
}

func TestSandboxCancellationAndTimeoutReapEverything(t *testing.T) {
	sandboxTestEnv(t)
	beforeSlirp := pgrepExact("slirp4netns")
	for name, mk := range map[string]func() (context.Context, context.CancelFunc){
		"cancel": func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(2*time.Second, cancel)
			return ctx, cancel
		},
		"deadline": func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 2*time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := mk()
			defer cancel()
			started := time.Now()
			process := runProbe(t, ctx, probePolicy(256, 64), "sleep", "60", "child")
			elapsed := time.Since(started)
			if elapsed > 15*time.Second {
				t.Fatalf("termination took %s", elapsed)
			}
			if process.ExitCode == 0 && process.Err == nil {
				t.Fatalf("cancelled process reported success: %+v", process)
			}
			time.Sleep(500 * time.Millisecond)
			if n := pgrepCount("/scanbin/sandboxprobe-test sleep"); n != 0 {
				t.Fatalf("%d sandboxed sleepers survived", n)
			}
			if n := pgrepExact("hexu-sandbox"); n != 0 {
				t.Fatalf("%d hexu-sandbox supervisors survived", n)
			}
			if n := pgrepExact("slirp4netns"); n > beforeSlirp {
				t.Fatalf("slirp4netns leaked: before=%d after=%d", beforeSlirp, n)
			}
			if left := scopesLeft(t); len(left) != 0 {
				t.Fatalf("scopes leaked: %v", left)
			}
		})
	}
}

func TestSandboxRejectsMissingResourceLimits(t *testing.T) {
	for name, policy := range map[string]scancontract.IsolationPolicy{
		"missing_mem_pids": {NetworkPolicy: "controlled-egress", AllowedEgress: []string{"api.osv.dev"}, MaxCPUMillicores: 1000, MaxDiskMiB: 128},
		"missing_cpu":      {NetworkPolicy: "controlled-egress", AllowedEgress: []string{"api.osv.dev"}, MaxMemoryMiB: 256, MaxPIDs: 64, MaxDiskMiB: 128},
		"missing_disk":     {NetworkPolicy: "controlled-egress", AllowedEgress: []string{"api.osv.dev"}, MaxMemoryMiB: 256, MaxPIDs: 64, MaxCPUMillicores: 1000},
	} {
		t.Run(name, func(t *testing.T) {
			process := runProbe(t, context.Background(), policy, "noop")
			if process.Err == nil || process.ExitCode == 0 {
				t.Fatalf("sandbox accepted unsafe policy %s: %+v", name, process)
			}
		})
	}
}

func TestSandboxDiskQuotaBoundsWorkspace(t *testing.T) {
	policy := scancontract.IsolationPolicy{
		NetworkPolicy:    "none",
		MaxMemoryMiB:     256,
		MaxPIDs:          64,
		MaxCPUMillicores: 1000,
		MaxDiskMiB:       32,
	}
	process := runProbe(t, context.Background(), policy, "disk")
	if process.ExitCode != 0 || process.Err != nil || process.OOMKilled {
		t.Fatalf("disk quota probe failed unexpectedly: %+v", process)
	}
	t.Logf("disk probe output: %s", strings.TrimSpace(process.Stdout))
	writtenMiB := -1
	for _, f := range strings.Fields(process.Stdout) {
		if v, ok := strings.CutPrefix(f, "written_mib="); ok {
			writtenMiB, _ = strconv.Atoi(v)
		}
	}
	if writtenMiB < 16 || writtenMiB > 34 {
		t.Fatalf("tmpfs disk quota wrote %d MiB, want [16, 34] under MaxDiskMiB=32", writtenMiB)
	}
	if !strings.Contains(strings.ToLower(process.Stdout), "no space left on device") {
		t.Fatalf("disk quota error did not report ENOSPC: %q", process.Stdout)
	}
	if left := scopesLeft(t); len(left) != 0 {
		t.Fatalf("scopes leaked after disk probe: %v", left)
	}
}

func TestSandboxCPUQuotaThrottlesScanner(t *testing.T) {
	policy := scancontract.IsolationPolicy{
		NetworkPolicy:    "none",
		MaxMemoryMiB:     256,
		MaxPIDs:          64,
		MaxCPUMillicores: 200,
		MaxDiskMiB:       64,
	}
	process := runProbe(t, context.Background(), policy, "cpu", "1500")
	if process.ExitCode != 0 || process.Err != nil {
		t.Fatalf("cpu quota probe failed: %+v", process)
	}
	t.Logf("cpu probe output: %s", strings.TrimSpace(process.Stdout))
	wallMs, cpuMs := int64(-1), int64(-1)
	for _, f := range strings.Fields(process.Stdout) {
		if v, ok := strings.CutPrefix(f, "wall_ms="); ok {
			wallMs, _ = strconv.ParseInt(v, 10, 64)
		}
		if v, ok := strings.CutPrefix(f, "cpu_ms="); ok {
			cpuMs, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if wallMs < 1400 || cpuMs < 0 || cpuMs > 650 {
		t.Fatalf("cpu quota did not throttle busy goroutines as expected: wall_ms=%d cpu_ms=%d", wallMs, cpuMs)
	}
	if left := scopesLeft(t); len(left) != 0 {
		t.Fatalf("scopes leaked after cpu probe: %v", left)
	}
}

func pgrepExact(name string) int {
	out, err := exec.Command("pgrep", "-x", name).Output()
	if err != nil {
		return 0
	}
	return len(strings.Fields(string(out)))
}

func TestSandboxReportsOOMKill(t *testing.T) {
	process := runProbe(t, context.Background(), probePolicy(64, 128), "memory")
	if !process.OOMKilled {
		t.Fatalf("cgroup OOM kill was not reported: %+v", process)
	}
	if left := scopesLeft(t); len(left) != 0 {
		t.Fatalf("failed OOM scope was not reset: %v", left)
	}
}

func TestSandboxPreflight(t *testing.T) {
	sandbox, _ := sandboxTestEnv(t)
	if err := preflightSandbox(context.Background(), Config{SandboxPath: sandbox}); err != nil {
		t.Fatalf("preflight failed on a prepared host: %v", err)
	}
	if err := preflightSandbox(context.Background(), Config{SandboxPath: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("preflight accepted a missing sandbox supervisor")
	}
}

func TestSandboxOfflineNetworkHasNoProxyOrUplink(t *testing.T) {
	policy := scancontract.IsolationPolicy{NetworkPolicy: "none", MaxMemoryMiB: 512, MaxPIDs: 128, MaxCPUMillicores: 1000, MaxDiskMiB: 256}
	process := runProbe(t, context.Background(), policy, "isolation", "1")
	if process.ExitCode != 0 || process.Err != nil {
		t.Fatalf("offline probe failed: %+v", process)
	}
	r := parseProbe(t, process.Stdout)
	for _, name := range []string{"tcp_external_ip", "tcp_external_ip_alt", "tcp_slirp_dns", "tcp_metadata", "udp_dns_slirp", "udp_dns_public", "dns_lookup"} {
		if got, ok := r[name]; !ok {
			t.Errorf("offline probe did not report %s", name)
		} else if got.OK {
			t.Errorf("%s was permitted with network_policy=none: %s", name, got.Detail)
		}
	}
	for _, proxyName := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if strings.Contains(","+r["env_names"].Detail+",", ","+proxyName+",") {
			t.Errorf("offline sandbox unexpectedly exported %s; env=%s", proxyName, r["env_names"].Detail)
		}
	}
}
