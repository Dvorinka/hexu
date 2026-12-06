package scanworker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dvorinka/hexu/internal/scancontract"
)

type sandboxReadyMessage struct {
	PID int `json:"pid"`
}

type synchronizedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *synchronizedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *synchronizedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func lookPathAny(names ...string) (string, error) {
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("required executable unavailable: %s", strings.Join(names, ", "))
}

func waitForSandboxReady(ctx context.Context, reader *os.File) (sandboxReadyMessage, error) {
	type result struct {
		message sandboxReadyMessage
		err     error
	}
	ch := make(chan result, 1)
	go func() {
		var message sandboxReadyMessage
		line, err := bufio.NewReader(reader).ReadString('\n')
		if err == nil {
			err = json.Unmarshal([]byte(line), &message)
		}
		ch <- result{message: message, err: err}
	}()
	select {
	case <-ctx.Done():
		return sandboxReadyMessage{}, ctx.Err()
	case <-time.After(20 * time.Second):
		return sandboxReadyMessage{}, fmt.Errorf("timed out waiting for sandbox supervisor readiness after 20s readiness budget")
	case result := <-ch:
		if result.err != nil {
			return sandboxReadyMessage{}, fmt.Errorf("read sandbox readiness: %w", result.err)
		}
		if result.message.PID <= 0 {
			return sandboxReadyMessage{}, fmt.Errorf("sandbox readiness carried invalid pid %d", result.message.PID)
		}
		return result.message, nil
	}
}

func waitForSlirpReady(ctx context.Context, output *synchronizedBuffer, done <-chan error) error {
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	for {
		if strings.Contains(output.String(), "sent tapfd=") {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			return fmt.Errorf("slirp4netns exited before network readiness: %v", err)
		case <-deadline.C:
			return fmt.Errorf("timed out waiting for slirp4netns readiness: %s", tail(output.String(), 500))
		case <-ticker.C:
		}
	}
}

func resolveSandboxPath(configured string) (string, error) {
	if configured != "" {
		info, err := os.Stat(configured)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("sandbox supervisor %s is not an executable regular file", configured)
		}
		return configured, nil
	}
	if exe, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(exe), "hexu-sandbox")
		if info, statErr := os.Stat(sibling); statErr == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return sibling, nil
		}
	}
	sandbox, err := lookPathAny("hexu-sandbox")
	if err != nil {
		return "", fmt.Errorf("sandbox supervisor unavailable: %w", err)
	}
	info, err := os.Stat(sandbox)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("sandbox supervisor %s is not an executable regular file", sandbox)
	}
	return sandbox, nil
}

func cpuQuotaProperty(millicores int) string {
	if millicores%10 == 0 {
		return fmt.Sprintf("CPUQuota=%d%%", millicores/10)
	}
	return fmt.Sprintf("CPUQuota=%.1f%%", float64(millicores)/10.0)
}

// preflightSandbox proves the prerequisites exist and that unprivileged
// namespaces and cgroup scopes actually work before a worker may claim scans.
// It never falls back to development execution.
func preflightSandbox(ctx context.Context, cfg Config) error {
	for _, name := range []string{"podman", "unshare", "slirp4netns", "bwrap", "systemd-run", "systemctl", "nft", "ip"} {
		if _, err := lookPathAny(name, "/usr/sbin/"+name, "/usr/bin/"+name); err != nil {
			return err
		}
	}
	if _, err := resolveSandboxPath(cfg.SandboxPath); err != nil {
		return err
	}
	if _, err := os.Stat("/etc/ssl/certs/ca-certificates.crt"); err != nil {
		return fmt.Errorf("CA certificate bundle prerequisite missing: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	systemdRun, _ := lookPathAny("systemd-run")
	if out, err := exec.CommandContext(probeCtx, systemdRun, "--user", "--scope", "--quiet", "-p", "MemoryMax=64M", "-p", "TasksMax=16", "-p", "CPUQuota=10%", "true").CombinedOutput(); err != nil {
		return fmt.Errorf("systemd user scope with memory/task/cpu limits unavailable: %w: %s", err, strings.TrimSpace(string(out)))
	}
	podman, _ := lookPathAny("podman")
	if out, err := exec.CommandContext(probeCtx, podman, "unshare", "true").CombinedOutput(); err != nil {
		return fmt.Errorf("rootless user namespace unavailable: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func terminateProcessGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	_ = cmd.Process.Kill()
}

// executeSandboxedProcess runs the scanner through the bubblewrap network
// sandbox inside a transient systemd user scope with MemoryMax, MemorySwapMax=0,
// TasksMax, and CPUQuota, plus bounded tmpfs workspace disk quota derived from
// the leased isolation policy.
func executeSandboxedProcess(ctx context.Context, cfg Config, argv []string, workspaceRoot, outputFile string, outputCap int64, policy scancontract.IsolationPolicy, engineData string, scannerEnv []string) processResult {
	if len(argv) == 0 {
		return processResult{ExitCode: -1, Err: errors.New("empty process argv")}
	}
	proxyPort := 0
	controlledEgress := policy.NetworkPolicy == "controlled-egress"
	switch policy.NetworkPolicy {
	case "controlled-egress":
		proxyCtx, stopProxy := context.WithCancel(context.Background())
		defer stopProxy()
		proxy, err := startEgressProxy(proxyCtx, policy.AllowedEgress)
		if err != nil {
			return processResult{ExitCode: -1, Err: fmt.Errorf("start egress proxy: %w", err)}
		}
		defer func() { _ = proxy.Close() }()
		_, proxyPortText, err := net.SplitHostPort(proxy.Addr())
		if err != nil {
			return processResult{ExitCode: -1, Err: fmt.Errorf("parse egress proxy address: %w", err)}
		}
		proxyPort, err = strconv.Atoi(proxyPortText)
		if err != nil {
			return processResult{ExitCode: -1, Err: fmt.Errorf("parse egress proxy port: %w", err)}
		}
	case "none", "artifact-only":
		// No uplink and no proxy are created. Loopback remains available inside
		// the network namespace; all output is default-drop in hexu-sandbox.
	default:
		return processResult{ExitCode: -1, Err: fmt.Errorf("unsupported sandbox network policy %q", policy.NetworkPolicy)}
	}

	podman, err := lookPathAny("podman")
	if err != nil {
		return processResult{ExitCode: -1, Err: err}
	}
	unshare, err := lookPathAny("unshare", "/usr/bin/unshare")
	if err != nil {
		return processResult{ExitCode: -1, Err: err}
	}
	slirp := ""
	if controlledEgress {
		slirp, err = lookPathAny("slirp4netns")
		if err != nil {
			return processResult{ExitCode: -1, Err: err}
		}
	}
	sandbox, err := resolveSandboxPath(cfg.SandboxPath)
	if err != nil {
		return processResult{ExitCode: -1, Err: err}
	}

	systemdRun, err := lookPathAny("systemd-run")
	if err != nil {
		return processResult{ExitCode: -1, Err: fmt.Errorf("cgroup scope backend unavailable: %w", err)}
	}
	systemctl, err := lookPathAny("systemctl")
	if err != nil {
		return processResult{ExitCode: -1, Err: fmt.Errorf("cgroup scope backend unavailable: %w", err)}
	}
	if policy.MaxMemoryMiB < 16 || policy.MaxPIDs < 8 || policy.MaxCPUMillicores < 100 || policy.MaxDiskMiB < 16 {
		return processResult{ExitCode: -1, Err: fmt.Errorf("isolation policy resource limits are missing or unsafe (memory=%d MiB pids=%d cpu=%d mcores disk=%d MiB)", policy.MaxMemoryMiB, policy.MaxPIDs, policy.MaxCPUMillicores, policy.MaxDiskMiB)}
	}
	var unitSuffix [8]byte
	if _, err := rand.Read(unitSuffix[:]); err != nil {
		return processResult{ExitCode: -1, Err: fmt.Errorf("generate scope name: %w", err)}
	}
	unit := "hexu-scan-" + hex.EncodeToString(unitSuffix[:])
	// Always reap whatever remains in the scope, including on success.
	defer func() {
		_ = exec.Command(systemctl, "--user", "kill", "--signal=SIGKILL", unit+".scope").Run()
		_ = exec.Command(systemctl, "--user", "reset-failed", unit+".scope").Run()
	}()

	resolvedEngine, err := exec.LookPath(cfg.EnginePath)
	if err != nil {
		return processResult{ExitCode: -1, Err: fmt.Errorf("scanner engine unavailable for sandbox: %w", err)}
	}
	enginePath, err := filepath.Abs(resolvedEngine)
	if err != nil {
		return processResult{ExitCode: -1, Err: fmt.Errorf("resolve scanner engine path: %w", err)}
	}

	supervisorArgv := []string{
		"--user", "--scope", "--quiet", "--unit=" + unit,
		"-p", "MemoryMax=" + strconv.Itoa(policy.MaxMemoryMiB) + "M",
		"-p", "MemorySwapMax=0",
		"-p", "TasksMax=" + strconv.Itoa(policy.MaxPIDs),
		"-p", cpuQuotaProperty(policy.MaxCPUMillicores),
		podman, "unshare", unshare, "--net", "--mount", sandbox,
		"--workspace=" + workspaceRoot,
		"--engine=" + enginePath,
		"--proxy-port=" + strconv.Itoa(proxyPort),
		"--max-disk-mib=" + strconv.Itoa(policy.MaxDiskMiB),
	}
	if outputFile != "" {
		maxOut := policy.MaxOutputBytes
		if policy.MaxArtifactBytes > 0 && (maxOut <= 0 || policy.MaxArtifactBytes < maxOut) {
			maxOut = policy.MaxArtifactBytes
		}
		if maxOut <= 0 {
			maxOut = outputCap
		}
		supervisorArgv = append(supervisorArgv,
			"--output-file="+outputFile,
			"--max-output-bytes="+strconv.FormatInt(maxOut, 10),
		)
	}
	if engineData != "" {
		resolvedData, err := filepath.Abs(engineData)
		if err != nil {
			return processResult{ExitCode: -1, Err: fmt.Errorf("resolve engine data path: %w", err)}
		}
		supervisorArgv = append(supervisorArgv, "--engine-data="+resolvedData)
	}
	for _, entry := range scannerEnv {
		supervisorArgv = append(supervisorArgv, "--setenv="+entry)
	}
	supervisorArgv = append(supervisorArgv, "--")
	supervisorArgv = append(supervisorArgv, argv...)
	cmd := exec.Command(systemdRun, supervisorArgv...)
	cmd.Dir = workspaceRoot
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stdout, stderr cappedBuffer
	stdout.limit = outputCap
	stderr.limit = outputCap
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	readyReader, readyWriter, err := os.Pipe()
	if err != nil {
		return processResult{ExitCode: -1, Err: err}
	}
	defer func() { _ = readyReader.Close() }()
	cmd.ExtraFiles = []*os.File{readyWriter}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = readyWriter.Close()
		return processResult{ExitCode: -1, Err: err}
	}
	if err := cmd.Start(); err != nil {
		_ = readyWriter.Close()
		return processResult{ExitCode: -1, Err: fmt.Errorf("start sandbox supervisor: %w", err)}
	}
	_ = readyWriter.Close()
	killDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			terminateProcessGroup(cmd)
		case <-killDone:
		}
	}()
	finish := func() {
		close(killDone)
	}

	ready, readyErr := waitForSandboxReady(ctx, readyReader)
	if readyErr != nil {
		terminateProcessGroup(cmd)
		_ = cmd.Wait()
		finish()
		return processResult{ExitCode: -1, Err: readyErr, ContextErr: ctx.Err(), Stdout: stdout.String(), Stderr: stderr.String(), OutputCapped: stdout.exceeded || stderr.exceeded}
	}

	var slirpCmd *exec.Cmd
	var slirpDone chan error
	if controlledEgress {
		slirpCmd = exec.Command(slirp, "--configure", "--mtu", "65520", strconv.Itoa(ready.PID), "tap0")
		slirpCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		slirpOutput := &synchronizedBuffer{}
		slirpCmd.Stdout = slirpOutput
		slirpCmd.Stderr = slirpOutput
		if err := slirpCmd.Start(); err != nil {
			terminateProcessGroup(cmd)
			_ = cmd.Wait()
			finish()
			return processResult{ExitCode: -1, Err: fmt.Errorf("start slirp4netns: %w", err), Stdout: stdout.String(), Stderr: stderr.String()}
		}
		slirpDone = make(chan error, 1)
		go func() { slirpDone <- slirpCmd.Wait() }()
		if err := waitForSlirpReady(ctx, slirpOutput, slirpDone); err != nil {
			terminateProcessGroup(slirpCmd)
			terminateProcessGroup(cmd)
			_ = cmd.Wait()
			finish()
			return processResult{ExitCode: -1, Err: err, ContextErr: ctx.Err(), Stdout: stdout.String(), Stderr: stderr.String()}
		}
	}
	if _, err := stdin.Write([]byte{1}); err != nil {
		if slirpCmd != nil {
			terminateProcessGroup(slirpCmd)
		}
		terminateProcessGroup(cmd)
		_ = cmd.Wait()
		finish()
		return processResult{ExitCode: -1, Err: fmt.Errorf("release sandbox after network readiness: %w", err), Stdout: stdout.String(), Stderr: stderr.String()}
	}
	_ = stdin.Close()

	err = cmd.Wait()
	finish()
	// The scope is intentionally not --collect'ed: an OOM-killed scope stays
	// failed with Result=oom-kill until the deferred reset-failed above.
	oomKilled := false
	if out, showErr := exec.Command(systemctl, "--user", "show", "--property=Result", "--value", unit+".scope").Output(); showErr == nil {
		oomKilled = strings.TrimSpace(string(out)) == "oom-kill"
	}
	if slirpCmd != nil {
		terminateProcessGroup(slirpCmd)
		select {
		case slirpErr := <-slirpDone:
			_ = slirpErr // already terminated; receive only reaps the goroutine
		case <-time.After(2 * time.Second):
		}
	}
	result := processResult{
		ExitCode:     0,
		OutputCapped: stdout.exceeded || stderr.exceeded,
		OOMKilled:    oomKilled,
		Err:          err,
		ContextErr:   ctx.Err(),
		Stdout:       stdout.String(),
		Stderr:       stderr.String(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
		} else {
			result.ExitCode = -1
		}
	}
	if result.ExitCode == -1 && result.Err != nil && strings.TrimSpace(result.Stderr) == "" {
		result.Stderr = result.Err.Error()
	}
	return result
}
