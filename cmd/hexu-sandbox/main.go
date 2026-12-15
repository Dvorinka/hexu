// hexu-sandbox is the trusted pre-scanner namespace supervisor. It mounts a
// disk-bounded noexec tmpfs workspace, installs namespace-local egress rules,
// attaches a seccomp BPF filter, and executes the scanner through bubblewrap.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const outputOversizeExitCode = 71

var errOutputTooLarge = errors.New("sandbox output exceeded max output bytes")

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "hexu-sandbox:", err)
		os.Exit(70)
	}
}

func validOutputFilename(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00")
}

func run(args []string) error {
	var workspace, engine, proxyPortText, maxDiskText, outputFile, maxOutputText, engineData string
	scannerEnv := []string{}
	seen := map[string]bool{}
	separator := -1
	for i, arg := range args {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator < 0 {
		return fmt.Errorf("scanner argv separator -- is required")
	}
	scannerArgv := append([]string(nil), args[separator+1:]...)
	for i := 0; i < separator; i++ {
		switch {
		case strings.HasPrefix(args[i], "--workspace="):
			workspace = strings.TrimPrefix(args[i], "--workspace=")
			seen["workspace"] = true
		case strings.HasPrefix(args[i], "--engine="):
			engine = strings.TrimPrefix(args[i], "--engine=")
			seen["engine"] = true
		case strings.HasPrefix(args[i], "--proxy-port="):
			proxyPortText = strings.TrimPrefix(args[i], "--proxy-port=")
			seen["proxy-port"] = true
		case strings.HasPrefix(args[i], "--max-disk-mib="):
			maxDiskText = strings.TrimPrefix(args[i], "--max-disk-mib=")
			seen["max-disk-mib"] = true
		case strings.HasPrefix(args[i], "--output-file="):
			outputFile = strings.TrimPrefix(args[i], "--output-file=")
			seen["output-file"] = true
		case strings.HasPrefix(args[i], "--max-output-bytes="):
			maxOutputText = strings.TrimPrefix(args[i], "--max-output-bytes=")
			seen["max-output-bytes"] = true
		case strings.HasPrefix(args[i], "--engine-data="):
			engineData = strings.TrimPrefix(args[i], "--engine-data=")
			seen["engine-data"] = true
		case strings.HasPrefix(args[i], "--setenv="):
			scannerEnv = append(scannerEnv, strings.TrimPrefix(args[i], "--setenv="))
		default:
			return fmt.Errorf("unknown hexu-sandbox argument %q", args[i])
		}
	}
	for _, required := range []string{"workspace", "engine", "proxy-port", "max-disk-mib"} {
		if !seen[required] {
			return fmt.Errorf("--%s is required", required)
		}
	}
	if len(scannerArgv) == 0 {
		return fmt.Errorf("scanner argv is empty")
	}
	proxyPort, err := strconv.Atoi(proxyPortText)
	if err != nil || proxyPort < 0 || proxyPort > 65535 {
		return fmt.Errorf("proxy port %q is invalid", proxyPortText)
	}
	maxDiskMiB, err := strconv.Atoi(maxDiskText)
	if err != nil || maxDiskMiB < 16 || maxDiskMiB > 65536 {
		return fmt.Errorf("max-disk-mib %q must be between 16 and 65536", maxDiskText)
	}
	var maxOutputBytes int64
	if outputFile != "" {
		if !validOutputFilename(outputFile) {
			return fmt.Errorf("output-file %q must be a bare filename", outputFile)
		}
		if !seen["max-output-bytes"] {
			return fmt.Errorf("--max-output-bytes is required when --output-file is set")
		}
		maxOutputBytes, err = strconv.ParseInt(maxOutputText, 10, 64)
		if err != nil || maxOutputBytes <= 0 {
			return fmt.Errorf("max-output-bytes %q must be positive", maxOutputText)
		}
	} else if seen["max-output-bytes"] {
		maxOutputBytes, err = strconv.ParseInt(maxOutputText, 10, 64)
		if err != nil || maxOutputBytes < 0 {
			return fmt.Errorf("max-output-bytes %q is invalid", maxOutputText)
		}
	}
	if !filepath.IsAbs(workspace) || strings.Contains(workspace, "\x00") || !filepath.IsAbs(engine) || strings.Contains(engine, "\x00") {
		return fmt.Errorf("workspace and engine must be absolute NUL-free paths")
	}
	if info, err := os.Stat(workspace); err != nil || !info.IsDir() {
		return fmt.Errorf("workspace is not an accessible directory: %v", err)
	}
	if info, err := os.Stat(engine); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("engine is not an accessible regular file: %v", err)
	}
	if engineData != "" {
		if !filepath.IsAbs(engineData) || strings.Contains(engineData, "\x00") {
			return fmt.Errorf("engine data must be an absolute NUL-free path")
		}
		if info, err := os.Stat(engineData); err != nil || !info.IsDir() {
			return fmt.Errorf("engine data is not an accessible directory: %v", err)
		}
	}
	if len(scannerEnv) > 16 {
		return fmt.Errorf("too many scanner environment entries")
	}
	for _, entry := range scannerEnv {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || !validEnvKey(key) || len(value) > 512 || strings.ContainsAny(value, "\x00") {
			return fmt.Errorf("scanner environment entry %q is invalid", key)
		}
	}
	if _, err := os.Stat("/etc/ssl/certs/ca-certificates.crt"); err != nil {
		return fmt.Errorf("CA certificate bundle prerequisite missing: %w", err)
	}

	stageDir, hasInput, err := mountBoundedWorkspace(workspace, maxDiskMiB)
	if err != nil {
		return err
	}
	if err := runTrusted("/usr/sbin/ip", nil, "link", "set", "lo", "up"); err != nil {
		return err
	}
	if err := installEgressRules(proxyPort); err != nil {
		return err
	}

	ready := os.NewFile(3, "sandbox-ready")
	if ready == nil {
		return fmt.Errorf("sandbox ready fd 3 is unavailable")
	}
	if err := jsonEncodePID(ready, os.Getpid()); err != nil {
		_ = ready.Close()
		return fmt.Errorf("write sandbox readiness: %w", err)
	}
	_ = ready.Close()
	var proceed [1]byte
	if _, err := os.Stdin.Read(proceed[:]); err != nil {
		return fmt.Errorf("wait for network readiness: %w", err)
	}

	bwrap, err := executable("bwrap", "/usr/bin/bwrap")
	if err != nil {
		return err
	}
	engineName := filepath.Base(engine)
	if engineName == "" || engineName == "." || engineName == ".." || strings.ContainsAny(engineName, "\x00/\\") {
		return fmt.Errorf("scanner argv zero is not a usable engine name")
	}
	seccompBPF, err := buildSeccompBPF()
	if err != nil {
		return err
	}
	seccompR, seccompW, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create seccomp pipe: %w", err)
	}
	if _, err := seccompW.Write(seccompBPF); err != nil {
		_ = seccompR.Close()
		_ = seccompW.Close()
		return fmt.Errorf("write seccomp bpf: %w", err)
	}
	if err := seccompW.Close(); err != nil {
		_ = seccompR.Close()
		return fmt.Errorf("close seccomp write pipe: %w", err)
	}
	defer func() { _ = seccompR.Close() }()

	shimmed, err := installMaxUserNamespacesShim(stageDir)
	if err != nil {
		return err
	}
	engineMount := "/scanbin/" + engineName
	scannerArgv[0] = engineMount
	argv := []string{
		"--unshare-all", "--share-net", "--unshare-user", "--uid", "1000", "--gid", "1000",
		"--cap-drop", "ALL",
		"--seccomp", "3",
	}
	argv = append(argv, usernsDisableFlags(shimmed)...)
	argv = append(argv,
		"--die-with-parent", "--new-session", "--hostname", "hexu-scan",
		"--ro-bind", engine, engineMount,
		"--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs",
		"--bind", stageDir, "/work",
	)
	if hasInput {
		argv = append(argv, "--ro-bind", filepath.Join(workspace, "input"), "/work/input")
	}
	if engineData != "" {
		argv = append(argv, "--ro-bind", engineData, "/engine-data")
	}
	argv = append(argv,
		"--proc", "/proc", "--dev", "/dev", "--remount-ro", "/", "--chdir", "/work", "--clearenv",
		"--setenv", "HOME", "/work",
		"--setenv", "TMPDIR", "/work/tmp",
	)
	if proxyPort != 0 {
		proxy := "http://10.0.2.2:" + strconv.Itoa(proxyPort)
		argv = append(argv,
			"--setenv", "HTTPS_PROXY", proxy,
			"--setenv", "https_proxy", proxy,
			"--setenv", "HTTP_PROXY", proxy,
			"--setenv", "http_proxy", proxy,
		)
	}
	argv = append(argv, "--setenv", "SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
	for _, entry := range scannerEnv {
		key, value, _ := strings.Cut(entry, "=")
		argv = append(argv, "--setenv", key, value)
	}
	argv = append(argv, scannerArgv...)
	cmd := exec.Command(bwrap, argv...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = nil
	cmd.ExtraFiles = []*os.File{seccompR}

	exitCode := 0
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			exitCode = exit.ExitCode()
		} else {
			return fmt.Errorf("execute sandboxed scanner: %w", err)
		}
	}
	if outputFile != "" {
		err := copyBoundedOutput(filepath.Join(stageDir, outputFile), filepath.Join(workspace, outputFile), maxOutputBytes)
		if errors.Is(err, errOutputTooLarge) {
			fmt.Fprintln(os.Stderr, "hexu-sandbox:", err)
			os.Exit(outputOversizeExitCode)
		}
		if err != nil {
			return err
		}
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
	return nil
}

// installMaxUserNamespacesShim keeps bubblewrap ≥0.12 usable in nested
// containers (LXC / Docker-in-Docker) where /proc/sys is masked read-only
// and owned by the parent user namespace: bwrap opens
// /proc/sys/user/max_user_namespaces read-write during startup and aborts
// with "cannot open ... Read-only file system" even though it only needs
// the value to decide user-namespace availability. When the sysctl is not
// already writable, bind-mount a copy carrying the live value over it
// inside this supervisor's private mount namespace and report shimmed=true.
// On normal hosts the probe succeeds and nothing is mounted.
func installMaxUserNamespacesShim(stageDir string) (bool, error) {
	const path = "/proc/sys/user/max_user_namespaces"
	probe, err := os.OpenFile(path, os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err == nil {
		_ = probe.Close()
		return false, nil
	}
	if !errors.Is(err, syscall.EROFS) && !errors.Is(err, syscall.EACCES) && !errors.Is(err, syscall.EPERM) {
		return false, fmt.Errorf("open %s read-write: %w", path, err)
	}
	value, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read %s for bubblewrap shim: %w", path, err)
	}
	shim := filepath.Join(stageDir, "max_user_namespaces")
	if err := os.WriteFile(shim, value, 0o644); err != nil {
		return false, fmt.Errorf("write bubblewrap user namespaces shim: %w", err)
	}
	if err := syscall.Mount(shim, path, "", syscall.MS_BIND, ""); err != nil {
		return false, fmt.Errorf("bind writable %s shim: %w", path, err)
	}
	// The bind keeps the inode alive; unlink so the sandboxed scanner
	// (which sees stageDir as /work) cannot tamper with it.
	_ = os.Remove(shim)
	return true, nil
}

// usernsDisableFlags returns the bwrap flags that assert bubblewrap must
// not create its own user namespace (the podman-unshare layer already
// provided one). They are dropped only when the max_user_namespaces shim
// was installed: with --disable-userns, bwrap 0.12 checks the sysctl
// after mounting its own /proc, where the shim bind is covered and the
// masked read-only file aborts startup. Without the flags bwrap checks
// pre-pivot against the shim and creates one additional rootless user
// namespace inside the podman one; the podman layer itself is
// unconditional in the supervisor argv chain, so fail-closed posture is
// preserved.
func usernsDisableFlags(shimmed bool) []string {
	if shimmed {
		return nil
	}
	return []string{"--disable-userns", "--assert-userns-disabled"}
}

func validEnvKey(key string) bool {
	if key == "" || len(key) > 128 {
		return false
	}
	for i, r := range key {
		if r == '_' || (r >= 'A' && r <= 'Z') {
			continue
		}
		if i > 0 && r >= '0' && r <= '9' {
			continue
		}
		return false
	}
	return true
}

func jsonEncodePID(w io.Writer, pid int) error {
	_, err := fmt.Fprintf(w, "{\"pid\":%d}\n", pid)
	return err
}

// mountBoundedWorkspace creates a size-limited, noexec/nosuid/nodev tmpfs
// staging directory inside this supervisor's private mount namespace and binds
// it into bubblewrap as /work. Host workspace/input (if present) stays outside
// the tmpfs and is mounted read-only over /work/input.
func mountBoundedWorkspace(workspace string, maxDiskMiB int) (string, bool, error) {
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return "", false, fmt.Errorf("make mounts private: %w", err)
	}
	stageDir := filepath.Join(workspace, ".sandbox-work")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return "", false, fmt.Errorf("create sandbox workspace stage: %w", err)
	}
	flags := uintptr(syscall.MS_NOEXEC | syscall.MS_NOSUID | syscall.MS_NODEV)
	opts := fmt.Sprintf("size=%dm,mode=0700", maxDiskMiB)
	if err := syscall.Mount("tmpfs", stageDir, "tmpfs", flags, opts); err != nil {
		return "", false, fmt.Errorf("mount bounded tmpfs workspace: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(stageDir, "tmp"), 0o700); err != nil {
		return "", false, fmt.Errorf("create scanner temp directory: %w", err)
	}
	hasInput := false
	if info, err := os.Stat(filepath.Join(workspace, "input")); err == nil && info.IsDir() {
		hasInput = true
		if err := os.MkdirAll(filepath.Join(stageDir, "input"), 0o700); err != nil {
			return "", false, fmt.Errorf("create sandbox input mountpoint: %w", err)
		}
	}
	return stageDir, hasInput, nil
}

func copyBoundedOutput(src, dst string, maxBytes int64) error {
	f, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("open sandbox output: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat sandbox output: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("sandbox output %s is not a regular file", filepath.Base(src))
	}
	if info.Size() > maxBytes {
		return errOutputTooLarge
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".sandbox-out-*")
	if err != nil {
		return fmt.Errorf("create host output staging file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	written, err := io.Copy(tmp, io.LimitReader(f, maxBytes+1))
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("copy sandbox output: %w", err)
	}
	if written > maxBytes {
		_ = tmp.Close()
		return errOutputTooLarge
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close staged sandbox output: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("commit sandbox output: %w", err)
	}
	cleanupTmp = false
	return nil
}

func installEgressRules(proxyPort int) error {
	port := strconv.Itoa(proxyPort)
	rules := [][]string{
		{"add", "table", "inet", "hexuscan"},
		{"add", "chain", "inet", "hexuscan", "output", "{ type filter hook output priority 0; policy drop; }"},
		{"add", "rule", "inet", "hexuscan", "output", "oifname", "lo", "accept"},
	}
	if proxyPort != 0 {
		rules = append(rules, []string{"add", "rule", "inet", "hexuscan", "output", "ip", "daddr", "10.0.2.2", "tcp", "dport", port, "accept"})
	}
	for _, rule := range rules {
		if err := runTrusted("/usr/sbin/nft", nil, rule...); err != nil {
			return err
		}
	}
	return nil
}

func executable(name string, candidates ...string) (string, error) {
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	if path, err := exec.LookPath(name); err == nil {
		return path, nil
	}
	return "", fmt.Errorf("required sandbox executable %s is unavailable", name)
}

func runTrusted(path string, env []string, args ...string) error {
	cmd := exec.Command(path, args...)
	cmd.Env = append([]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}, env...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s failed: %w: %s", path, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}
