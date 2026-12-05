// hexu-sandbox is the trusted pre-scanner namespace supervisor. It installs
// namespace-local egress rules, then executes the scanner through bubblewrap.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

type readyMessage struct {
	PID int `json:"pid"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "hexu-sandbox:", err)
		os.Exit(70)
	}
}

func run(args []string) error {
	var workspace, engine, proxyPortText string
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
		if strings.HasPrefix(args[i], "--workspace=") {
			workspace = strings.TrimPrefix(args[i], "--workspace=")
			seen["workspace"] = true
		} else if strings.HasPrefix(args[i], "--engine=") {
			engine = strings.TrimPrefix(args[i], "--engine=")
			seen["engine"] = true
		} else if strings.HasPrefix(args[i], "--proxy-port=") {
			proxyPortText = strings.TrimPrefix(args[i], "--proxy-port=")
			seen["proxy-port"] = true
		} else {
			return fmt.Errorf("unknown hexu-sandbox argument %q", args[i])
		}
	}
	for _, required := range []string{"workspace", "engine", "proxy-port"} {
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
	if !filepath.IsAbs(workspace) || strings.Contains(workspace, "\x00") || !filepath.IsAbs(engine) || strings.Contains(engine, "\x00") {
		return fmt.Errorf("workspace and engine must be absolute NUL-free paths")
	}
	if info, err := os.Stat(workspace); err != nil || !info.IsDir() {
		return fmt.Errorf("workspace is not an accessible directory: %v", err)
	}
	if info, err := os.Stat(engine); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("engine is not an accessible regular file: %v", err)
	}
	if _, err := os.Stat("/etc/ssl/certs/ca-certificates.crt"); err != nil {
		return fmt.Errorf("CA certificate bundle prerequisite missing: %w", err)
	}

	if err := lockWorkspaceMount(workspace); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(workspace, "tmp"), 0o700); err != nil {
		return fmt.Errorf("create scanner temp directory: %w", err)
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
	if err := json.NewEncoder(ready).Encode(readyMessage{PID: os.Getpid()}); err != nil {
		return fmt.Errorf("write sandbox readiness: %w", err)
	}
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
	engineMount := "/scanbin/" + engineName
	scannerArgv[0] = engineMount
	argv := []string{
		"--unshare-all", "--share-net", "--unshare-user", "--uid", "1000", "--gid", "1000",
		"--disable-userns", "--assert-userns-disabled", "--die-with-parent", "--new-session", "--hostname", "hexu-scan",
		"--ro-bind", engine, engineMount,
		"--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs",
		"--bind", workspace, "/work",
		"--proc", "/proc", "--dev", "/dev", "--remount-ro", "/", "--chdir", "/work", "--clearenv",
		"--setenv", "HOME", "/work",
		"--setenv", "TMPDIR", "/work/tmp",
	}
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
	argv = append(argv, scannerArgv...)
	cmd := exec.Command(bwrap, argv...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = nil
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			os.Exit(exit.ExitCode())
		}
		return fmt.Errorf("execute sandboxed scanner: %w", err)
	}
	return nil
}

// lockWorkspaceMount makes the writable scan workspace noexec/nosuid/nodev in
// this supervisor's private mount namespace; bubblewrap preserves these flags
// when it bind-mounts the workspace as /work.
func lockWorkspaceMount(workspace string) error {
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	if err := syscall.Mount(workspace, workspace, "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind workspace: %w", err)
	}
	flags := uintptr(syscall.MS_REMOUNT | syscall.MS_BIND | syscall.MS_NOEXEC | syscall.MS_NOSUID | syscall.MS_NODEV)
	if err := syscall.Mount("", workspace, "", flags, ""); err != nil {
		return fmt.Errorf("remount workspace noexec: %w", err)
	}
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
