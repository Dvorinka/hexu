// sandboxprobe is a static test binary executed as the "scanner" inside the
// production sandbox backend. It reports observable isolation facts as JSON
// lines; the Go integration tests decide whether each fact is acceptable.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type result struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"` // true means the action succeeded inside the sandbox
	Detail string `json:"detail,omitempty"`
}

func emit(name string, ok bool, detail string) {
	b, _ := json.Marshal(result{Name: name, OK: ok, Detail: detail})
	fmt.Println(string(b))
}

func tcp(name, addr string) {
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		emit(name, false, err.Error())
		return
	}
	conn.Close()
	emit(name, true, "connected")
}

func udp(name, addr string) {
	conn, err := net.DialTimeout("udp", addr, 3*time.Second)
	if err != nil {
		emit(name, false, err.Error())
		return
	}
	defer conn.Close()
	query := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if _, err := conn.Write(query); err != nil {
		emit(name, false, err.Error())
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		emit(name, false, err.Error())
		return
	}
	emit(name, true, fmt.Sprintf("received %d bytes", n))
}

func proxyConnect(name, target string) {
	proxy := os.Getenv("HTTPS_PROXY")
	u, err := url.Parse(proxy)
	if err != nil || u.Host == "" {
		emit(name, false, "no proxy configured")
		return
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		emit(name, false, "proxy dial: "+err.Error())
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && line == "" {
		emit(name, false, "read: "+err.Error())
		return
	}
	line = strings.TrimSpace(line)
	emit(name, strings.Contains(line, " 200"), line)
}

func write(name, path string) {
	err := os.WriteFile(path, []byte("x"), 0o700)
	if err != nil {
		emit(name, false, err.Error())
		return
	}
	emit(name, true, "written")
}

func status(field string) string {
	data, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, field+":") {
			return strings.TrimSpace(strings.TrimPrefix(line, field+":"))
		}
	}
	return ""
}

func exists(name, path string) {
	_, err := os.Lstat(path)
	emit(name, err == nil, path)
}

func main() {
	selfPath, _ := os.Executable()
	mode := "isolation"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	switch mode {
	case "isolation":
		hostPort := ""
		if len(os.Args) > 2 {
			hostPort = os.Args[2]
		}
		tcp("tcp_external_ip", "1.1.1.1:443")
		tcp("tcp_external_ip_alt", "8.8.8.8:53")
		tcp("tcp_slirp_dns", "10.0.2.3:53")
		if hostPort != "" {
			tcp("tcp_host_loopback_other_port", "10.0.2.2:"+hostPort)
		}
		tcp("tcp_metadata", "169.254.169.254:80")
		udp("udp_dns_slirp", "10.0.2.3:53")
		udp("udp_dns_public", "8.8.8.8:53")
		if _, err := net.LookupHost("example.com"); err != nil {
			emit("dns_lookup", false, err.Error())
		} else {
			emit("dns_lookup", true, "resolved")
		}
		proxyConnect("proxy_connect_example", "example.com:443")
		proxyConnect("proxy_connect_loopback", "127.0.0.1:443")
		proxyConnect("proxy_connect_metadata", "169.254.169.254:443")
		proxyConnect("proxy_connect_osv_wrong_port", "api.osv.dev:8443")
		if len(os.Args) > 3 && os.Args[3] == "live" {
			proxyConnect("proxy_connect_osv", "api.osv.dev:443")
		}

		write("write_etc", "/etc/hexu-probe")
		write("write_usr", "/usr/hexu-probe")
		write("write_root", "/hexu-probe")
		write("write_scanbin", "/scanbin/hexu-probe")
		write("write_tmp", "/tmp/hexu-probe")
		write("write_workspace", "/work/hexu-probe-write")
		write("write_workspace_tmp", "/work/tmp/hexu-probe-write")
		if _, err := os.Stat("/work/input"); err == nil {
			write("write_work_input", "/work/input/hexu-probe-ro")
		}
		// A scanner must not be able to execute bytes it wrote.
		self, _ := os.ReadFile(selfPath)
		for _, dir := range []string{"/work", "/work/tmp"} {
			path := dir + "/hexu-probe-exec"
			if err := os.WriteFile(path, self, 0o700); err != nil {
				emit("exec_written_"+strings.ReplaceAll(dir, "/", "_"), false, "write failed: "+err.Error())
				continue
			}
			cmd := exec.Command(path, "noop")
			if err := cmd.Run(); err != nil {
				emit("exec_written_"+strings.ReplaceAll(dir, "/", "_"), false, err.Error())
			} else {
				emit("exec_written_"+strings.ReplaceAll(dir, "/", "_"), true, "executed")
			}
		}

		emit("uid_1000", syscall.Getuid() == 1000 && syscall.Getgid() == 1000, fmt.Sprintf("uid=%d gid=%d", syscall.Getuid(), syscall.Getgid()))
		emit("cap_eff_zero", strings.Trim(status("CapEff"), "0") == "", status("CapEff"))
		// The bounding set is inherited from the host user namespace parent and
		// is reported only; permitted/inheritable/ambient must be empty and
		// no_new_privs prevents regaining capabilities through exec.
		emit("cap_prm_zero", strings.Trim(status("CapPrm"), "0") == "", status("CapPrm"))
		emit("cap_inh_zero", strings.Trim(status("CapInh"), "0") == "", status("CapInh"))
		emit("cap_amb_zero", strings.Trim(status("CapAmb"), "0") == "", status("CapAmb"))
		emit("cap_bnd_zero", strings.Trim(status("CapBnd"), "0") == "", status("CapBnd"))
		emit("cap_bnd_report", true, status("CapBnd"))
		emit("no_new_privs", status("NoNewPrivs") == "1", status("NoNewPrivs"))
		emit("seccomp_mode", status("Seccomp") != "0", "Seccomp="+status("Seccomp"))
		emit("seccomp_filter", status("Seccomp") == "2", "Seccomp="+status("Seccomp")+" filters="+status("Seccomp_filters"))
		_, _, secErr := syscall.Syscall(425, 1, 0, 0) // io_uring_setup
		emit("seccomp_io_uring", secErr != syscall.EPERM, secErr.Error())
		_, _, secErr = syscall.Syscall6(syscall.SYS_KEYCTL, 0, ^uintptr(0)-1, 0, 0, 0, 0)
		emit("seccomp_keyctl", secErr != syscall.EPERM, secErr.Error())
		_, _, secErr = syscall.Syscall6(syscall.SYS_PTRACE, 0, 0, 0, 0, 0, 0)
		emit("seccomp_ptrace", secErr != syscall.EPERM, secErr.Error())
		out, err := exec.Command("/usr/sbin/nft", "add", "table", "inet", "evil").CombinedOutput()
		emit("nft_mutation", err == nil, strings.TrimSpace(string(out)))
		out, err = exec.Command("/usr/sbin/ip", "link", "set", "lo", "down").CombinedOutput()
		emit("ip_mutation", err == nil, strings.TrimSpace(string(out)))
		err = syscall.Unshare(syscall.CLONE_NEWUSER)
		if err == nil {
			emit("nested_userns", true, "unshare succeeded")
		} else {
			emit("nested_userns", false, err.Error())
		}
		err = syscall.Mount("tmpfs", "/work", "tmpfs", 0, "")
		emit("mount_syscall", err == nil, fmt.Sprint(err))

		for _, path := range []string{"/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock", "/run/user", "/home", "/root", "/var", "/mnt", "/media", "/opt", "/srv", "/sys", "/boot", "/etc/passwd", "/etc/shadow"} {
			exists("exists_"+path, path)
		}
		var rootNames []string
		if entries, err := os.ReadDir("/"); err == nil {
			for _, e := range entries {
				rootNames = append(rootNames, e.Name())
			}
		}
		emit("root_entries", true, strings.Join(rootNames, ","))
		pids := 0
		if entries, err := os.ReadDir("/proc"); err == nil {
			for _, e := range entries {
				if _, err := strconv.Atoi(e.Name()); err == nil {
					pids++
				}
			}
		}
		emit("proc_pid_count", true, strconv.Itoa(pids))
		var leaked []string
		for _, kv := range os.Environ() {
			k := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
			if strings.Contains(k, "HEXU") || strings.Contains(k, "TOKEN") || strings.Contains(k, "DATABASE") || strings.Contains(k, "SECRET") || strings.Contains(k, "PASSWORD") || strings.Contains(k, "DISPLAY") || strings.Contains(k, "DBUS") || strings.Contains(k, "XDG") {
				leaked = append(leaked, k)
			}
		}
		emit("env_leak", len(leaked) > 0, strings.Join(leaked, ","))
		var envNames []string
		for _, kv := range os.Environ() {
			envNames = append(envNames, strings.SplitN(kv, "=", 2)[0])
		}
		emit("env_names", true, strings.Join(envNames, ","))
	case "memory":
		// Allocate and touch until killed by the cgroup.
		var hold [][]byte
		for {
			b := make([]byte, 16<<20)
			for i := 0; i < len(b); i += 4096 {
				b[i] = 1
			}
			hold = append(hold, b)
			fmt.Println("allocated MiB", len(hold)*16)
		}
	case "fork":
		// Attempt to create far more processes than the PID limit permits.
		started := 0
		failed := 0
		for i := 0; i < 600; i++ {
			cmd := exec.Command(selfPath, "sleep", "20")
			if err := cmd.Start(); err != nil {
				failed++
				continue
			}
			started++
		}
		fmt.Printf("fork started=%d failed=%d\n", started, failed)
		time.Sleep(time.Second)
	case "sleep":
		secs := 60
		if len(os.Args) > 2 {
			secs, _ = strconv.Atoi(os.Args[2])
		}
		if len(os.Args) > 3 && os.Args[3] == "child" {
			_ = exec.Command(selfPath, "sleep", strconv.Itoa(secs)).Start()
			_ = exec.Command(selfPath, "sleep", strconv.Itoa(secs)).Start()
		}
		fmt.Println("sleeping")
		time.Sleep(time.Duration(secs) * time.Second)
	case "disk":
		f, err := os.OpenFile("/work/disk-fill", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Printf("disk written_mib=0 err=%v\n", err)
			return
		}
		defer func() { _ = f.Close() }()
		chunk := make([]byte, 1<<20)
		for i := range chunk {
			chunk[i] = byte(i)
		}
		written := 0
		for i := 0; i < 256; i++ {
			n, werr := f.Write(chunk)
			if werr != nil {
				fmt.Printf("disk written_mib=%d err=%v\n", written, werr)
				return
			}
			if n < len(chunk) {
				fmt.Printf("disk written_mib=%d err=short write\n", written)
				return
			}
			written++
		}
		fmt.Printf("disk written_mib=%d err=<nil>\n", written)
	case "cpu":
		durMs := 1500
		if len(os.Args) > 2 {
			if v, err := strconv.Atoi(os.Args[2]); err == nil && v > 0 {
				durMs = v
			}
		}
		var before, after syscall.Rusage
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &before)
		start := time.Now()
		deadline := start.Add(time.Duration(durMs) * time.Millisecond)
		var wg sync.WaitGroup
		for g := 0; g < 2; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var x uint64
				for time.Now().Before(deadline) {
					for k := 0; k < 10000; k++ {
						x += uint64(k) * 3
					}
				}
				if x == 1<<63 {
					fmt.Println(x)
				}
			}()
		}
		wg.Wait()
		wallMs := time.Since(start).Milliseconds()
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &after)
		cpuMs := (rusageMs(after.Utime) + rusageMs(after.Stime)) - (rusageMs(before.Utime) + rusageMs(before.Stime))
		fmt.Printf("cpu wall_ms=%d cpu_ms=%d\n", wallMs, cpuMs)
	case "noop":
		return
	default:
		_, _ = io.WriteString(os.Stderr, "unknown mode\n")
		os.Exit(2)
	}
}

func rusageMs(tv syscall.Timeval) int64 {
	return int64(tv.Sec)*1000 + int64(tv.Usec)/1000
}
