// Command hexu provides the official dual-mode CLI for standalone CI/CD
// scanning and connected HEXU control-plane operations.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/dvorinka/hexu/internal/buildinfo"
)

type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

func main() {
	if err := run(os.Args[1:]); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			fmt.Fprintln(os.Stderr, ee.msg)
			os.Exit(ee.code)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}
	switch args[0] {
	case "connect":
		return runConnect(args[1:])
	case "login":
		return login(args[1:])
	case "ci":
		return runCI(args[1:])
	case "github-app", "app":
		return runGitHubApp(args[1:])
	case "whoami":
		return authed("/auth/me")
	case "status":
		return authed("/overview")
	case "health":
		return printJSON("/healthz", false)
	case "projects":
		return authed("/projects")
	case "scans":
		return authed("/scan-requests")
	case "airgap":
		return runAirgap(args[1:])
	case "findings":
		return runFindingsCLI(args[1:])
	case "quick-scan":
		return runQuickScanCLI(args[1:])
	case "automation":
		return runAutomationCLI(args[1:])
	case "sbom":
		if len(args) < 2 {
			return fmt.Errorf("usage: hexu sbom <scan-id>")
		}
		return printRaw("/api/v1/scan-requests/" + strings.TrimSpace(args[1]) + "/sbom")
	case "vex":
		if len(args) < 2 {
			return fmt.Errorf("usage: hexu vex <project-id>")
		}
		return printRaw("/api/v1/projects/" + strings.TrimSpace(args[1]) + "/vex")
	case "intel":
		return authed("/intelligence/matches")
	case "fleet":
		return authed("/fleet/status")
	case "jobs":
		return authed("/jobs")
	case "connections":
		return authed("/connections")
	case "mcp-config":
		cl := resolveClient("", "", "")
		cfg := map[string]any{
			"mcpServers": map[string]any{
				"hexu": map[string]any{
					"command": "hexu-mcp",
					"env": map[string]string{
						"HEXU_SERVER":    cl.base,
						"HEXU_API_TOKEN": "${HEXU_TOKEN}",
					},
				},
			},
		}
		b, _ := json.MarshalIndent(cfg, "", "  ")
		fmt.Println(string(b))
		return nil
	case "version", "-v", "--version":
		info := buildinfo.Current()
		fmt.Printf("hexu %s", info.Display())
		if info.BuildTime != "" {
			fmt.Printf(" built %s", info.BuildTime)
		}
		fmt.Println()
		return nil
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	fmt.Print(`hexu - HEXU dual-mode CLI & serverless CI security scanner

Usage:
  hexu ci scan [path] [flags]      Scan manifests, OSV vulns, secrets, Dockerfile/Actions/K8s (standalone or --upload)
  hexu connect [flags]             Authorize CLI via browser device flow, --token, --token-file, or HEXU_TOKEN
  hexu github-app <subcmd>         Manage registered GitHub Apps (status, connect, reconcile, sync, disconnect)
  hexu login [--url u] [--email e] [--profile p]
                                   Exchange password for an API token
  hexu whoami                      Show current authenticated identity
  hexu status                      Show control-plane overview JSON
  hexu health                      Check /healthz
  hexu projects                    List tracked repositories
  hexu scans                       List recent scan requests
  hexu quick-scan <id|--all>      Trigger built-in server-side OSV quick scan (project or all active repos)
  hexu findings [project-id|flags] Show portfolio findings (or one project's latest findings)
  hexu airgap <subcmd>             Signed offline bundles (keygen, export, verify, import)
  hexu automation <subcmd>         Manage GitHub security PRs & issues (items, sync, open-pr, open-issue, reconcile)
  hexu sbom <scan-id>              Print CycloneDX SBOM JSON for one scan
  hexu vex <project-id>            Print OpenVEX JSON document for one project
  hexu intel                       List intelligence matches
  hexu fleet                       Show HA fleet & worker pool status
  hexu jobs                        List background jobs
  hexu connections                 List GitHub/provider connections
  hexu mcp-config                  Print ready MCP client configuration snippet
  hexu version                     Print CLI version, commit, and build timestamp
`)
}

func flagVal(args []string, name, def string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return def
}

func login(args []string) error {
	url := strings.TrimRight(flagVal(args, "--url", env("HEXU_URL", "http://localhost:18080")), "/")
	email := flagVal(args, "--email", "")
	name := flagVal(args, "--name", "hexu-cli")
	profile := flagVal(args, "--profile", env("HEXU_PROFILE", "default"))
	password := env("HEXU_PASSWORD", "")
	if email == "" {
		fmt.Print("Email: ")
		_, _ = fmt.Scanln(&email)
	}
	if password == "" {
		fmt.Print("Password: ")
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return err
		}
		password = string(b)
	}
	cl := client{base: url}
	var out struct {
		Token string `json:"token"`
	}
	if _, _, err := cl.doJSON(context.Background(), http.MethodPost, "/api/v1/auth/token", map[string]string{
		"email": email, "password": password, "name": name,
	}, false, &out); err != nil {
		return err
	}
	if err := saveProfileConfig(profile, url, out.Token); err != nil {
		return err
	}
	p, _ := configFilePath()
	fmt.Printf("Logged in (%s) and stored API token in %s\n", profile, p)
	return nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func printJSON(path string, auth bool) error {
	cl := resolveClient("", "", "")
	_, body, err := cl.doJSON(context.Background(), http.MethodGet, path, nil, auth, nil)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, body, "", "  ") == nil {
		fmt.Println(pretty.String())
		return nil
	}
	fmt.Println(string(body))
	return nil
}

func printRaw(path string) error {
	cl := resolveClient("", "", "")
	_, body, err := cl.doJSON(context.Background(), http.MethodGet, path, nil, true, nil)
	if err != nil {
		return err
	}
	fmt.Println(string(body))
	return nil
}

func authed(path string) error { return printJSON("/api/v1"+path, true) }
