// hexu is the official HEXU command-line client.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

type client struct{ base, token string }

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "hexu:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}
	switch args[0] {
	case "login":
		return login(args[1:])
	case "health":
		return printJSON("/healthz", false)
	case "projects":
		return authed("/projects")
	case "jobs":
		return authed("/jobs?limit=30")
	case "connections":
		return authed("/connections")
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	fmt.Println(`HEXU CLI

Usage:
  hexu login --server http://localhost:18080 --email admin@hexu.local
  hexu health
  hexu projects
  hexu jobs
  hexu connections

Configuration uses HEXU_SERVER and HEXU_API_TOKEN. login stores the token in ~/.config/hexu/config.json with mode 0600.`)
}

func flag(args []string, name, def string) string {
	for i, arg := range args {
		if arg == name && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(arg, name+"=") {
			return strings.TrimPrefix(arg, name+"=")
		}
	}
	return def
}

func login(args []string) error {
	server := strings.TrimRight(flag(args, "--server", env("HEXU_SERVER", "http://localhost:18080")), "/")
	email := flag(args, "--email", "")
	if email == "" {
		return fmt.Errorf("--email is required")
	}
	fmt.Fprint(os.Stderr, "Password: ")
	passwordBytes, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"email": email, "password": string(passwordBytes), "name": "hexu-cli", "days": 30})
	res, err := http.Post(server+"/api/v1/auth/token", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode >= 300 {
		return fmt.Errorf("login failed: %s", strings.TrimSpace(string(data)))
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Token == "" {
		return fmt.Errorf("login response did not contain a token")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := home + "/.config/hexu"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	cfg, _ := json.MarshalIndent(map[string]string{"server": server, "token": out.Token}, "", "  ")
	if err := os.WriteFile(dir+"/config.json", cfg, 0o600); err != nil {
		return err
	}
	fmt.Println("logged in; token stored in", dir+"/config.json")
	return nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func loadClient() client {
	c := client{base: strings.TrimRight(env("HEXU_SERVER", "http://localhost:18080"), "/"), token: os.Getenv("HEXU_API_TOKEN")}
	if c.token != "" {
		return c
	}
	home, err := os.UserHomeDir()
	if err == nil {
		data, err := os.ReadFile(home + "/.config/hexu/config.json")
		if err == nil {
			var cfg struct {
				Server string `json:"server"`
				Token  string `json:"token"`
			}
			if json.Unmarshal(data, &cfg) == nil {
				if cfg.Server != "" {
					c.base = strings.TrimRight(cfg.Server, "/")
				}
				c.token = cfg.Token
			}
		}
	}
	return c
}

func printJSON(path string, auth bool) error {
	c := loadClient()
	req, err := http.NewRequest(http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	if auth {
		if c.token == "" {
			return fmt.Errorf("not logged in; run hexu login or set HEXU_API_TOKEN")
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	hc := &http.Client{Timeout: 15 * time.Second}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode >= 300 {
		return fmt.Errorf("GET %s failed: %s", path, strings.TrimSpace(string(data)))
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, data, "", "  ") == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(string(data))
	}
	return nil
}

func authed(path string) error { return printJSON("/api/v1"+path, true) }
