package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const maxConfigBytes = 64 * 1024

// Config is the MCP server's upstream API configuration. The token is never
// written to stdout or logs. EnableWrite defaults to false (strictly read-only).
type Config struct {
	Server      string
	Token       string
	EnableWrite bool
}

type fileProfile struct {
	Server string `json:"server"`
	URL    string `json:"url"`
	Token  string `json:"token"`
}

type fileConfig struct {
	Server         string                 `json:"server"`
	URL            string                 `json:"url"`
	Token          string                 `json:"token"`
	EnableWrite    bool                   `json:"enable_write"`
	CurrentProfile string                 `json:"current_profile"`
	Profiles       map[string]fileProfile `json:"profiles"`
}

func defaultConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "hexu", "config.json")
}

// LoadConfig reads HEXU_SERVER, HEXU_API_TOKEN, and optional HEXU_MCP_ENABLE_WRITE first.
// If server/token are absent, it falls back to a mode-0600 JSON config in either
// {"server":"...","token":"...","enable_write":false} or the `hexu connect` /
// `hexu login` CLI profile format ({"current_profile":"...","profiles":{...},"url":"...","token":"..."}).
func LoadConfig() (Config, error) {
	cfg := Config{
		Server:      strings.TrimRight(strings.TrimSpace(os.Getenv("HEXU_SERVER")), "/"),
		Token:       strings.TrimSpace(os.Getenv("HEXU_API_TOKEN")),
		EnableWrite: boolEnv("HEXU_MCP_ENABLE_WRITE"),
	}
	if cfg.Server == "" || cfg.Token == "" || os.Getenv("HEXU_MCP_ENABLE_WRITE") == "" {
		path := os.Getenv("HEXU_MCP_CONFIG")
		explicit := path != ""
		if path == "" {
			path = defaultConfigPath()
		}
		file, found, err := readFileConfig(path)
		if err != nil {
			return Config{}, err
		}
		if !found && explicit {
			return Config{}, fmt.Errorf("HEXU_MCP_CONFIG does not exist")
		}
		if found {
			profile := strings.TrimSpace(os.Getenv("HEXU_PROFILE"))
			if profile == "" {
				profile = strings.TrimSpace(file.CurrentProfile)
			}
			if profile == "" {
				profile = "default"
			}
			fileServer := strings.TrimRight(strings.TrimSpace(file.Server), "/")
			if fileServer == "" {
				fileServer = strings.TrimRight(strings.TrimSpace(file.URL), "/")
			}
			fileToken := strings.TrimSpace(file.Token)
			if p, ok := file.Profiles[profile]; ok {
				if pServer := strings.TrimRight(strings.TrimSpace(p.Server), "/"); pServer != "" {
					fileServer = pServer
				} else if pURL := strings.TrimRight(strings.TrimSpace(p.URL), "/"); pURL != "" {
					fileServer = pURL
				}
				if pToken := strings.TrimSpace(p.Token); pToken != "" {
					fileToken = pToken
				}
			}
			if cfg.Server == "" {
				cfg.Server = fileServer
			}
			if cfg.Token == "" {
				cfg.Token = fileToken
			}
			if os.Getenv("HEXU_MCP_ENABLE_WRITE") == "" && file.EnableWrite {
				cfg.EnableWrite = true
			}
		}
	}
	if err := validateConfig(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func boolEnv(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func readFileConfig(path string) (fileConfig, bool, error) {
	if path == "" {
		return fileConfig{}, false, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fileConfig{}, false, nil
		}
		return fileConfig{}, false, err
	}
	if info.IsDir() {
		return fileConfig{}, false, fmt.Errorf("MCP config path is a directory")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fileConfig{}, false, fmt.Errorf("MCP config must not be readable by group or others")
	}
	file, err := os.Open(path)
	if err != nil {
		return fileConfig{}, false, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil {
		return fileConfig{}, false, err
	}
	if len(data) > maxConfigBytes {
		return fileConfig{}, false, fmt.Errorf("MCP config exceeds %d bytes", maxConfigBytes)
	}
	var cfg fileConfig
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return fileConfig{}, false, fmt.Errorf("decode MCP config: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fileConfig{}, false, fmt.Errorf("decode MCP config: trailing data")
	}
	return cfg, true, nil
}

func validateConfig(cfg Config) error {
	if cfg.Server == "" {
		return fmt.Errorf("HEXU API server is required via HEXU_SERVER or mode-0600 config")
	}
	u, err := url.Parse(cfg.Server)
	if err != nil || !u.IsAbs() || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(cfg.Server, "\x00") {
		return fmt.Errorf("HEXU API server must be an absolute http or https URL without credentials, query, or fragment")
	}
	if cfg.Token == "" {
		return fmt.Errorf("HEXU API bearer token is required via HEXU_API_TOKEN or mode-0600 config")
	}
	if strings.IndexFunc(cfg.Token, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
		return fmt.Errorf("HEXU API bearer token contains whitespace or control characters")
	}
	return nil
}
