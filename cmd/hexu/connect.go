package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type deviceStartResponse struct {
	DeviceCode              string   `json:"device_code"`
	UserCode                string   `json:"user_code"`
	VerificationURI         string   `json:"verification_uri"`
	VerificationURIComplete string   `json:"verification_uri_complete"`
	ExpiresIn               int      `json:"expires_in"`
	Interval                int      `json:"interval"`
	Scopes                  []string `json:"scopes"`
}

type devicePollResponse struct {
	Status  string   `json:"status"`
	Token   string   `json:"token"`
	TokenID string   `json:"token_id"`
	Scopes  []string `json:"scopes"`
	OrgID   string   `json:"org_id"`
	UserID  string   `json:"user_id"`
}

type whoamiResponse struct {
	User struct {
		ID    string `json:"id"`
		OrgID string `json:"org_id"`
		Email string `json:"email"`
		Name  string `json:"name"`
		Role  string `json:"role"`
	} `json:"user"`
}

func runConnect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	urlFlag := fs.String("url", "", "HEXU control-plane base URL")
	profileFlag := fs.String("profile", "", "profile name in config.json")
	tokenFlag := fs.String("token", "", "non-interactive API token to verify and save")
	tokenFileFlag := fs.String("token-file", "", "path to file containing a non-interactive API token to verify and save")
	scopesFlag := fs.String("scopes", "read,write", "comma-separated scopes to request")
	nameFlag := fs.String("name", "", "client display name shown in browser approval prompt")
	noBrowser := fs.Bool("no-browser", false, "do not attempt to launch the local web browser")
	if err := fs.Parse(args); err != nil {
		return err
	}

	profile := strings.TrimSpace(*profileFlag)
	if profile == "" {
		profile = strings.TrimSpace(os.Getenv("HEXU_PROFILE"))
	}
	if profile == "" {
		profile = "default"
	}

	tokenVal := strings.TrimSpace(*tokenFlag)
	if tokenVal == "" && strings.TrimSpace(*tokenFileFlag) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(*tokenFileFlag))
		if err != nil {
			return fmt.Errorf("read token file: %w", err)
		}
		tokenVal = strings.TrimSpace(string(raw))
		if tokenVal == "" {
			return fmt.Errorf("token file %q is empty", strings.TrimSpace(*tokenFileFlag))
		}
	}
	if tokenVal == "" && strings.TrimSpace(*urlFlag) != "" {
		tokenVal = strings.TrimSpace(os.Getenv("HEXU_TOKEN"))
	}

	cl := resolveClient(profile, *urlFlag, tokenVal)
	if tokenVal != "" {
		var me whoamiResponse
		if _, _, err := cl.doJSON(context.Background(), http.MethodGet, "/api/v1/auth/me", nil, true, &me); err != nil {
			return fmt.Errorf("verify token against %s: %w", cl.base, err)
		}
		if err := saveProfileConfig(profile, cl.base, cl.token); err != nil {
			return err
		}
		fmt.Printf("Connected profile %q -> %s as %s (%s)\n", profile, cl.base, me.User.Email, me.User.Role)
		return nil
	}

	clientName := strings.TrimSpace(*nameFlag)
	if clientName == "" {
		host, _ := os.Hostname()
		if host != "" {
			clientName = "hexu-cli@" + host
		} else {
			clientName = "hexu-cli"
		}
	}

	var scopes []string
	for _, s := range strings.Split(*scopesFlag, ",") {
		s = strings.TrimSpace(s)
		if s != "" {
			scopes = append(scopes, s)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	var started deviceStartResponse
	if _, _, err := cl.doJSON(ctx, http.MethodPost, "/api/v1/auth/device", map[string]any{
		"client_name": clientName,
		"scopes":      scopes,
	}, false, &started); err != nil {
		return fmt.Errorf("start device authorization at %s: %w", cl.base, err)
	}

	verifyURL := started.VerificationURIComplete
	if strings.HasPrefix(verifyURL, "/") {
		verifyURL = cl.base + verifyURL
	}
	fmt.Printf("Authorize HEXU CLI for %s\n", cl.base)
	fmt.Printf("Verification code : %s\n", started.UserCode)
	fmt.Printf("Approval URL      : %s\n", verifyURL)
	if !*noBrowser {
		tryOpenBrowser(verifyURL)
	}
	fmt.Printf("Waiting for browser approval (expires in %ds)...\n", started.ExpiresIn)

	interval := started.Interval
	if interval <= 0 {
		interval = 2
	}
	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return errors.New("timed out waiting for CLI device authorization")
		case <-ticker.C:
			var poll devicePollResponse
			status, _, err := cl.doJSON(ctx, http.MethodPost, "/api/v1/auth/device/poll", map[string]string{
				"device_code": started.DeviceCode,
			}, false, &poll)
			if status == http.StatusAccepted {
				continue
			}
			if err != nil {
				return err
			}
			if poll.Status == "approved" && poll.Token != "" {
				cl.token = poll.Token
				var me whoamiResponse
				if _, _, err := cl.doJSON(ctx, http.MethodGet, "/api/v1/auth/me", nil, true, &me); err != nil {
					return fmt.Errorf("verify approved token: %w", err)
				}
				if err := saveProfileConfig(profile, cl.base, poll.Token); err != nil {
					return err
				}
				fmt.Printf("Connected profile %q -> %s as %s (%s)\n", profile, cl.base, me.User.Email, me.User.Role)
				return nil
			}
		}
	}
}

func tryOpenBrowser(targetURL string) {
	if runtime.GOOS == "linux" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "linux":
		cmd = exec.Command("xdg-open", targetURL)
	default:
		return
	}
	_ = cmd.Start()
}
