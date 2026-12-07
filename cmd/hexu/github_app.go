package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

var (
	githubAppPollInterval = 3 * time.Second
	githubAppPollTimeout  = 5 * time.Minute
)

type githubAppSummary struct {
	ID               string    `json:"id"`
	AppID            int64     `json:"app_id"`
	Slug             string    `json:"slug"`
	Name             string    `json:"name"`
	HTMLURL          string    `json:"html_url"`
	ConnectURL       string    `json:"connect_url"`
	InstallURL       string    `json:"install_url"`
	SettingsURL      string    `json:"settings_url"`
	WebhookURL       string    `json:"webhook_url"`
	HasWebhookSecret bool      `json:"has_webhook_secret"`
	HasOAuthClient   bool      `json:"has_oauth_client"`
	IsShared         bool      `json:"is_shared"`
	Public           bool      `json:"public"`
	OwnedByOrg       bool      `json:"owned_by_org"`
	CreatedAt        time.Time `json:"created_at"`
}

type githubAppConnection struct {
	ID                  string     `json:"id"`
	Provider            string     `json:"provider"`
	Status              string     `json:"status"`
	GitHubAppID         *string    `json:"github_app_id"`
	InstallationID      *int64     `json:"installation_id"`
	AccountLogin        string     `json:"account_login"`
	AccountType         string     `json:"account_type"`
	RepositorySelection string     `json:"repository_selection"`
	Error               string     `json:"error"`
	LastSyncAt          *time.Time `json:"last_sync_at"`
}

type githubAppStatusPayload struct {
	Apps        []githubAppSummary    `json:"apps"`
	Connections []githubAppConnection `json:"connections"`
}

type githubAppReconcilePayload struct {
	Apps                    []githubAppSummary    `json:"apps"`
	InstallationsDiscovered int                   `json:"installations_discovered"`
	Connections             []githubAppConnection `json:"connections"`
	Jobs                    []struct {
		ID     string `json:"id"`
		Type   string `json:"type"`
		Status string `json:"status"`
	} `json:"jobs"`
}

type githubAppRegisterPayload struct {
	App         githubAppSummary      `json:"app"`
	Connections []githubAppConnection `json:"connections"`
	Jobs        []struct {
		ID     string `json:"id"`
		Type   string `json:"type"`
		Status string `json:"status"`
	} `json:"jobs"`
}

func runGitHubApp(args []string) error {
	if len(args) == 0 {
		githubAppUsage()
		return nil
	}
	sub := args[0]
	switch sub {
	case "status":
		return runGitHubAppStatus(args[1:])
	case "connect":
		return runGitHubAppConnect(args[1:])
	case "reconcile":
		return runGitHubAppReconcile(args[1:])
	case "sync":
		return runGitHubAppSync(args[1:])
	case "disconnect":
		return runGitHubAppDisconnect(args[1:])
	case "help", "-h", "--help":
		githubAppUsage()
		return nil
	default:
		githubAppUsage()
		return fmt.Errorf("unknown github-app subcommand %q", sub)
	}
}

func githubAppUsage() {
	fmt.Print(`hexu github-app - Manage HEXU GitHub App registration, installations, and sync

Usage:
  hexu github-app status [--profile p] [--url u] [--json]
      Show registered GitHub Apps and installation connection status

  hexu github-app connect [flags]
      Reconcile an existing GitHub App, open installation page if pending,
      or register an existing GitHub App directly with --app-id and --pem-file.
      Flags:
        --app-id N                  GitHub App numeric ID (requires --pem-file)
        --pem-file PATH             Path to GitHub App RSA private key PEM
        --webhook-secret-file PATH  Optional file containing webhook secret (or HEXU_GITHUB_WEBHOOK_SECRET)
        --client-id ID              Optional GitHub App OAuth Client ID (required for --shared)
        --client-secret-file PATH   Optional file containing GitHub App OAuth Client Secret (required for --shared)
        --shared                    Share this public GitHub App across organizations on this HEXU instance
        --public                    Mark GitHub App as public
        --slug SLUG                 Optional GitHub App slug override
        --name NAME                 Optional GitHub App display name override
        --manifest                  Print GitHub App manifest creation URL and payload
        --no-browser                Do not launch browser for pending installation
        --no-wait                   Do not poll reconcile after opening install URL
        --no-sync                   Skip queuing repository sync on reconcile
        --json                      Emit JSON response

  hexu github-app reconcile [--app-id UUID] [--no-sync] [--profile p] [--url u] [--json]
      Refresh live metadata from GitHub API, adopt/update installations, and queue sync

  hexu github-app sync [connection-id] [--profile p] [--url u] [--json]
      Trigger repository sync for a GitHub connection (auto-resolves if unique)

  hexu github-app disconnect <connection-id> [--profile p] [--url u] [--json]
      Disconnect one GitHub connection
`)
}

func extractPositionalAndFlags(args []string, valueFlags map[string]bool) (flagArgs, positional []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			flagArgs = append(flagArgs, arg)
			name := strings.TrimLeft(arg, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return flagArgs, positional
}

func printRawPretty(raw []byte) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		fmt.Println(string(raw))
		return nil
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func printGitHubAppSummary(apps []githubAppSummary, conns []githubAppConnection) {
	if len(apps) == 0 {
		fmt.Println("No GitHub Apps registered.")
	} else {
		fmt.Printf("Registered GitHub Apps (%d):\n", len(apps))
		for _, a := range apps {
			visibility := "private"
			if a.IsShared {
				visibility = "shared"
			} else if a.Public {
				visibility = "public"
			}
			oauthState := "unset"
			if a.HasOAuthClient {
				oauthState = "configured"
			}
			fmt.Printf("  - %s (slug=%s app_id=%d visibility=%s oauth=%s id=%s)\n", a.Name, a.Slug, a.AppID, visibility, oauthState, a.ID)
			if a.InstallURL != "" {
				fmt.Printf("    Install : %s\n", a.InstallURL)
			}
			if a.SettingsURL != "" {
				fmt.Printf("    Settings: %s\n", a.SettingsURL)
			}
			if a.WebhookURL != "" {
				secretState := "unset"
				if a.HasWebhookSecret {
					secretState = "configured"
				}
				fmt.Printf("    Webhook : %s (secret=%s)\n", a.WebhookURL, secretState)
			}
		}
	}
	if len(conns) == 0 {
		fmt.Println("GitHub Connections: none")
		return
	}
	fmt.Printf("GitHub Connections (%d):\n", len(conns))
	for _, c := range conns {
		instText := "pending"
		if c.InstallationID != nil {
			instText = strconv.FormatInt(*c.InstallationID, 10)
		}
		account := c.AccountLogin
		if account == "" {
			account = "(uninstalled)"
		}
		syncText := "never"
		if c.LastSyncAt != nil {
			syncText = c.LastSyncAt.UTC().Format(time.RFC3339)
		}
		fmt.Printf("  - id=%s status=%s account=%s installation_id=%s selection=%s last_sync=%s\n",
			c.ID, c.Status, account, instText, c.RepositorySelection, syncText)
		if c.Error != "" {
			fmt.Printf("    Error: %s\n", c.Error)
		}
	}
}

func hasInstalledGitHubConnection(conns []githubAppConnection) bool {
	for _, c := range conns {
		if c.InstallationID != nil && *c.InstallationID > 0 && c.Status != "disconnected" {
			return true
		}
	}
	return false
}

func runGitHubAppStatus(args []string) error {
	fs := flag.NewFlagSet("github-app status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	profileFlag := fs.String("profile", "", "profile name in config.json")
	urlFlag := fs.String("url", "", "HEXU control-plane base URL")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cl := resolveClient(*profileFlag, *urlFlag, "")
	var out githubAppStatusPayload
	_, raw, err := cl.doJSON(context.Background(), http.MethodGet, "/api/v1/github-app/status", nil, true, &out)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printRawPretty(raw)
	}
	printGitHubAppSummary(out.Apps, out.Connections)
	return nil
}

func runGitHubAppConnect(args []string) error {
	fs := flag.NewFlagSet("github-app connect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	profileFlag := fs.String("profile", "", "profile name in config.json")
	urlFlag := fs.String("url", "", "HEXU control-plane base URL")
	appIDFlag := fs.Int64("app-id", 0, "GitHub App numeric ID")
	pemFileFlag := fs.String("pem-file", "", "path to GitHub App RSA private key PEM file")
	secretFileFlag := fs.String("webhook-secret-file", "", "path to file containing GitHub App webhook secret")
	clientIDFlag := fs.String("client-id", "", "optional GitHub App OAuth Client ID")
	clientSecretFileFlag := fs.String("client-secret-file", "", "optional file containing GitHub App OAuth Client Secret")
	sharedFlag := fs.Bool("shared", false, "share this public GitHub App across organizations on this instance")
	publicFlag := fs.Bool("public", false, "mark GitHub App as public")
	slugFlag := fs.String("slug", "", "optional GitHub App slug override")
	nameFlag := fs.String("name", "", "optional GitHub App display name override")
	manifestFlag := fs.Bool("manifest", false, "print GitHub App manifest URL and payload")
	noBrowser := fs.Bool("no-browser", false, "do not launch browser for installation")
	noWait := fs.Bool("no-wait", false, "do not wait for installation approval")
	noSync := fs.Bool("no-sync", false, "skip queueing repository sync")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cl := resolveClient(*profileFlag, *urlFlag, "")
	ctx := context.Background()

	if *manifestFlag {
		path := "/api/v1/github-app/manifest"
		params := []string{}
		if *sharedFlag {
			params = append(params, "shared=true")
		}
		if *publicFlag {
			params = append(params, "public=true")
		}
		if len(params) > 0 {
			path += "?" + strings.Join(params, "&")
		}
		_, raw, err := cl.doJSON(ctx, http.MethodGet, path, nil, true, nil)
		if err != nil {
			return err
		}
		return printRawPretty(raw)
	}

	// Direct registration path using App ID + PEM private key.
	if *appIDFlag > 0 || strings.TrimSpace(*pemFileFlag) != "" {
		if *appIDFlag <= 0 || strings.TrimSpace(*pemFileFlag) == "" {
			return errors.New("direct registration requires both --app-id and --pem-file")
		}
		pemBytes, err := os.ReadFile(strings.TrimSpace(*pemFileFlag))
		if err != nil {
			return fmt.Errorf("read --pem-file: %w", err)
		}
		webhookSecret := strings.TrimSpace(os.Getenv("HEXU_GITHUB_WEBHOOK_SECRET"))
		if strings.TrimSpace(*secretFileFlag) != "" {
			secBytes, err := os.ReadFile(strings.TrimSpace(*secretFileFlag))
			if err != nil {
				return fmt.Errorf("read --webhook-secret-file: %w", err)
			}
			webhookSecret = strings.TrimSpace(string(secBytes))
		}
		var clientSecret string
		if strings.TrimSpace(*clientSecretFileFlag) != "" {
			secBytes, err := os.ReadFile(strings.TrimSpace(*clientSecretFileFlag))
			if err != nil {
				return fmt.Errorf("read --client-secret-file: %w", err)
			}
			clientSecret = strings.TrimSpace(string(secBytes))
		}
		syncFlag := !*noSync
		payload := map[string]any{
			"app_id":          *appIDFlag,
			"private_key_pem": string(pemBytes),
			"webhook_secret":  webhookSecret,
			"client_id":       strings.TrimSpace(*clientIDFlag),
			"client_secret":   clientSecret,
			"is_shared":       *sharedFlag,
			"public":          *publicFlag || *sharedFlag,
			"slug":            strings.TrimSpace(*slugFlag),
			"name":            strings.TrimSpace(*nameFlag),
			"reconcile":       syncFlag,
		}
		var reg githubAppRegisterPayload
		_, raw, err := cl.doJSON(ctx, http.MethodPost, "/api/v1/github-app/register", payload, true, &reg)
		if err != nil {
			return err
		}
		if hasInstalledGitHubConnection(reg.Connections) || *noWait {
			if *jsonOut {
				return printRawPretty(raw)
			}
			printGitHubAppSummary([]githubAppSummary{reg.App}, reg.Connections)
			return nil
		}
		if reg.App.InstallURL != "" {
			fmt.Printf("Registered GitHub App %s (%s). Complete installation at:\n  %s\n", reg.App.Name, reg.App.Slug, reg.App.InstallURL)
			if !*noBrowser {
				tryOpenBrowser(reg.App.InstallURL)
			}
		}
		return waitForGitHubAppInstallation(ctx, cl, reg.App.ID, syncFlag, *jsonOut)
	}

	// Smart flow: inspect registered app, reconcile installations, and prompt if pending.
	var st githubAppStatusPayload
	_, rawStatus, err := cl.doJSON(ctx, http.MethodGet, "/api/v1/github-app/status", nil, true, &st)
	if err != nil {
		return err
	}
	if len(st.Apps) == 0 {
		if *jsonOut {
			return printRawPretty(rawStatus)
		}
		fmt.Printf("No GitHub App registered at %s.\n", cl.base)
		fmt.Printf("Option 1 (web 1-click):  open %s/integrations and click Connect GitHub\n", cl.base)
		fmt.Println("Option 2 (CLI direct):   hexu github-app connect --app-id <id> --pem-file <key.pem>")
		fmt.Println("Option 3 (manifest JSON): hexu github-app connect --manifest")
		return errors.New("no GitHub App registered")
	}

	syncFlag := !*noSync
	var rec githubAppReconcilePayload
	_, rawRec, err := cl.doJSON(ctx, http.MethodPost, "/api/v1/github-app/reconcile", map[string]any{
		"sync": syncFlag,
	}, true, &rec)
	if err != nil {
		return err
	}
	if hasInstalledGitHubConnection(rec.Connections) {
		if *jsonOut {
			return printRawPretty(rawRec)
		}
		printGitHubAppSummary(rec.Apps, rec.Connections)
		return nil
	}

	installURL := rec.Apps[0].InstallURL
	if installURL == "" && rec.Apps[0].Slug != "" {
		installURL = "https://github.com/apps/" + rec.Apps[0].Slug + "/installations/new"
	}
	if *noWait {
		if *jsonOut {
			return printRawPretty(rawRec)
		}
		printGitHubAppSummary(rec.Apps, rec.Connections)
		if installURL != "" {
			fmt.Printf("\nPending installation. Install at: %s\n", installURL)
			if !*noBrowser {
				tryOpenBrowser(installURL)
			}
		}
		return nil
	}

	if installURL == "" {
		return errors.New("GitHub App is pending installation but install_url is unavailable")
	}
	fmt.Printf("GitHub App %s (%s) is awaiting installation.\nInstall URL: %s\n", rec.Apps[0].Name, rec.Apps[0].Slug, installURL)
	if !*noBrowser {
		tryOpenBrowser(installURL)
	}
	return waitForGitHubAppInstallation(ctx, cl, "", syncFlag, *jsonOut)
}

func waitForGitHubAppInstallation(ctx context.Context, cl client, appUUID string, syncRepos, jsonOut bool) error {
	fmt.Printf("Waiting for GitHub installation approval (polling every %s)...\n", githubAppPollInterval)
	waitCtx, cancel := context.WithTimeout(ctx, githubAppPollTimeout)
	defer cancel()

	ticker := time.NewTicker(githubAppPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-waitCtx.Done():
			return errors.New("timed out waiting for GitHub App installation; run 'hexu github-app reconcile' once installed")
		case <-ticker.C:
			payload := map[string]any{"sync": syncRepos}
			if appUUID != "" {
				payload["app_id"] = appUUID
			}
			var rec githubAppReconcilePayload
			_, raw, err := cl.doJSON(waitCtx, http.MethodPost, "/api/v1/github-app/reconcile", payload, true, &rec)
			if err != nil {
				return err
			}
			if hasInstalledGitHubConnection(rec.Connections) {
				if jsonOut {
					return printRawPretty(raw)
				}
				printGitHubAppSummary(rec.Apps, rec.Connections)
				return nil
			}
		}
	}
}

func runGitHubAppReconcile(args []string) error {
	fs := flag.NewFlagSet("github-app reconcile", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	profileFlag := fs.String("profile", "", "profile name in config.json")
	urlFlag := fs.String("url", "", "HEXU control-plane base URL")
	appIDFlag := fs.String("app-id", "", "optional GitHub App UUID")
	noSync := fs.Bool("no-sync", false, "refresh metadata and installations without queueing repository sync")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cl := resolveClient(*profileFlag, *urlFlag, "")
	payload := map[string]any{"sync": !*noSync}
	if strings.TrimSpace(*appIDFlag) != "" {
		payload["app_id"] = strings.TrimSpace(*appIDFlag)
	}
	var rec githubAppReconcilePayload
	_, raw, err := cl.doJSON(context.Background(), http.MethodPost, "/api/v1/github-app/reconcile", payload, true, &rec)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printRawPretty(raw)
	}
	printGitHubAppSummary(rec.Apps, rec.Connections)
	fmt.Printf("Installations discovered: %d, sync jobs queued: %d\n", rec.InstallationsDiscovered, len(rec.Jobs))
	return nil
}

func runGitHubAppSync(args []string) error {
	flagArgs, pos := extractPositionalAndFlags(args, map[string]bool{"profile": true, "url": true})
	fs := flag.NewFlagSet("github-app sync", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	profileFlag := fs.String("profile", "", "profile name in config.json")
	urlFlag := fs.String("url", "", "HEXU control-plane base URL")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}

	cl := resolveClient(*profileFlag, *urlFlag, "")
	ctx := context.Background()

	var connID string
	if len(pos) > 0 {
		connID = strings.TrimSpace(pos[0])
	} else {
		var st githubAppStatusPayload
		if _, _, err := cl.doJSON(ctx, http.MethodGet, "/api/v1/github-app/status", nil, true, &st); err != nil {
			return err
		}
		var active []githubAppConnection
		for _, c := range st.Connections {
			if c.Status != "disconnected" {
				active = append(active, c)
			}
		}
		switch len(active) {
		case 0:
			return errors.New("no active GitHub connection found to sync")
		case 1:
			connID = active[0].ID
		default:
			return fmt.Errorf("found %d GitHub connections; pass an explicit connection UUID", len(active))
		}
	}

	var out struct {
		Job struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"job"`
	}
	_, raw, err := cl.doJSON(ctx, http.MethodPost, "/api/v1/connections/"+connID+"/sync", nil, true, &out)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printRawPretty(raw)
	}
	fmt.Printf("Queued sync job %s (%s) for connection %s\n", out.Job.ID, out.Job.Status, connID)
	return nil
}

func runGitHubAppDisconnect(args []string) error {
	flagArgs, pos := extractPositionalAndFlags(args, map[string]bool{"profile": true, "url": true})
	fs := flag.NewFlagSet("github-app disconnect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	profileFlag := fs.String("profile", "", "profile name in config.json")
	urlFlag := fs.String("url", "", "HEXU control-plane base URL")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return errors.New("usage: hexu github-app disconnect <connection-id>")
	}
	connID := strings.TrimSpace(pos[0])
	cl := resolveClient(*profileFlag, *urlFlag, "")
	if _, _, err := cl.doJSON(context.Background(), http.MethodDelete, "/api/v1/connections/"+connID, nil, true, nil); err != nil {
		return err
	}
	if *jsonOut {
		return printRawPretty([]byte(fmt.Sprintf(`{"disconnected":true,"connection_id":%q}`, connID)))
	}
	fmt.Printf("Disconnected GitHub connection %s\n", connID)
	return nil
}
