package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

func runFindingsCLI(args []string) error {
	if len(args) == 1 && !strings.HasPrefix(args[0], "-") {
		return authed("/projects/" + strings.TrimSpace(args[0]) + "/findings")
	}
	fs := flag.NewFlagSet("findings", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	project := fs.String("project", "", "filter by project UUID")
	severity := fs.String("severity", "", "comma-separated severities")
	ecosystem := fs.String("ecosystem", "", "filter by ecosystem")
	query := fs.String("q", "", "search query")
	fixable := fs.Bool("fixable", false, "only findings with fixed versions")
	kev := fs.Bool("kev", false, "only CISA KEV exploited findings")
	unassessed := fs.Bool("unassessed", false, "only unassessed findings")
	limit := fs.Int("limit", 100, "maximum findings to return")
	offset := fs.Int("offset", 0, "pagination offset")
	if err := fs.Parse(args); err != nil {
		return err
	}
	q := url.Values{}
	if p := strings.TrimSpace(*project); p != "" {
		q.Set("project_id", p)
	}
	if s := strings.TrimSpace(*severity); s != "" {
		q.Set("severity", s)
	}
	if e := strings.TrimSpace(*ecosystem); e != "" {
		q.Set("ecosystem", e)
	}
	if s := strings.TrimSpace(*query); s != "" {
		q.Set("q", s)
	}
	if *fixable {
		q.Set("fixable", "true")
	}
	if *kev {
		q.Set("kev", "true")
	}
	if *unassessed {
		q.Set("unassessed", "true")
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	if *offset > 0 {
		q.Set("offset", strconv.Itoa(*offset))
	}
	path := "/api/v1/findings"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	return printJSON(path, true)
}

func runQuickScanCLI(args []string) error {
	fs := flag.NewFlagSet("quick-scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	all := fs.Bool("all", false, "enqueue quick OSV scans across all active repositories")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *all {
		return postAuthedJSON("/api/v1/scans/quick-all", map[string]any{})
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: hexu quick-scan <project-id> | --all")
	}
	projectID := strings.TrimSpace(fs.Arg(0))
	return postAuthedJSON("/api/v1/projects/"+url.PathEscape(projectID)+"/scans/quick", nil)
}

func runAutomationCLI(args []string) error {
	if len(args) == 0 {
		automationUsage()
		return nil
	}
	switch args[0] {
	case "items":
		return runAutomationItemsCLI(args[1:])
	case "sync":
		return runAutomationSyncCLI(args[1:])
	case "open-pr":
		return runAutomationOpenPRCLI(args[1:])
	case "open-issue":
		return runAutomationOpenIssueCLI(args[1:])
	case "reconcile":
		return runAutomationReconcileCLI(args[1:])
	case "help", "-h", "--help":
		automationUsage()
		return nil
	default:
		automationUsage()
		return fmt.Errorf("unknown automation subcommand %q", args[0])
	}
}

func automationUsage() {
	fmt.Print(`Usage:
  hexu automation items [--project id] [--kind pull_request|issue] [--status open|merged|closed] [--limit N]
  hexu automation sync [--project id]
  hexu automation open-pr --project id (--package name --source path | --group-ecosystem eco) [--ecosystem eco] [--target ver]
  hexu automation open-issue --project id [--mode package|digest] [--package name] [--ecosystem eco] [--source path] [--min-severity sev]
  hexu automation reconcile --project id
`)
}

func runAutomationItemsCLI(args []string) error {
	fs := flag.NewFlagSet("automation items", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	project := fs.String("project", "", "project UUID filter")
	kind := fs.String("kind", "", "pull_request or issue")
	status := fs.String("status", "", "open, merged, closed, or failed")
	limit := fs.Int("limit", 100, "maximum items to return")
	if err := fs.Parse(args); err != nil {
		return err
	}
	q := url.Values{}
	if p := strings.TrimSpace(*project); p != "" {
		q.Set("project_id", p)
	}
	if k := strings.TrimSpace(*kind); k != "" {
		q.Set("kind", k)
	}
	if s := strings.TrimSpace(*status); s != "" {
		q.Set("status", s)
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	path := "/api/v1/automation/items"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	return printJSON(path, true)
}

func runAutomationSyncCLI(args []string) error {
	fs := flag.NewFlagSet("automation sync", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	project := fs.String("project", "", "optional project UUID filter")
	if err := fs.Parse(args); err != nil {
		return err
	}
	body := map[string]any{}
	if p := strings.TrimSpace(*project); p != "" {
		body["project_id"] = p
	}
	return postAuthedJSON("/api/v1/automation/sync", body)
}

func runAutomationOpenPRCLI(args []string) error {
	fs := flag.NewFlagSet("automation open-pr", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	project := fs.String("project", "", "project UUID")
	pkg := fs.String("package", "", "vulnerable package name")
	ecosystem := fs.String("ecosystem", "", "package ecosystem")
	groupEco := fs.String("group-ecosystem", "", "group active vulnerabilities in one ecosystem (npm, golang, cargo, pypi, maven, gem, composer, all)")
	source := fs.String("source", "", "manifest/lockfile source path")
	target := fs.String("target", "", "optional target version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*project) == "" {
		return fmt.Errorf("--project is required")
	}
	body := map[string]any{}
	if g := strings.TrimSpace(*groupEco); g != "" {
		body["group_ecosystem"] = g
	} else {
		if strings.TrimSpace(*pkg) == "" || strings.TrimSpace(*source) == "" {
			return fmt.Errorf("--package and --source are required unless --group-ecosystem is provided")
		}
		body["package_name"] = strings.TrimSpace(*pkg)
		body["source_path"] = strings.TrimSpace(*source)
	}
	if e := strings.TrimSpace(*ecosystem); e != "" {
		body["ecosystem"] = e
	}
	if t := strings.TrimSpace(*target); t != "" {
		body["target_version"] = t
	}
	return postAuthedJSON("/api/v1/projects/"+url.PathEscape(strings.TrimSpace(*project))+"/automation/open-pr", body)
}

func runAutomationReconcileCLI(args []string) error {
	fs := flag.NewFlagSet("automation reconcile", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	project := fs.String("project", "", "project UUID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*project) == "" {
		return fmt.Errorf("--project is required")
	}
	return postAuthedJSON("/api/v1/projects/"+url.PathEscape(strings.TrimSpace(*project))+"/automation/reconcile", map[string]any{})
}

func runAutomationOpenIssueCLI(args []string) error {
	fs := flag.NewFlagSet("automation open-issue", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	project := fs.String("project", "", "project UUID")
	mode := fs.String("mode", "", "package or digest")
	pkg := fs.String("package", "", "package name (for package mode)")
	ecosystem := fs.String("ecosystem", "", "package ecosystem")
	source := fs.String("source", "", "manifest/lockfile source path")
	minSev := fs.String("min-severity", "", "minimum severity for digest mode")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*project) == "" {
		return fmt.Errorf("--project is required")
	}
	body := map[string]any{}
	if m := strings.TrimSpace(*mode); m != "" {
		body["mode"] = m
	}
	if p := strings.TrimSpace(*pkg); p != "" {
		body["package_name"] = p
	}
	if e := strings.TrimSpace(*ecosystem); e != "" {
		body["ecosystem"] = e
	}
	if s := strings.TrimSpace(*source); s != "" {
		body["source_path"] = s
	}
	if ms := strings.TrimSpace(*minSev); ms != "" {
		body["min_severity"] = ms
	}
	return postAuthedJSON("/api/v1/projects/"+url.PathEscape(strings.TrimSpace(*project))+"/automation/open-issue", body)
}

func postAuthedJSON(path string, reqBody any) error {
	cl := resolveClient("", "", "")
	_, body, err := cl.doJSON(context.Background(), http.MethodPost, path, reqBody, true, nil)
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
