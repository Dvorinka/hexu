package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/ciscan"
)

type ciUploadResponse struct {
	Project struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		RepoFullName string `json:"repo_full_name"`
	} `json:"project"`
	ProjectCreated bool `json:"project_created"`
	Summary        struct {
		SuppressedByVEX int            `json:"suppressed_by_vex"`
		ActiveFindings  int            `json:"active_findings"`
		Severity        map[string]int `json:"severity"`
	} `json:"summary"`
	Gate struct {
		FailOn          string `json:"fail_on"`
		Passed          bool   `json:"passed"`
		BlockingCount   int    `json:"blocking_count"`
		SuppressedByVEX int    `json:"suppressed_by_vex"`
	} `json:"gate"`
	ProjectURL string `json:"project_url"`
	ScanURL    string `json:"scan_url"`
}

func runCI(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: hexu ci scan [path] [flags]")
	}
	sub := args[0]
	if sub != "scan" {
		return fmt.Errorf("unknown ci subcommand %q (expected scan)", sub)
	}
	return runCIScan(args[1:])
}

func runCIScan(args []string) error {
	// Support passing path either before or after flags (`hexu ci scan . --offline` or `hexu ci scan --offline .`).
	pathArg := "."
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") && pathArg == "." && (i == 0 || !takesFlagValue(args[i-1])) {
			pathArg = arg
			continue
		}
		flagArgs = append(flagArgs, arg)
	}

	fs := flag.NewFlagSet("ci scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	offline := fs.Bool("offline", false, "skip live OSV network queries")
	osvURL := fs.String("osv-url", "", "custom OSV API base URL (default https://api.osv.dev)")
	failOn := fs.String("fail-on", "", "fail CI gate at severity (critical|high|medium|low)")
	cfgPath := fs.String("config", "", "path to .hexu.yml policy config")
	vexPath := fs.String("vex", "", "path to OpenVEX JSON suppressions file")
	baselinePath := fs.String("baseline", "", "path to previous HEXU JSON report or SARIF baseline")
	onlyNew := fs.Bool("only-new", false, "report and gate only findings absent from baseline")
	sarifOut := fs.String("sarif", "", "write SARIF 2.1.0 report to file")
	sbomOut := fs.String("sbom", "", "write SBOM JSON to file")
	sbomFormat := fs.String("sbom-format", "cyclonedx", "SBOM format (cyclonedx|spdx)")
	jsonOut := fs.String("json", "", "write canonical JSON scan report to file")
	mdOut := fs.String("markdown", "", "write Markdown summary to file")
	stepSummary := fs.Bool("step-summary", true, "append Markdown summary to $GITHUB_STEP_SUMMARY or $KERN_STEP_SUMMARY when set")
	noVulns := fs.Bool("no-vulns", false, "disable dependency vulnerability scanning")
	noSecrets := fs.Bool("no-secrets", false, "disable secret detection")
	noMisconfig := fs.Bool("no-misconfig", false, "disable Dockerfile/Actions/Kubernetes misconfiguration rules")
	upload := fs.Bool("upload", false, "upload normalized evidence and redacted findings to connected HEXU server")
	urlFlag := fs.String("url", "", "HEXU control-plane base URL")
	tokenFlag := fs.String("token", "", "HEXU API token")
	profileFlag := fs.String("profile", "", "saved CLI profile name")
	repoFlag := fs.String("repo", "", "repository full name (owner/repo)")
	projectIDFlag := fs.String("project-id", "", "target HEXU project UUID for --upload")
	providerFlag := fs.String("provider", "", "repository provider override (github|gitlab|ci)")
	branchFlag := fs.String("branch", "", "git branch override")
	commitFlag := fs.String("commit", "", "40-hex git commit SHA override (defaults to the CI commit or git rev-parse HEAD)")
	quiet := fs.Bool("quiet", false, "suppress stdout Markdown summary")

	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if fs.NArg() > 0 && pathArg == "." {
		pathArg = fs.Arg(0)
	}

	absTarget, err := filepath.Abs(pathArg)
	if err != nil {
		return err
	}
	fileCfg, err := ciscan.LoadConfig(absTarget, *cfgPath)
	if err != nil {
		return err
	}

	meta := detectCIMetadata(absTarget, *repoFlag, *providerFlag, *branchFlag, *commitFlag)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	report, err := ciscan.ScanDirectory(ctx, ciscan.Options{
		Root:          absTarget,
		ConfigPath:    *cfgPath,
		VEXPath:       *vexPath,
		BaselinePath:  *baselinePath,
		OnlyNew:       *onlyNew,
		OSVURL:        *osvURL,
		Offline:       *offline,
		FailOn:        *failOn,
		ScanVulns:     !*noVulns,
		ScanSecrets:   !*noSecrets,
		ScanMisconfig: !*noMisconfig,
		Repo:          meta.RepoFullName,
		Provider:      meta.Provider,
		Branch:        meta.Branch,
		CommitSHA:     meta.CommitSHA,
	})
	if err != nil {
		return err
	}

	shouldUpload := *upload || fileCfg.Upload
	if shouldUpload {
		cl := resolveClient(*profileFlag, *urlFlag, *tokenFlag)
		if cl.token == "" {
			return fmt.Errorf("--upload requires HEXU authentication; pass --token / set HEXU_TOKEN or run `hexu connect --url %s`", cl.base)
		}
		scanTypes := []string{}
		if !*noVulns {
			scanTypes = append(scanTypes, "dependency-vulnerabilities")
		}
		if !*noSecrets {
			scanTypes = append(scanTypes, "secret-detection")
		}
		if !*noMisconfig {
			scanTypes = append(scanTypes, "misconfiguration-detection")
		}

		// Re-enforce [redacted] defensively before building upload payload.
		secretsPayload := append([]ciscan.Observation(nil), report.Secrets...)
		for i := range secretsPayload {
			secretsPayload[i].RedactedMatch = "[redacted]"
		}
		misconfigPayload := append([]ciscan.Observation(nil), report.Misconfigs...)
		for i := range misconfigPayload {
			misconfigPayload[i].RedactedMatch = "[redacted]"
		}

		body := map[string]any{
			"provider":        meta.Provider,
			"repo_full_name":  meta.RepoFullName,
			"repo_url":        meta.RepoURL,
			"default_branch":  meta.DefaultBranch,
			"commit_sha":      meta.CommitSHA,
			"branch":          meta.Branch,
			"pr_number":       meta.PRNumber,
			"ci_source":       meta.CISource,
			"run_url":         meta.RunURL,
			"idempotency_key": meta.IdempotencyKey,
			"fail_on":         report.Gate.FailOn,
			"scan_types":      scanTypes,
			"engine_name":     "hexu-ci",
			"engine_version":  "0.1.0",
			"packages":        report.Packages,
			"findings":        report.Findings,
			"secrets":         secretsPayload,
			"misconfigs":      misconfigPayload,
			"warnings":        report.Warnings,
		}
		if strings.TrimSpace(*projectIDFlag) != "" {
			body["project_id"] = strings.TrimSpace(*projectIDFlag)
		}

		var uploaded ciUploadResponse
		if _, _, err := cl.doJSON(ctx, http.MethodPost, "/api/v1/ci/ingest", body, true, &uploaded); err != nil {
			return fmt.Errorf("upload CI scan to %s: %w", cl.base, err)
		}
		report.DashboardURL = uploaded.ProjectURL
		report.Summary.SuppressedByVEX += uploaded.Gate.SuppressedByVEX
		if uploaded.Gate.FailOn != "" {
			report.Gate.Passed = uploaded.Gate.Passed
			report.Gate.BlockingCount = uploaded.Gate.BlockingCount
			if uploaded.Gate.Passed {
				report.Gate.ExitCode = 0
			} else {
				report.Gate.ExitCode = 2
			}
		}
		fmt.Fprintf(os.Stderr, "HEXU dashboard: %s (suppressed_by_vex=%d, gate=%t)\n",
			uploaded.ProjectURL, uploaded.Gate.SuppressedByVEX, uploaded.Gate.Passed)
	}

	if *jsonOut != "" {
		rawJSON, err := ciscan.RenderJSON(report)
		if err != nil {
			return err
		}
		if err := writeArtifactFile(*jsonOut, append(rawJSON, '\n')); err != nil {
			return err
		}
	}
	if *sarifOut != "" {
		rawSARIF, err := ciscan.RenderSARIF(report)
		if err != nil {
			return err
		}
		if err := writeArtifactFile(*sarifOut, append(rawSARIF, '\n')); err != nil {
			return err
		}
	}
	if *sbomOut != "" {
		rawSBOM, err := ciscan.RenderSBOM(report, *sbomFormat)
		if err != nil {
			return err
		}
		if err := writeArtifactFile(*sbomOut, append(rawSBOM, '\n')); err != nil {
			return err
		}
	}

	md := ciscan.RenderMarkdownSummary(report)
	if *mdOut != "" {
		if err := writeArtifactFile(*mdOut, []byte(md)); err != nil {
			return err
		}
	}
	if *stepSummary {
		for _, envKey := range []string{"GITHUB_STEP_SUMMARY", "KERN_STEP_SUMMARY"} {
			if target := strings.TrimSpace(os.Getenv(envKey)); target != "" {
				f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
				if err == nil {
					_, _ = f.WriteString(md + "\n")
					_ = f.Close()
				}
			}
		}
	}

	if !*quiet {
		if *jsonOut != "" && !shouldUpload {
			fmt.Fprint(os.Stderr, md)
		} else {
			fmt.Print(md)
		}
	}

	if report.Gate.ExitCode != 0 {
		return &exitError{
			code: report.Gate.ExitCode,
			msg:  fmt.Sprintf("security gate failed: %d finding(s) at %s+ threshold", report.Gate.BlockingCount, strings.ToUpper(report.Gate.FailOn)),
		}
	}
	return nil
}

func takesFlagValue(flagName string) bool {
	switch flagName {
	case "--osv-url", "--fail-on", "--config", "--vex", "--baseline", "--sarif", "--sbom", "--sbom-format",
		"--json", "--markdown", "--url", "--token", "--profile", "--repo", "--project-id", "--provider",
		"--branch", "--commit":
		return true
	default:
		return false
	}
}

func writeArtifactFile(target string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	return os.WriteFile(target, data, 0o644)
}

type ciMetadata struct {
	Provider       string
	RepoFullName   string
	RepoURL        string
	DefaultBranch  string
	Branch         string
	CommitSHA      string
	PRNumber       int
	CISource       string
	RunURL         string
	IdempotencyKey string
}

func detectCIMetadata(root, repoOverride, providerOverride, branchOverride, commitOverride string) ciMetadata {
	meta := ciMetadata{Provider: "ci", DefaultBranch: "main"}

	switch {
	case os.Getenv("GITHUB_ACTIONS") == "true":
		meta.CISource = "github-actions"
		meta.Provider = "github"
		meta.RepoFullName = os.Getenv("GITHUB_REPOSITORY")
		meta.Branch = os.Getenv("GITHUB_REF_NAME")
		meta.CommitSHA = os.Getenv("GITHUB_SHA")
		server := strings.TrimRight(envOr("GITHUB_SERVER_URL", "https://github.com"), "/")
		if meta.RepoFullName != "" {
			meta.RepoURL = server + "/" + meta.RepoFullName
			if runID := os.Getenv("GITHUB_RUN_ID"); runID != "" {
				meta.RunURL = meta.RepoURL + "/actions/runs/" + runID
				meta.IdempotencyKey = "gha-" + runID + "-" + envOr("GITHUB_RUN_ATTEMPT", "1")
			}
		}
		if ref := os.Getenv("GITHUB_REF"); strings.HasPrefix(ref, "refs/pull/") {
			parts := strings.Split(ref, "/")
			if len(parts) >= 3 {
				meta.PRNumber, _ = strconv.Atoi(parts[2])
			}
		}
	case os.Getenv("KERN_CI") != "" || os.Getenv("KERN_RUN_ID") != "":
		meta.CISource = "kern"
		meta.RepoFullName = envOr("KERN_REPOSITORY", os.Getenv("GITHUB_REPOSITORY"))
		meta.Branch = os.Getenv("KERN_BRANCH")
		meta.CommitSHA = os.Getenv("KERN_SHA")
		if runID := os.Getenv("KERN_RUN_ID"); runID != "" {
			meta.IdempotencyKey = "kern-" + runID
		}
	case os.Getenv("GITLAB_CI") == "true":
		meta.CISource = "gitlab-ci"
		meta.Provider = "gitlab"
		meta.RepoFullName = os.Getenv("CI_PROJECT_PATH")
		meta.RepoURL = os.Getenv("CI_PROJECT_URL")
		meta.Branch = os.Getenv("CI_COMMIT_REF_NAME")
		meta.CommitSHA = os.Getenv("CI_COMMIT_SHA")
		meta.RunURL = os.Getenv("CI_PIPELINE_URL")
		if pid := os.Getenv("CI_JOB_ID"); pid != "" {
			meta.IdempotencyKey = "gitlab-" + pid
		}
	}

	if meta.CommitSHA == "" {
		meta.CommitSHA = gitCommand(root, "rev-parse", "HEAD")
	}
	if meta.Branch == "" {
		meta.Branch = gitCommand(root, "rev-parse", "--abbrev-ref", "HEAD")
	}
	if meta.RepoFullName == "" {
		if remote := gitCommand(root, "remote", "get-url", "origin"); remote != "" {
			if prov, slug, repoURL := parseGitRemote(remote); slug != "" {
				if meta.Provider == "ci" && prov != "" {
					meta.Provider = prov
				}
				meta.RepoFullName = slug
				if meta.RepoURL == "" {
					meta.RepoURL = repoURL
				}
			}
		}
	}
	if meta.RepoFullName == "" {
		meta.RepoFullName = "local/" + filepath.Base(root)
	}
	if providerOverride != "" {
		meta.Provider = strings.ToLower(strings.TrimSpace(providerOverride))
	}
	if repoOverride != "" {
		meta.RepoFullName = strings.TrimSpace(repoOverride)
	}
	if branchOverride != "" {
		meta.Branch = strings.TrimSpace(branchOverride)
	}
	if commitOverride != "" {
		meta.CommitSHA = strings.TrimSpace(commitOverride)
	}
	if meta.CISource == "" {
		meta.CISource = "hexu-cli"
	}
	// Note: parse unused json import check isn't needed if json used below? Wait: keep json only if needed.
	_ = json.Valid
	return meta
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func gitCommand(dir string, args ...string) string {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func parseGitRemote(raw string) (provider, fullName, webURL string) {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".git")
	switch {
	case strings.HasPrefix(s, "git@github.com:"):
		slug := strings.TrimPrefix(s, "git@github.com:")
		return "github", slug, "https://github.com/" + slug
	case strings.HasPrefix(s, "https://github.com/"):
		slug := strings.TrimPrefix(s, "https://github.com/")
		return "github", slug, "https://github.com/" + slug
	case strings.HasPrefix(s, "git@gitlab.com:"):
		slug := strings.TrimPrefix(s, "git@gitlab.com:")
		return "gitlab", slug, "https://gitlab.com/" + slug
	case strings.HasPrefix(s, "https://gitlab.com/"):
		slug := strings.TrimPrefix(s, "https://gitlab.com/")
		return "gitlab", slug, "https://gitlab.com/" + slug
	}
	return "", "", ""
}
