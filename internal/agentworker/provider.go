package agentworker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/dvorinka/hexu/internal/agentcontract"
)

const (
	maxStdoutBytes = 2 * 1024 * 1024
	maxStderrBytes = 64 * 1024
)

// ProviderRequest passes leased work and disposable workspace paths to a provider.
// BrokeredToken is strictly empty during propose phases.
type ProviderRequest struct {
	Work          agentcontract.WorkEnvelope
	RepoDir       string
	WorkDir       string
	RequestFile   string
	Repository    string
	BrokeredToken string
	Model         string
	Secrets       []string
}

// Provider abstracts pluggable external coding/remediation agents (command, claude-code, codex).
type Provider interface {
	Kind() agentcontract.Provider
	Provenance() string
	Propose(ctx context.Context, req ProviderRequest) (agentcontract.ProposalArtifact, string, error)
	Apply(ctx context.Context, req ProviderRequest) (agentcontract.PullRequestEvidence, string, error)
}

// NewProvider instantiates the configured remediation agent adapter.
func NewProvider(cfg Config) (Provider, error) {
	switch cfg.Provider {
	case agentcontract.ProviderCommand:
		return &CommandProvider{command: cfg.ProviderCommand}, nil
	case agentcontract.ProviderClaudeCode, agentcontract.ProviderCodex:
		return &CLIProvider{kind: cfg.Provider, command: cfg.ProviderCommand}, nil
	default:
		return nil, fmt.Errorf("unsupported agent provider %q", cfg.Provider)
	}
}

// CommandProvider invokes an operator-configured standalone executable directly without a shell.
type CommandProvider struct {
	command string
}

func (p *CommandProvider) Kind() agentcontract.Provider { return agentcontract.ProviderCommand }
func (p *CommandProvider) Provenance() string           { return "command:" + filepath.Base(p.command) }

func (p *CommandProvider) Propose(ctx context.Context, req ProviderRequest) (agentcontract.ProposalArtifact, string, error) {
	stdout, logExcerpt, err := runProviderProcess(ctx, p.command, nil, req)
	if err != nil {
		return agentcontract.ProposalArtifact{}, logExcerpt, err
	}
	var prop agentcontract.ProposalArtifact
	if err := decodeProviderJSON(stdout, &prop); err != nil {
		return agentcontract.ProposalArtifact{}, logExcerpt, fmt.Errorf("decode command proposal output: %w", err)
	}
	return prop, logExcerpt, nil
}

func (p *CommandProvider) Apply(ctx context.Context, req ProviderRequest) (agentcontract.PullRequestEvidence, string, error) {
	stdout, logExcerpt, err := runProviderProcess(ctx, p.command, nil, req)
	if err != nil {
		return agentcontract.PullRequestEvidence{}, logExcerpt, err
	}
	var pr agentcontract.PullRequestEvidence
	if err := decodeProviderJSON(stdout, &pr); err != nil {
		return agentcontract.PullRequestEvidence{}, logExcerpt, fmt.Errorf("decode command apply output: %w", err)
	}
	return pr, logExcerpt, nil
}

// CLIProvider wraps local non-interactive Claude Code (`claude`) or Codex (`codex`) CLIs.
type CLIProvider struct {
	kind    agentcontract.Provider
	command string
}

func (p *CLIProvider) Kind() agentcontract.Provider { return p.kind }
func (p *CLIProvider) Provenance() string           { return string(p.kind) + ":" + filepath.Base(p.command) }

func (p *CLIProvider) buildArgs(req ProviderRequest) []string {
	prompt := fmt.Sprintf(
		"HEXU agent run phase=%s project_id=%s task=%s. Read full structured specification in %s and respond ONLY with the contract JSON object.",
		req.Work.Phase, req.Work.ProjectID, req.Work.Title, req.RequestFile,
	)
	if p.kind == agentcontract.ProviderClaudeCode {
		args := []string{"--print", "--output-format", "json"}
		if req.Model != "" {
			args = append(args, "--model", req.Model)
		}
		return append(args, prompt)
	}
	args := []string{"exec", "--json"}
	if req.Model != "" {
		args = append(args, "--model", req.Model)
	}
	return append(args, prompt)
}

func (p *CLIProvider) Propose(ctx context.Context, req ProviderRequest) (agentcontract.ProposalArtifact, string, error) {
	stdout, logExcerpt, err := runProviderProcess(ctx, p.command, p.buildArgs(req), req)
	if err != nil {
		return agentcontract.ProposalArtifact{}, logExcerpt, err
	}
	var prop agentcontract.ProposalArtifact
	if err := decodeCLIOutput(stdout, &prop); err != nil {
		return agentcontract.ProposalArtifact{}, logExcerpt, fmt.Errorf("decode %s proposal output: %w", p.kind, err)
	}
	return prop, logExcerpt, nil
}

func (p *CLIProvider) Apply(ctx context.Context, req ProviderRequest) (agentcontract.PullRequestEvidence, string, error) {
	stdout, logExcerpt, err := runProviderProcess(ctx, p.command, p.buildArgs(req), req)
	if err != nil {
		return agentcontract.PullRequestEvidence{}, logExcerpt, err
	}
	var pr agentcontract.PullRequestEvidence
	if err := decodeCLIOutput(stdout, &pr); err != nil {
		return agentcontract.PullRequestEvidence{}, logExcerpt, fmt.Errorf("decode %s apply output: %w", p.kind, err)
	}
	return pr, logExcerpt, nil
}

func decodeCLIOutput(raw []byte, out any) error {
	if err := decodeProviderJSON(raw, out); err == nil {
		return nil
	}
	var wrapper struct {
		Result string `json:"result"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &wrapper); err == nil && strings.TrimSpace(wrapper.Result) != "" {
		return decodeProviderJSON([]byte(wrapper.Result), out)
	}
	return fmt.Errorf("output is not a valid JSON payload")
}

func decodeProviderJSON(raw []byte, out any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty provider stdout")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); err == nil {
		return fmt.Errorf("trailing JSON data in provider output")
	}
	return nil
}

func runProviderProcess(ctx context.Context, bin string, args []string, req ProviderRequest) ([]byte, string, error) {
	homeDir := filepath.Join(req.WorkDir, "home")
	tmpDir := filepath.Join(req.WorkDir, "tmp")
	for _, dir := range []string{homeDir, tmpDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, "", err
		}
	}

	cmd := exec.Command(bin, args...)
	cmd.Dir = req.RepoDir
	cmd.Env = buildSanitizedEnv(homeDir, tmpDir, req)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdoutBuf := &limitedBuffer{max: maxStdoutBytes}
	stderrBuf := &limitedBuffer{max: maxStderrBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, "", fmt.Errorf("start agent provider binary: %w", err)
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	select {
	case waitErr := <-waitCh:
		stderrText := redactSecrets(tailString(strings.TrimSpace(stderrBuf.String()), agentcontract.MaxLogExcerptBytes), req.Secrets...)
		if waitErr != nil {
			stdoutTail := redactSecrets(tailString(strings.TrimSpace(stdoutBuf.String()), 500), req.Secrets...)
			msg := stderrText
			if msg == "" {
				msg = stdoutTail
			}
			return nil, stderrText, fmt.Errorf("agent provider exited: %v (%s)", waitErr, tailString(msg, 600))
		}
		if stdoutBuf.truncated {
			return nil, stderrText, fmt.Errorf("agent provider stdout exceeded %d byte bound", maxStdoutBytes)
		}
		return stdoutBuf.Bytes(), stderrText, nil
	case <-ctx.Done():
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		waitErr := <-waitCh
		stderrText := redactSecrets(tailString(strings.TrimSpace(stderrBuf.String()), agentcontract.MaxLogExcerptBytes), req.Secrets...)
		if waitErr != nil {
			return nil, stderrText, fmt.Errorf("%w: %v", ctx.Err(), waitErr)
		}
		return nil, stderrText, ctx.Err()
	}
}

// buildSanitizedEnv strips all parent HEXU_* secrets and credentials and exposes
// only explicit runtime inputs; GitHub write tokens exist exclusively in apply phase.
func buildSanitizedEnv(homeDir, tmpDir string, req ProviderRequest) []string {
	pathEnv := os.Getenv("PATH")
	if strings.TrimSpace(pathEnv) == "" {
		pathEnv = "/usr/local/bin:/usr/bin:/bin"
	}
	env := []string{
		"PATH=" + pathEnv,
		"HOME=" + homeDir,
		"TMPDIR=" + tmpDir,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"HEXU_AGENT_PHASE=" + string(req.Work.Phase),
		"HEXU_AGENT_PROVIDER=" + string(req.Work.Provider),
		"HEXU_AGENT_WORKSPACE=" + req.RepoDir,
		"HEXU_AGENT_REQUEST_FILE=" + req.RequestFile,
	}
	if req.Model != "" {
		env = append(env, "HEXU_AGENT_MODEL="+req.Model)
	}
	if req.Work.Phase == agentcontract.PhaseApply && req.BrokeredToken != "" {
		env = append(env,
			"GITHUB_TOKEN="+req.BrokeredToken,
			"GH_TOKEN="+req.BrokeredToken,
		)
		if req.Repository != "" {
			env = append(env, "HEXU_AGENT_REPOSITORY="+req.Repository)
		}
	}
	return env
}
