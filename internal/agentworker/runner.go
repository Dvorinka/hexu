package agentworker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dvorinka/hexu/internal/agentcontract"
	"github.com/dvorinka/hexu/internal/inventory"
)

// Runner polls HEXU for agent work and executes providers inside isolated disposable directories.
type Runner struct {
	cfg      Config
	client   *Client
	provider Provider
	log      *log.Logger
}

// NewRunner constructs an isolated remediation agent worker runtime.
func NewRunner(cfg Config, logger *log.Logger) (*Runner, error) {
	if logger == nil {
		logger = log.New(os.Stderr, "hexu-agent-worker: ", log.LstdFlags|log.LUTC)
	}
	provider, err := NewProvider(cfg)
	if err != nil {
		return nil, err
	}
	return &Runner{
		cfg:      cfg,
		client:   NewClient(cfg.Server, cfg.Token),
		provider: provider,
		log:      logger,
	}, nil
}

// Serve polls HEXU until cancelled (or executes one iteration when Config.Once is set).
func (r *Runner) Serve(ctx context.Context) error {
	for {
		claimed, err := r.RunOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var status StatusError
			if errors.As(err, &status) && (status.Code == 401 || status.Code == 403) {
				return fmt.Errorf("agent worker authentication failed: %w", err)
			}
			r.log.Printf("run iteration error: %v", err)
		}
		if r.cfg.Once {
			return err
		}
		if claimed && err == nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.cfg.PollInterval):
		}
	}
}

// RunOnce claims at most one task matching local provider capabilities and executes it.
func (r *Runner) RunOnce(ctx context.Context) (bool, error) {
	work, err := r.client.Claim(ctx)
	if err != nil {
		return false, err
	}
	if work == nil {
		return false, nil
	}
	return true, r.ExecuteWork(ctx, *work)
}

type cancellationCause struct {
	mu     sync.Mutex
	reason string
}

func (c *cancellationCause) set(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reason == "" {
		c.reason = reason
	}
}

func (c *cancellationCause) get() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reason
}

func startLeaseSupervisor(parent context.Context, client *Client, work agentcontract.WorkEnvelope, cancel context.CancelFunc, cause *cancellationCause) *sync.WaitGroup {
	expiry := &atomic.Int64{}
	expiry.Store(work.Lease.ExpiresAt.UnixNano())
	wg := &sync.WaitGroup{}
	interval := time.Duration(work.Lease.HeartbeatIntervalSeconds) * time.Second
	wg.Add(2)

	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-parent.Done():
				return
			case <-ticker.C:
				hbCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
				hb, err := client.Heartbeat(hbCtx, work.AgentRunID)
				stop()
				if err != nil {
					cause.set("lease heartbeat failed: " + err.Error())
					cancel()
					return
				}
				expiry.Store(hb.LeaseExpiresAt.UnixNano())
				if hb.Cancel {
					reason := strings.TrimSpace(hb.CancellationReason)
					if reason == "" {
						reason = "cancelled by control plane"
					}
					cause.set(reason)
					cancel()
					return
				}
			}
		}
	}()

	go func() {
		defer wg.Done()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-parent.Done():
				return
			case <-ticker.C:
				if time.Now().UnixNano() > expiry.Load() {
					cause.set("lease expired")
					cancel()
					return
				}
			}
		}
	}()

	return wg
}

// ExecuteWork runs one leased agent WorkEnvelope inside a fresh mode-0700 workspace.
func (r *Runner) ExecuteWork(ctx context.Context, work agentcontract.WorkEnvelope) error {
	startedAt := time.Now().UTC()
	secrets := []string{r.cfg.Token}

	completeWith := func(res agentcontract.ResultEnvelope) error {
		res.Contract = agentcontract.Version
		res.AgentTaskID = work.AgentTaskID
		res.AgentRunID = work.AgentRunID
		res.OrgID = work.OrgID
		res.Phase = work.Phase
		res.InputDigest = work.InputDigest
		res.Provider = r.provider.Kind()
		res.ProviderProvenance = r.provider.Provenance()
		res.StartedAt = startedAt
		res.FinishedAt = time.Now().UTC()
		if res.FinishedAt.Before(startedAt) {
			res.FinishedAt = startedAt
		}
		res.LogExcerpt = boundedText(res.LogExcerpt, agentcontract.MaxLogExcerptBytes, secrets...)
		if res.Error != "" {
			res.Error = boundedText(res.Error, 1024, secrets...)
		}
		if res.CancellationReason != "" {
			res.CancellationReason = boundedText(res.CancellationReason, 512, secrets...)
		}
		completeCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return r.client.Complete(completeCtx, res)
	}

	if err := work.Validate(); err != nil {
		return completeWith(agentcontract.ResultEnvelope{Status: agentcontract.ResultFailed, Error: "invalid work envelope: " + err.Error()})
	}
	if work.Provider != r.provider.Kind() {
		return completeWith(agentcontract.ResultEnvelope{
			Status: agentcontract.ResultFailed,
			Error:  fmt.Sprintf("work provider %q does not match worker provider %q", work.Provider, r.provider.Kind()),
		})
	}
	if work.Phase == agentcontract.PhaseApply && !r.cfg.AllowApply {
		return completeWith(agentcontract.ResultEnvelope{
			Status: agentcontract.ResultFailed,
			Error:  "apply execution is disabled in worker configuration (HEXU_AGENT_WORKER_ALLOW_APPLY=false)",
		})
	}

	if err := os.MkdirAll(r.cfg.WorkDir, 0o700); err != nil {
		return completeWith(agentcontract.ResultEnvelope{Status: agentcontract.ResultFailed, Error: "workspace init failed: " + err.Error()})
	}
	workDir, err := os.MkdirTemp(r.cfg.WorkDir, "run-"+work.AgentRunID.String()+"-")
	if err != nil {
		return completeWith(agentcontract.ResultEnvelope{Status: agentcontract.ResultFailed, Error: "workspace init failed: " + err.Error()})
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	repoDir := filepath.Join(workDir, "repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		return completeWith(agentcontract.ResultEnvelope{Status: agentcontract.ResultFailed, Error: "workspace init failed: " + err.Error()})
	}

	timeout := time.Duration(work.TimeoutSeconds) * time.Second
	runCtx, cancelRun := context.WithTimeout(ctx, timeout)
	cause := &cancellationCause{}
	wg := startLeaseSupervisor(runCtx, r.client, work, cancelRun, cause)
	defer func() {
		cancelRun()
		wg.Wait()
	}()

	var brokeredCred BrokeredCredential
	var hasCredential bool
	defer func() {
		if !hasCredential {
			return
		}
		revokeCtx, cancelRevoke := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelRevoke()
		_ = r.client.RevokeCredential(revokeCtx, work.AgentRunID)
	}()

	maxBytes := min(int64(work.Isolation.MaxDiskMiB)*1024*1024, 32*1024*1024)
	archive, matErr := r.client.Materialize(runCtx, work.AgentRunID, maxBytes)
	if matErr != nil {
		return completeWith(r.failureOrCancel(runCtx.Err(), cause, "materialize failed: "+matErr.Error(), "", secrets...))
	}
	if _, extErr := extractSafeTar(archive, repoDir, maxBytes); extErr != nil {
		return completeWith(r.failureOrCancel(runCtx.Err(), cause, "materialize extract failed: "+extErr.Error(), "", secrets...))
	}

	if work.Phase == agentcontract.PhaseApply {
		cred, credErr := r.client.IssueCredential(runCtx, work.AgentRunID)
		if credErr != nil {
			return completeWith(r.failureOrCancel(runCtx.Err(), cause, "credential issue failed: "+credErr.Error(), "", secrets...))
		}
		brokeredCred = cred
		hasCredential = true
		secrets = append(secrets, cred.Token)
	}

	requestFile := filepath.Join(workDir, "request.json")
	reqPayload := struct {
		Work       agentcontract.WorkEnvelope `json:"work"`
		RepoDir    string                     `json:"repo_dir"`
		Repository string                     `json:"repository,omitempty"`
	}{
		Work:       work,
		RepoDir:    repoDir,
		Repository: brokeredCred.Repository,
	}
	reqBytes, err := json.MarshalIndent(reqPayload, "", "  ")
	if err != nil {
		return completeWith(r.failureOrCancel(runCtx.Err(), cause, "marshal agent request failed: "+err.Error(), "", secrets...))
	}
	if err := os.WriteFile(requestFile, reqBytes, 0o600); err != nil {
		return completeWith(r.failureOrCancel(runCtx.Err(), cause, "write agent request failed: "+err.Error(), "", secrets...))
	}

	provReq := ProviderRequest{
		Work:          work,
		RepoDir:       repoDir,
		WorkDir:       workDir,
		RequestFile:   requestFile,
		Repository:    brokeredCred.Repository,
		BrokeredToken: brokeredCred.Token,
		Model:         r.cfg.ProviderModel,
		Secrets:       secrets,
	}

	var propResult *agentcontract.ProposalArtifact
	var propDigest string
	var prResult *agentcontract.PullRequestEvidence
	var logExcerpt string
	var execErr error

	if work.Phase == agentcontract.PhasePropose {
		var prop agentcontract.ProposalArtifact
		prop, logExcerpt, execErr = r.provider.Propose(runCtx, provReq)
		if execErr == nil {
			prop.Provider = work.Provider
			if err := prop.Validate(work.Policy, work.TargetPaths); err != nil {
				execErr = fmt.Errorf("invalid proposal from agent: %w", err)
			} else {
				propDigest, err = prop.CanonicalDigest()
				if err != nil {
					execErr = err
				} else {
					propResult = &prop
				}
			}
		}
	} else {
		var pr agentcontract.PullRequestEvidence
		pr, logExcerpt, execErr = r.provider.Apply(runCtx, provReq)
		if execErr == nil {
			if err := pr.Validate(); err != nil {
				execErr = fmt.Errorf("invalid PR evidence from agent: %w", err)
			} else {
				prResult = &pr
				propDigest = work.ApprovedProposalDigest
			}
		}
	}

	if hasCredential {
		revokeCtx, cancelRevoke := context.WithTimeout(context.Background(), 10*time.Second)
		_ = r.client.RevokeCredential(revokeCtx, work.AgentRunID)
		cancelRevoke()
		hasCredential = false
	}

	runErr := runCtx.Err()
	cancelRun()
	wg.Wait()

	if reason := cause.get(); reason != "" {
		return completeWith(agentcontract.ResultEnvelope{
			Status:             agentcontract.ResultCancelled,
			LogExcerpt:         logExcerpt,
			CancellationReason: reason,
		})
	}
	if execErr != nil {
		return completeWith(r.failureOrCancel(runErr, cause, execErr.Error(), logExcerpt, secrets...))
	}

	return completeWith(agentcontract.ResultEnvelope{
		Status:         agentcontract.ResultSucceeded,
		ProposalDigest: propDigest,
		Proposal:       propResult,
		PullRequest:    prResult,
		LogExcerpt:     logExcerpt,
	})
}

func (r *Runner) failureOrCancel(runErr error, cause *cancellationCause, msg, logExcerpt string, secrets ...string) agentcontract.ResultEnvelope {
	if reason := cause.get(); reason != "" {
		return agentcontract.ResultEnvelope{
			Status:             agentcontract.ResultCancelled,
			LogExcerpt:         logExcerpt,
			CancellationReason: boundedText(reason, 512, secrets...),
		}
	}
	if errors.Is(runErr, context.Canceled) {
		return agentcontract.ResultEnvelope{
			Status:             agentcontract.ResultCancelled,
			LogExcerpt:         logExcerpt,
			CancellationReason: "worker run cancelled",
		}
	}
	if errors.Is(runErr, context.DeadlineExceeded) {
		return agentcontract.ResultEnvelope{
			Status:     agentcontract.ResultFailed,
			LogExcerpt: logExcerpt,
			Error:      "agent execution exceeded leased timeout",
		}
	}
	return agentcontract.ResultEnvelope{
		Status:     agentcontract.ResultFailed,
		LogExcerpt: logExcerpt,
		Error:      boundedText(msg, 1024, secrets...),
	}
}

func extractSafeTar(data []byte, destination string, maxBytes int64) (int, error) {
	reader := tar.NewReader(bytes.NewReader(data))
	var total int64
	count := 0
	seen := map[string]bool{}
	cleanDest := filepath.Clean(destination)
	rootPrefix := cleanDest + string(os.PathSeparator)

	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("read materialization tar: %w", err)
		}
		if header.Typeflag != tar.TypeReg {
			return 0, fmt.Errorf("materialization entry %q is not a regular file", header.Name)
		}
		if err := inventory.ValidateRepositoryPath(header.Name); err != nil {
			return 0, err
		}
		if seen[header.Name] {
			return 0, fmt.Errorf("materialization contains duplicate path %q", header.Name)
		}
		seen[header.Name] = true
		if header.Size < 0 || total+header.Size > maxBytes {
			return 0, fmt.Errorf("materialized files exceed leased disk byte limit")
		}
		target := filepath.Join(cleanDest, filepath.FromSlash(header.Name))
		if target != cleanDest && !bytes.HasPrefix([]byte(target), []byte(rootPrefix)) {
			return 0, fmt.Errorf("materialization path escapes destination")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return 0, err
		}
		file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return 0, err
		}
		written, copyErr := io.Copy(file, reader)
		closeErr := file.Close()
		if copyErr != nil {
			return 0, copyErr
		}
		if closeErr != nil {
			return 0, closeErr
		}
		if written != header.Size {
			return 0, fmt.Errorf("materialization file %q is truncated", header.Name)
		}
		total += written
		count++
	}
	return count, nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	max       int64
	truncated bool
}

// Write keeps only the trailing max bytes (tail ring) so subprocess
// fatal errors at the end of stderr survive for diagnostics. The
// truncated flag still trips whenever anything was dropped, preserving
// the oversize-stdout rejection for provider JSON payloads.
func (b *limitedBuffer) Write(p []byte) (int, error) {
	_, _ = b.buf.Write(p)
	if excess := int64(b.buf.Len()) - b.max; excess > 0 {
		b.buf.Next(int(excess))
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) String() string { return b.buf.String() }

func tailString(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[len(value)-max:]
}

func redactSecrets(value string, secrets ...string) string {
	out := value
	for _, secret := range secrets {
		if secret != "" {
			out = strings.ReplaceAll(out, secret, "[redacted]")
		}
	}
	return out
}

func boundedText(value string, limit int, secrets ...string) string {
	cleaned := strings.ToValidUTF8(strings.ReplaceAll(strings.TrimSpace(value), "\x00", ""), "")
	cleaned = redactSecrets(cleaned, secrets...)
	if len(cleaned) > limit {
		return cleaned[:limit]
	}
	return cleaned
}
