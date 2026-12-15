package updateworker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dvorinka/hexu/internal/updatecontract"
)

const (
	maxPlanReportBytes int64 = 16 * 1024 * 1024
	maxStderrLogBytes  int64 = 64 * 1024
)

// Runner claims queued HEXU update leases and executes the external Renovate binary
// inside disposable directories under fail-closed ADR 0002 bounds.
type Runner struct {
	cfg    Config
	client *Client
	log    *log.Logger
}

// NewRunner constructs an isolated update worker runtime.
func NewRunner(cfg Config, logger *log.Logger) *Runner {
	if logger == nil {
		logger = log.New(os.Stderr, "hexu-update-worker: ", log.LstdFlags|log.LUTC)
	}
	return &Runner{
		cfg:    cfg,
		client: NewClient(cfg.Server, cfg.Token),
		log:    logger,
	}
}

// Serve polls HEXU for queued update work until cancelled (or once when Config.Once is set).
func (r *Runner) Serve(ctx context.Context) error {
	for {
		claimed, err := r.RunOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var status StatusError
			if errors.As(err, &status) && (status.Code == 401 || status.Code == 403) {
				return fmt.Errorf("update worker authentication failed: %w", err)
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

// RunOnce claims at most one queued update run and executes it synchronously.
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

func startLeaseSupervisor(parent context.Context, client *Client, work updatecontract.WorkEnvelope, cancel context.CancelFunc, cause *cancellationCause) *sync.WaitGroup {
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
				hb, err := client.Heartbeat(hbCtx, work.UpdateRunID)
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

// ExecuteWork runs a single claimed WorkEnvelope end-to-end inside a disposable
// workspace and always attempts terminal result submission and token revocation.
func (r *Runner) ExecuteWork(ctx context.Context, work updatecontract.WorkEnvelope) error {
	startedAt := time.Now().UTC()
	secrets := []string{r.cfg.Token}

	completeWith := func(res updatecontract.ResultEnvelope) error {
		res.Contract = updatecontract.Version
		res.UpdateRequestID = work.UpdateRequestID
		res.UpdateRunID = work.UpdateRunID
		res.OrgID = work.OrgID
		res.Phase = work.Phase
		res.InputDigest = work.InputDigest
		res.Engine = work.Engine
		res.StartedAt = startedAt
		res.FinishedAt = time.Now().UTC()
		if res.FinishedAt.Before(startedAt) {
			res.FinishedAt = startedAt
		}
		completeCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return r.client.Complete(completeCtx, res)
	}

	if err := work.Validate(); err != nil {
		return completeWith(updatecontract.ResultEnvelope{
			Status: updatecontract.ResultFailed,
			Errors: []updatecontract.UpdateError{boundedUpdateError("invalid_work_envelope", err, false, secrets...)},
		})
	}
	if work.Phase == updatecontract.PhaseApply && !r.cfg.AllowApply {
		return completeWith(updatecontract.ResultEnvelope{
			Status: updatecontract.ResultFailed,
			Errors: []updatecontract.UpdateError{boundedUpdateError("apply_disabled", fmt.Errorf("apply execution is disabled in worker configuration (HEXU_UPDATE_WORKER_ALLOW_APPLY=false)"), false, secrets...)},
		})
	}

	if err := os.MkdirAll(r.cfg.WorkDir, 0o700); err != nil {
		return completeWith(updatecontract.ResultEnvelope{
			Status: updatecontract.ResultFailed,
			Errors: []updatecontract.UpdateError{boundedUpdateError("workspace_init_failed", err, true, secrets...)},
		})
	}
	workDir, err := os.MkdirTemp(r.cfg.WorkDir, "run-"+work.UpdateRunID.String()+"-")
	if err != nil {
		return completeWith(updatecontract.ResultEnvelope{
			Status: updatecontract.ResultFailed,
			Errors: []updatecontract.UpdateError{boundedUpdateError("workspace_init_failed", err, true, secrets...)},
		})
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	repoDir := filepath.Join(workDir, "repo")
	cacheDir := filepath.Join(workDir, "renovate-cache")
	tmpDir := filepath.Join(workDir, "tmp")
	for _, dir := range []string{repoDir, cacheDir, tmpDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return completeWith(updatecontract.ResultEnvelope{
				Status: updatecontract.ResultFailed,
				Errors: []updatecontract.UpdateError{boundedUpdateError("workspace_init_failed", err, true, secrets...)},
			})
		}
	}

	configPath := filepath.Join(workDir, "renovate.json")
	reportPath := filepath.Join(workDir, "renovate-report.json")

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
		_ = r.client.RevokeCredential(revokeCtx, work.UpdateRunID)
	}()

	var repositorySlug string
	if work.Phase == updatecontract.PhasePlan {
		maxBytes := min(int64(work.Isolation.MaxDiskMiB)*1024*1024, 32*1024*1024)
		archive, matErr := r.client.Materialize(runCtx, work.UpdateRunID, maxBytes)
		if matErr != nil {
			return completeWith(r.failureOrCancel(runCtx, cause, "materialize_failed", matErr, true, secrets...))
		}
		if _, extErr := extractManifestTar(archive, repoDir, maxBytes); extErr != nil {
			return completeWith(r.failureOrCancel(runCtx, cause, "materialize_extract_failed", extErr, false, secrets...))
		}
	} else {
		cred, credErr := r.client.IssueCredential(runCtx, work.UpdateRunID)
		if credErr != nil {
			return completeWith(r.failureOrCancel(runCtx, cause, "credential_issue_failed", credErr, true, secrets...))
		}
		brokeredCred = cred
		hasCredential = true
		repositorySlug = cred.Repository
		secrets = append(secrets, cred.Token)
	}

	if work.Engine.Name == updatecontract.EngineLockfileRegen {
		return r.executeLockfileRegenWork(runCtx, work, repoDir, workDir, tmpDir, brokeredCred, &hasCredential, secrets, cause, cancelRun, wg, completeWith)
	}

	renovateConfig, configWarnings, err := BuildRenovateConfig(work, repoDir, reportPath, repositorySlug)
	if err != nil {
		return completeWith(r.failureOrCancel(runCtx, cause, "config_build_failed", err, false, secrets...))
	}
	if err := os.WriteFile(configPath, renovateConfig, 0o600); err != nil {
		return completeWith(r.failureOrCancel(runCtx, cause, "config_write_failed", err, true, secrets...))
	}

	execDir := workDir
	if work.Phase == updatecontract.PhasePlan {
		execDir = repoDir
	}
	renovateToken := ""
	if work.Phase == updatecontract.PhaseApply {
		renovateToken = brokeredCred.Token
	}

	renovateTail, err := r.runRenovateProcess(runCtx, execDir, workDir, cacheDir, tmpDir, configPath, renovateToken, secrets...)
	if err != nil {
		return completeWith(r.failureOrCancel(runCtx, cause, "renovate_failed", err, true, secrets...))
	}

	reportBytes, readErr := readLimitedFile(reportPath, maxPlanReportBytes)
	if readErr != nil {
		return completeWith(r.failureOrCancel(runCtx, cause, "report_read_failed", readErr, false, secrets...))
	}

	// Revoke apply credentials immediately after Renovate finishes and before submitting completion.
	if hasCredential {
		revokeCtx, cancelRevoke := context.WithTimeout(context.Background(), 10*time.Second)
		_ = r.client.RevokeCredential(revokeCtx, work.UpdateRunID)
		cancelRevoke()
		hasCredential = false
	}

	// Ensure lease supervisor goroutines observe completion cleanly.
	cancelRun()
	wg.Wait()

	if reason := cause.get(); reason != "" {
		return completeWith(updatecontract.ResultEnvelope{
			Status:             updatecontract.ResultCancelled,
			CancellationReason: boundedReason(reason, secrets...),
		})
	}

	if work.Phase == updatecontract.PhasePlan {
		plan, digest, parseErr := ParseRenovatePlanReport(reportBytes, work.Grouping, configWarnings)
		if parseErr != nil {
			return completeWith(updatecontract.ResultEnvelope{
				Status: updatecontract.ResultFailed,
				Errors: []updatecontract.UpdateError{boundedUpdateError("plan_parse_failed", fmt.Errorf("%w (renovate stdout tail: %s)", parseErr, renovateTail), false, secrets...)},
			})
		}
		return completeWith(updatecontract.ResultEnvelope{
			Status:     updatecontract.ResultSucceeded,
			PlanDigest: digest,
			Plan:       &plan,
		})
	}

	prEvidence, prErr := ExtractPullRequestEvidence(reportBytes, "")
	if prErr != nil {
		return completeWith(updatecontract.ResultEnvelope{
			Status: updatecontract.ResultFailed,
			Errors: []updatecontract.UpdateError{boundedUpdateError("pr_evidence_invalid", fmt.Errorf("%w (renovate stdout tail: %s)", prErr, renovateTail), false, secrets...)},
		})
	}
	return completeWith(updatecontract.ResultEnvelope{
		Status:      updatecontract.ResultSucceeded,
		PlanDigest:  work.ApprovedPlanDigest,
		PullRequest: &prEvidence,
	})
}

// runRenovateProcess executes Renovate and returns the tail of its
// stdout (where Renovate logs diagnostics) so report-parse and
// evidence failures can surface the underlying Renovate/GitHub error
// instead of a bare validation message.
func (r *Runner) runRenovateProcess(ctx context.Context, execDir, workDir, cacheDir, tmpDir, configPath, renovateToken string, secrets ...string) (string, error) {
	cmd := exec.Command(r.cfg.RenovatePath)
	cmd.Dir = execDir
	cmd.Env = buildSanitizedEnv(workDir, cacheDir, tmpDir, configPath, renovateToken)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdoutBuf := &limitedBuffer{max: maxStderrLogBytes}
	stderrBuf := &limitedBuffer{max: maxStderrLogBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start renovate binary: %w", err)
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	select {
	case waitErr := <-waitCh:
		if waitErr != nil {
			// Renovate logs its diagnostics (including fatal errors) to
			// stdout; stderr carries only runtime warnings such as node
			// deprecation notices. Prefer stdout so the stored error
			// excerpt shows the actual failure.
			errText := strings.TrimSpace(stdoutBuf.String())
			if errText == "" {
				errText = strings.TrimSpace(stderrBuf.String())
			}
			return "", fmt.Errorf("renovate exited: %v (%s)", waitErr, redactSecrets(tailString(errText, 700), secrets...))
		}
		return tailString(strings.TrimSpace(stdoutBuf.String()), 900), nil
	case <-ctx.Done():
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		if waitErr := <-waitCh; waitErr != nil {
			return "", fmt.Errorf("%w: %v", ctx.Err(), waitErr)
		}
		return "", ctx.Err()
	}
}

func (r *Runner) failureOrCancel(runCtx context.Context, cause *cancellationCause, code string, err error, retryable bool, secrets ...string) updatecontract.ResultEnvelope {
	if reason := cause.get(); reason != "" {
		return updatecontract.ResultEnvelope{
			Status:             updatecontract.ResultCancelled,
			CancellationReason: boundedReason(reason, secrets...),
		}
	}
	if errors.Is(runCtx.Err(), context.Canceled) {
		return updatecontract.ResultEnvelope{
			Status:             updatecontract.ResultCancelled,
			CancellationReason: "worker run cancelled",
		}
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return updatecontract.ResultEnvelope{
			Status: updatecontract.ResultFailed,
			Errors: []updatecontract.UpdateError{boundedUpdateError("execution_timeout", fmt.Errorf("update execution exceeded leased timeout"), true, secrets...)},
		}
	}
	return updatecontract.ResultEnvelope{
		Status: updatecontract.ResultFailed,
		Errors: []updatecontract.UpdateError{boundedUpdateError(code, err, retryable, secrets...)},
	}
}

// buildSanitizedEnv constructs an explicit allowlisted environment for the Renovate
// subprocess, stripping all parent HEXU_* credentials and worker configuration.
func buildSanitizedEnv(workDir, cacheDir, tmpDir, configPath, renovateToken string) []string {
	pathEnv := os.Getenv("PATH")
	if strings.TrimSpace(pathEnv) == "" {
		pathEnv = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	env := []string{
		"PATH=" + pathEnv,
		"HOME=" + workDir,
		"TMPDIR=" + tmpDir,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"NO_COLOR=1",
		"RENOVATE_CONFIG_FILE=" + configPath,
		"RENOVATE_BASE_DIR=" + cacheDir,
		"RENOVATE_CACHE_DIR=" + cacheDir,
		"RENOVATE_AUTODISCOVER=false",
		"RENOVATE_ONBOARDING=false",
		"RENOVATE_REQUIRE_CONFIG=ignored",
		"RENOVATE_ALLOW_SCRIPTS=false",
		"RENOVATE_ALLOW_POST_UPGRADE_COMMAND_TEMPLATING=false",
		"RENOVATE_AUTOMERGE=false",
		// Debug logs make Renovate's abort reasons (status checks,
		// repository-changed, API errors) visible in the bounded stdout
		// tail captured for failure envelopes; volume is capped by the
		// tail-ring buffers.
		"LOG_LEVEL=debug",
	}
	for _, tlsKey := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
		if value := strings.TrimSpace(os.Getenv(tlsKey)); value != "" {
			env = append(env, tlsKey+"="+value)
		}
	}
	if strings.TrimSpace(renovateToken) != "" {
		env = append(env, "RENOVATE_TOKEN="+renovateToken)
	}
	return env
}

func readLimitedFile(path string, maxBytes int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("renovate report exceeds %d byte limit", maxBytes)
	}
	return data, nil
}

func boundedUpdateError(code string, err error, retryable bool, secrets ...string) updatecontract.UpdateError {
	msg := redactSecrets(strings.TrimSpace(err.Error()), secrets...)
	if msg == "" {
		msg = code
	}
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	return updatecontract.UpdateError{Code: code, Message: msg, Retryable: retryable}
}

func boundedReason(reason string, secrets ...string) string {
	clean := redactSecrets(strings.TrimSpace(reason), secrets...)
	if clean == "" {
		return "cancelled"
	}
	if len(clean) > 500 {
		return clean[:500]
	}
	return clean
}

func tailString(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[len(value)-max:]
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int64
}

// Write keeps only the trailing max bytes (tail ring): subprocess fatal
// errors print at the end of stderr, after startup warnings, so a
// head-keeping buffer would discard exactly the diagnostics callers need.
func (b *limitedBuffer) Write(p []byte) (int, error) {
	_, _ = b.buf.Write(p)
	if excess := int64(b.buf.Len()) - b.max; excess > 0 {
		b.buf.Next(int(excess))
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}
