package scanworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dvorinka/hexu/internal/scancontract"
)

// Runner is the isolated worker executable runtime. In this initial slice its
// isolation boundary is a separate process plus a disposable directory; it is
// intentionally not labeled production sandboxing.
type Runner struct {
	cfg    Config
	client *Client
	log    *log.Logger
}

func NewRunner(cfg Config, logger *log.Logger) *Runner {
	if logger == nil {
		logger = log.New(os.Stderr, "hexu-scan-worker: ", log.LstdFlags|log.LUTC)
	}
	return &Runner{cfg: cfg, client: NewClient(cfg.Server, cfg.Token), log: logger}
}

// Serve claims and executes work. It retries transient claim failures and is
// intentionally small enough to run under systemd, a container supervisor, or a
// development shell.
func (r *Runner) Serve(ctx context.Context) error {
	if r.cfg.IsolationBackend == "bubblewrap" {
		if err := preflightSandbox(ctx, r.cfg); err != nil {
			return fmt.Errorf("bubblewrap isolation backend unavailable; refusing to claim work: %w", err)
		}
		r.log.Printf("bubblewrap isolation backend preflight passed")
	} else {
		r.log.Printf("WARNING: explicit opt-in development isolation backend selected; scans are not sandboxed")
	}
	conc := r.cfg.Concurrency
	if conc <= 1 {
		return r.runSlot(ctx)
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.runSlot(ctx); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return firstErr
}

func (r *Runner) runSlot(ctx context.Context) error {
	for {
		work, err := r.client.Claim(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if status, ok := err.(StatusError); ok && (status.Code == 401 || status.Code == 403) {
				return fmt.Errorf("scan worker authentication failed: %w", err)
			}
			r.log.Printf("claim failed: %v", err)
		} else if work != nil {
			runErr := r.ExecuteWork(ctx, *work)
			if runErr != nil {
				r.log.Printf("scan run %s failed before accepted completion: %v", work.ScanRunID, runErr)
			}
			if r.cfg.Once {
				return runErr
			}
		} else if r.cfg.Once {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.cfg.PollInterval):
		}
	}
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

func startLeaseSupervisor(parent context.Context, client *Client, work scancontract.WorkEnvelope, cancel context.CancelFunc, cause *cancellationCause) (*atomic.Int64, *sync.WaitGroup) {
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
				requestCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
				heartbeat, err := client.Heartbeat(requestCtx, work.ScanRunID)
				stop()
				if err != nil {
					cause.set("lease heartbeat failed: " + err.Error())
					cancel()
					return
				}
				expiry.Store(heartbeat.LeaseExpiresAt.UnixNano())
				if heartbeat.Cancel {
					reason := strings.TrimSpace(heartbeat.CancellationReason)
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
	return expiry, wg
}

func artifactBytes(data []byte, kind scancontract.ArtifactKind, key, mediaType, schema string) scancontract.ArtifactRef {
	sum := sha256.Sum256(data)
	return scancontract.ArtifactRef{Kind: kind, Storage: "control-plane", Key: key, SHA256: hex.EncodeToString(sum[:]), SizeBytes: int64(len(data)), MediaType: mediaType, Schema: schema}
}

func scanError(code string, err error) scancontract.ScanError {
	return scanErrorRetryable(code, err, true)
}

func scanErrorRetryable(code string, err error, retryable bool) scancontract.ScanError {
	message := err.Error()
	if len(message) > 1000 {
		message = message[:1000]
	}
	return scancontract.ScanError{Code: code, Message: message, Retryable: retryable}
}

// scannerExitScanError classifies terminal scanner exits. OSV exit 128 with
// its documented no-package-sources message writes no raw JSON, so retrying the
// same immutable input cannot produce scan evidence.
func scannerExitScanError(exitCode int, stderr string) scancontract.ScanError {
	if exitCode == 128 && strings.Contains(stderr, "No package sources found") {
		return scanErrorRetryable("scanner_no_package_sources", fmt.Errorf("osv-scanner found no package sources and wrote no raw output"), false)
	}
	return scanError("scanner_exit", fmt.Errorf("osv-scanner exited %d: %s", exitCode, tail(strings.TrimSpace(stderr), 700)))
}

func readRawOutput(path string, maxOutputBytes, maxArtifactBytes int64) ([]byte, string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, "raw_output_missing", err
	}
	if info.Size() > maxOutputBytes || info.Size() > maxArtifactBytes {
		return nil, "raw_output_too_large", fmt.Errorf("raw output is %d bytes", info.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "raw_output_read", err
	}
	return data, "", nil
}

func tail(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[len(value)-limit:]
}

// sandboxSetupExitCode is hexu-sandbox's own setup-failure exit status;
// sandboxOutputOversizeExitCode is emitted when copied output exceeds bounds.
// Supported scanner engines never exit with these codes.
const (
	sandboxSetupExitCode          = 70
	sandboxOutputOversizeExitCode = 71
)

// sandboxEngineDataMountPath is the fixed read-only in-sandbox mount point for
// provisioned engine data such as the Grype vulnerability database.
const sandboxEngineDataMountPath = "/engine-data"

func scanInputPath(hostSourceDir string, sandboxed bool) string {
	if sandboxed {
		return "/work/input"
	}
	return hostSourceDir
}

func scanRawPath(workspaceRoot string, sandboxed bool, filename string) string {
	if sandboxed {
		return "/work/" + filename
	}
	return filepath.Join(workspaceRoot, filename)
}

type rawArtifactTransformer interface {
	TransformRaw([]byte) ([]byte, error)
}

func transformRawArtifact(adapter scanAdapter, raw []byte) ([]byte, error) {
	transformer, ok := adapter.(rawArtifactTransformer)
	if !ok {
		return raw, nil
	}
	return transformer.TransformRaw(raw)
}

func (r *Runner) acquireInputArchive(ctx context.Context, work scancontract.WorkEnvelope) ([]byte, string, bool, error) {
	switch work.Target.Kind {
	case scancontract.TargetRepositorySnapshot:
		archive, err := r.client.Materialize(ctx, work.ScanRunID, work.Isolation.MaxArtifactBytes)
		if err != nil {
			return nil, "materialization_failed", true, err
		}
		return archive, "", true, nil
	case scancontract.TargetFilesystemArchive:
		var matches []scancontract.ArtifactRef
		for _, ref := range work.InputArtifacts {
			if ref.Kind == scancontract.ArtifactInput && ref.SHA256 == work.Target.Reference {
				matches = append(matches, ref)
			}
		}
		if len(matches) != 1 {
			return nil, "input_artifact_missing", false, fmt.Errorf("expected exactly 1 input archive matching target %s, found %d", work.Target.Reference, len(matches))
		}
		archive, err := r.client.DownloadInputArtifact(ctx, work.ScanRunID, matches[0], work.Isolation.MaxArtifactBytes)
		if err != nil {
			return nil, "input_artifact_download_failed", true, err
		}
		return archive, "", true, nil
	default:
		return nil, "target_unsupported", false, fmt.Errorf("worker does not support scan target kind %q", work.Target.Kind)
	}
}

// ExecuteWork executes one claimed scan attempt and submits exactly one terminal
// result when the control plane still accepts it. All scanner input is confined
// to a disposable directory; no shell is used.
func (r *Runner) ExecuteWork(parent context.Context, work scancontract.WorkEnvelope) error {
	if err := work.Validate(); err != nil {
		return fmt.Errorf("refusing invalid work envelope: %w", err)
	}
	started := time.Now().UTC()
	runCtx, cancel := context.WithCancel(parent)
	cause := &cancellationCause{}
	_, supervisor := startLeaseSupervisor(runCtx, r.client, work, cancel, cause)
	defer func() {
		cancel()
		supervisor.Wait()
	}()

	workspaceRoot := filepath.Join(r.cfg.WorkDir, work.ScanRunID.String())
	if err := os.MkdirAll(workspaceRoot, 0o700); err != nil {
		return fmt.Errorf("create scan workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(workspaceRoot) }()
	sourceDir := filepath.Join(workspaceRoot, "input")
	if err := os.MkdirAll(sourceDir, 0o700); err != nil {
		return fmt.Errorf("create scan source directory: %w", err)
	}

	var logBuffer bytes.Buffer
	logf := func(format string, args ...any) {
		fmt.Fprintf(&logBuffer, format+"\n", args...)
	}
	sandboxed := r.cfg.IsolationBackend == "bubblewrap"
	if sandboxed {
		logf("hexu-scan-worker bubblewrap namespace backend; seccomp, zero caps, bounded tmpfs workspace, cgroup memory/PID/CPU limits")
	} else {
		logf("hexu-scan-worker explicit opt-in development process isolation; production sandboxing is disabled")
	}
	logf("scan_request_id=%s scan_run_id=%s isolation_backend=%s", work.ScanRequestID, work.ScanRunID, r.cfg.IsolationBackend)

	status := scancontract.ResultFailed
	var errorsOut []scancontract.ScanError
	var summary scancontract.ScanSummary
	var rawRef, normalizedRef *scancontract.ArtifactRef
	var rawBytes, normalizedBytes []byte
	executed := false

	adapter, adapterErr := adapterFor(work)
	if adapterErr != nil {
		errorsOut = append(errorsOut, scanErrorRetryable("adapter_unsupported", adapterErr, false))
		logf("adapter dispatch failed: %v", adapterErr)
	} else if work.Engine.ConfigSHA256 != adapter.ConfigSHA256() {
		err := fmt.Errorf("engine config %s is unsupported; worker contract requires exact default config digest %s", work.Engine.ConfigSHA256, adapter.ConfigSHA256())
		errorsOut = append(errorsOut, scanError("engine_config_unsupported", err))
		logf("engine config verification failed: %v", err)
	} else if err := adapter.VerifyVersion(runCtx, adapter.EnginePath(r.cfg), work.Engine.Version); err != nil {
		errorsOut = append(errorsOut, scanError("engine_version_mismatch", err))
		logf("engine version verification failed: %v", err)
	} else if archive, errCode, retryable, err := r.acquireInputArchive(runCtx, work); err != nil {
		errorsOut = append(errorsOut, scanErrorRetryable(errCode, err, retryable))
		logf("input archive acquisition failed (%s): %v", errCode, err)
	} else if count, err := extractManifestTar(archive, sourceDir, work.Isolation.MaxArtifactBytes); err != nil {
		errorsOut = append(errorsOut, scanError("materialization_extract_failed", err))
		logf("materialization extraction failed: %v", err)
	} else if argv, err := adapter.Command(work, scanInputPath(sourceDir, sandboxed), scanRawPath(workspaceRoot, sandboxed, adapter.RawFilename())); err != nil {
		errorsOut = append(errorsOut, scanError("adapter_command_invalid", err))
		logf("adapter command invalid: %v; files=%d", err, count)
	} else {
		argv[0] = adapter.EnginePath(r.cfg)
		executed = true
		engineData := adapter.EngineDataDir(r.cfg)
		dataPath := engineData
		if sandboxed && engineData != "" {
			dataPath = sandboxEngineDataMountPath
		}
		if engineData != "" {
			if info, err := os.Stat(engineData); err != nil || !info.IsDir() {
				err := fmt.Errorf("provisioned engine data directory %s is unavailable; run the engine data provisioning script on this worker host", engineData)
				errorsOut = append(errorsOut, scanErrorRetryable("engine_data_unavailable", err, false))
				logf("engine data verification failed: %v", err)
				executed = false
			}
		}
		scannerEnv := adapter.ScannerEnv(dataPath)
		if executed {
			logf("engine_version_verified=%s version=%s", work.Engine.Name, work.Engine.Version)
			logf("executing argv=%q", strings.Join(argv, " "))
			streamCap := work.Isolation.MaxOutputBytes
			if streamCap > 1024*1024 {
				streamCap = 1024 * 1024
			}
			var process processResult
			if sandboxed {
				executionCfg := r.cfg
				executionCfg.EnginePath = adapter.EnginePath(r.cfg)
				process = executeSandboxedProcess(runCtx, executionCfg, argv, workspaceRoot, adapter.RawFilename(), streamCap, work.Isolation, engineData, scannerEnv)
			} else {
				process = executeProcess(runCtx, argv, workspaceRoot, streamCap, scannerEnv)
			}
			logf("exit_code=%d output_capped=%t\nstdout:\n%s\nstderr:\n%s", process.ExitCode, process.OutputCapped, tail(process.Stdout, 8192), tail(process.Stderr, 8192))
			if cause.get() != "" {
				status = scancontract.ResultCancelled
			} else if process.ContextErr != nil {
				errorsOut = append(errorsOut, scanError("scanner_deadline", process.ContextErr))
			} else if process.OOMKilled {
				errorsOut = append(errorsOut, scanErrorRetryable("scanner_oom_killed", fmt.Errorf("scan cgroup exceeded %d MiB memory limit and was OOM-killed", work.Isolation.MaxMemoryMiB), false))
			} else if sandboxed && process.ExitCode == sandboxOutputOversizeExitCode {
				errorsOut = append(errorsOut, scanError("raw_output_too_large", fmt.Errorf("scanner output exceeded %d bytes", work.Isolation.MaxOutputBytes)))
			} else if sandboxed && (process.ExitCode == sandboxSetupExitCode || process.ExitCode == -1) {
				errorsOut = append(errorsOut, scanError("sandbox_failed", fmt.Errorf("sandbox backend failed before or around scanner execution (exit %d): %s", process.ExitCode, tail(strings.TrimSpace(process.Stderr), 700))))
			} else if process.OutputCapped {
				errorsOut = append(errorsOut, scanError("scanner_output_cap", fmt.Errorf("scanner stdout or stderr exceeded %d bytes", work.Isolation.MaxOutputBytes)))
			} else if !adapter.SuccessfulExit(process.ExitCode) {
				errorsOut = append(errorsOut, adapter.ExitError(process.ExitCode, process.Stderr))
			} else {
				rawPath := filepath.Join(workspaceRoot, adapter.RawFilename())
				if data, code, err := readRawOutput(rawPath, work.Isolation.MaxOutputBytes, work.Isolation.MaxArtifactBytes); err != nil {
					errorsOut = append(errorsOut, scanError(code, err))
				} else if transformed, err := transformRawArtifact(adapter, data); err != nil {
					errorsOut = append(errorsOut, scanError("raw_redaction_failed", err))
				} else if normalized, scanSummary, err := adapter.Normalize(work, data, scanInputPath(sourceDir, sandboxed)); err != nil {
					errorsOut = append(errorsOut, scanError("normalize_failed", err))
				} else if encoded, err := json.Marshal(normalized); err != nil {
					errorsOut = append(errorsOut, scanError("normalize_encode_failed", err))
				} else if int64(len(encoded)) > work.Isolation.MaxArtifactBytes {
					errorsOut = append(errorsOut, scanError("normalized_output_too_large", fmt.Errorf("normalized output is %d bytes", len(encoded))))
				} else {
					rawBytes = transformed
					normalizedBytes = encoded
					summary = scanSummary
					status = scancontract.ResultSucceeded
				}
			}
		}
	}

	if cause.get() != "" {
		status = scancontract.ResultCancelled
	}
	if status == scancontract.ResultSucceeded {
		prefix := "orgs/" + work.OrgID.String() + "/scan-runs/" + work.ScanRunID.String() + "/"
		raw := artifactBytes(rawBytes, scancontract.ArtifactRawOutput, prefix+"raw/"+adapter.RawFilename(), adapter.RawMediaType(), adapter.RawSchema())
		normalized := artifactBytes(normalizedBytes, scancontract.ArtifactNormalizedOutput, prefix+"normalized/"+adapter.NormalizedFilename(), "application/json", adapter.NormalizedSchema())
		if uploadedRaw, err := r.client.UploadArtifact(runCtx, work.ScanRunID, raw, rawBytes); err != nil {
			errorsOut = append(errorsOut, scanError("raw_upload_failed", err))
			status = scancontract.ResultFailed
		} else if uploadedNormalized, err := r.client.UploadArtifact(runCtx, work.ScanRunID, normalized, normalizedBytes); err != nil {
			errorsOut = append(errorsOut, scanError("normalized_upload_failed", err))
			status = scancontract.ResultFailed
		} else {
			rawRef = &uploadedRaw
			normalizedRef = &uploadedNormalized
		}
	}
	if cause.get() != "" {
		status = scancontract.ResultCancelled
	}
	if !executed && status == scancontract.ResultFailed && len(errorsOut) == 0 {
		errorsOut = append(errorsOut, scanError("worker_error", fmt.Errorf("scanner did not execute")))
	}

	finished := time.Now().UTC()
	logf("terminal_status=%s errors=%d", status, len(errorsOut))
	var logRef *scancontract.ArtifactRef
	if int64(logBuffer.Len()) <= work.Isolation.MaxArtifactBytes {
		prefix := "orgs/" + work.OrgID.String() + "/scan-runs/" + work.ScanRunID.String() + "/"
		logData := logBuffer.Bytes()
		logArtifact := artifactBytes(logData, scancontract.ArtifactLog, prefix+"log/execution.log", "text/plain", "")
		if uploadedLog, err := r.client.UploadArtifact(runCtx, work.ScanRunID, logArtifact, logData); err == nil {
			logRef = &uploadedLog
		} else {
			logf("execution log upload failed: %v", err)
		}
	}

	cancellationReason := ""
	if status == scancontract.ResultCancelled {
		cancellationReason = cause.get()
		if cancellationReason == "" {
			cancellationReason = "scan worker execution cancelled"
		}
	}
	result := scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: work.ScanRequestID, ScanRunID: work.ScanRunID, OrgID: work.OrgID,
		InputDigest: work.InputDigest, Status: status,
		Engine:    scancontract.EngineEvidence{Name: work.Engine.Name, Version: work.Engine.Version, ConfigSHA256: work.Engine.ConfigSHA256},
		StartedAt: started, FinishedAt: finished, RawOutput: rawRef, NormalizedOutput: normalizedRef, Log: logRef,
		Summary: summary, Errors: errorsOut, CancellationReason: cancellationReason,
	}
	if status == scancontract.ResultFailed && len(result.Errors) == 0 {
		result.Errors = []scancontract.ScanError{scanError("worker_error", fmt.Errorf("scanner execution failed without a more specific error"))}
	}
	if err := result.Validate(); err != nil {
		return fmt.Errorf("worker constructed invalid result envelope: %w", err)
	}
	if err := r.client.Complete(context.Background(), result); err != nil {
		return fmt.Errorf("submit terminal scan result: %w", err)
	}
	r.log.Printf("scan run %s completed with status %s", work.ScanRunID, status)
	if status == scancontract.ResultFailed {
		return fmt.Errorf("scan run failed: %s", result.Errors[0].Message)
	}
	return nil
}
