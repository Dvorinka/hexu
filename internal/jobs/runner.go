// Package jobs implements HEXU's database-backed background execution loop.
package jobs

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/telemetry"
)

const controlPlaneSchedulerLease = "control-plane-scheduler"

// Execute processes one claimed job.
type Execute func(context.Context, store.Job) error

// TickHook runs bounded control-plane maintenance before job claiming.
type TickHook func(context.Context) error

// HAOptions configures multi-replica scheduler leader election, leased job
// recovery, worker liveness reconciliation, and concurrent job execution.
type HAOptions struct {
	InstanceID         string
	Region             string
	Concurrency        int
	JobLeaseTTL        time.Duration
	SchedulerLeaseTTL  time.Duration
	WorkerStaleAfter   time.Duration
	OnLeadershipChange func(isLeader bool, holder string)
}

func (o HAOptions) normalized() HAOptions {
	if o.InstanceID == "" {
		o.InstanceID = "control-plane"
	}
	if o.Concurrency < 1 {
		o.Concurrency = 1
	}
	if o.JobLeaseTTL <= 0 {
		o.JobLeaseTTL = 2 * time.Minute
	}
	if o.SchedulerLeaseTTL <= 0 {
		o.SchedulerLeaseTTL = 15 * time.Second
	}
	if o.WorkerStaleAfter <= 0 {
		o.WorkerStaleAfter = 90 * time.Second
	}
	return o
}

// Runner polls PostgreSQL for work and executes registered handlers.
type Runner struct {
	store      *store.Store
	log        *zap.Logger
	exec       Execute
	period     time.Duration
	beforeTick TickHook
	tracer     *telemetry.Tracer
	metrics    *telemetry.Metrics
	ha         HAOptions
}

// New constructs a runner.
func New(st *store.Store, log *zap.Logger, exec Execute, period time.Duration) *Runner {
	return NewWithOptions(st, log, exec, period, HAOptions{})
}

// NewWithOptions constructs an HA-aware multi-slot job runner and leader-elected scheduler.
func NewWithOptions(st *store.Store, log *zap.Logger, exec Execute, period time.Duration, opts HAOptions) *Runner {
	if period <= 0 {
		period = 2 * time.Second
	}
	return &Runner{store: st, log: log, exec: exec, period: period, ha: opts.normalized()}
}

// Run blocks until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) {
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := r.store.ReleaseControlPlaneLease(releaseCtx, controlPlaneSchedulerLease, r.ha.InstanceID); err != nil {
			r.log.Warn("release scheduler lease", zap.Error(err))
		}
		if r.ha.OnLeadershipChange != nil {
			r.ha.OnLeadershipChange(false, "")
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < r.ha.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.runWorkerLoop(ctx)
		}()
	}

	maintPeriod := r.period
	if half := r.ha.SchedulerLeaseTTL / 3; half > 0 && half < maintPeriod {
		maintPeriod = half
	}
	if maintPeriod < 250*time.Millisecond {
		maintPeriod = 250 * time.Millisecond
	}
	ticker := time.NewTicker(maintPeriod)
	defer ticker.Stop()

	r.tickMaintenance(ctx)
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-ticker.C:
			r.tickMaintenance(ctx)
		}
	}
}

func (r *Runner) runWorkerLoop(ctx context.Context) {
	ticker := time.NewTicker(r.period)
	defer ticker.Stop()
	r.drainJobs(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.drainJobs(ctx)
		}
	}
}

func (r *Runner) SetBeforeTick(hook TickHook) {
	r.beforeTick = hook
}

// SetObserver configures trace spans and job duration/outcome metrics.
func (r *Runner) SetObserver(tracer *telemetry.Tracer, metrics *telemetry.Metrics) {
	r.tracer = tracer
	r.metrics = metrics
}

func (r *Runner) tickMaintenance(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	lease, acquired, err := r.store.AcquireControlPlaneLease(ctx, controlPlaneSchedulerLease, r.ha.InstanceID, r.ha.Region, r.ha.SchedulerLeaseTTL)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			r.log.Warn("acquire scheduler lease", zap.Error(err))
		}
		return
	}
	if r.ha.OnLeadershipChange != nil {
		r.ha.OnLeadershipChange(acquired, lease.HolderID)
	}
	if !acquired {
		return
	}
	if r.beforeTick != nil {
		if err := r.beforeTick(ctx); err != nil && !errors.Is(err, context.Canceled) {
			r.log.Warn("control-plane tick hook", zap.Error(err))
		}
	}
	if err := r.store.ExpireScanLeases(ctx); err != nil && !errors.Is(err, context.Canceled) {
		r.log.Warn("expire scan leases", zap.Error(err))
	}
	if _, err := r.store.ExpireJobLeases(ctx); err != nil && !errors.Is(err, context.Canceled) {
		r.log.Warn("expire job leases", zap.Error(err))
	}
	if _, err := r.store.ReconcileStaleWorkers(ctx, r.ha.WorkerStaleAfter); err != nil && !errors.Is(err, context.Canceled) {
		r.log.Warn("reconcile stale workers", zap.Error(err))
	}
}

func (r *Runner) drainJobs(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		job, err := r.store.ClaimJobWithLease(ctx, r.ha.InstanceID, r.ha.JobLeaseTTL)
		if errors.Is(err, store.ErrNotFound) {
			return
		}
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				r.log.Warn("claim job", zap.Error(err))
			}
			return
		}
		jobStart := time.Now()
		jobCtx, span := r.tracer.Start(
			ctx,
			"job."+job.Type,
			telemetry.SpanKindInternal,
			telemetry.StringAttr("hexu.job.id", job.ID.String()),
			telemetry.StringAttr("hexu.job.type", job.Type),
			telemetry.IntAttr("hexu.job.attempt", int64(job.Attempts)),
			telemetry.StringAttr("hexu.org.id", job.OrgID.String()),
		)
		stopHeartbeat := r.startJobHeartbeat(jobCtx, job.ID)
		execErr := r.exec(jobCtx, job)
		stopHeartbeat()

		traceID := telemetry.TraceIDFromContext(jobCtx)
		if execErr != nil {
			var cancelled interface{ JobCancellation() bool }
			if errors.As(execErr, &cancelled) && cancelled.JobCancellation() {
				if cancelErr := r.store.CancelJob(context.Background(), job.ID, execErr.Error()); cancelErr != nil {
					r.log.Error("cancel job", zap.String("trace_id", traceID), zap.Error(cancelErr))
				}
				span.SetStatus(telemetry.StatusError, "cancelled")
				span.End()
				r.metrics.RecordJob(job.Type, "cancelled", time.Since(jobStart))
				r.log.Info("job cancelled", zap.String("type", job.Type), zap.String("id", job.ID.String()), zap.String("trace_id", traceID), zap.Error(execErr))
				continue
			}
			retry := job.Attempts < job.MaxAttempts
			delay := 30 * time.Second
			var custom interface{ RetryDelay() time.Duration }
			if errors.As(execErr, &custom) && custom.RetryDelay() > 0 {
				delay = custom.RetryDelay()
			}
			if failErr := r.store.FailJob(context.Background(), job.ID, execErr.Error(), retry, delay); failErr != nil {
				r.log.Error("mark job failed", zap.String("trace_id", traceID), zap.Error(failErr))
			}
			span.SetStatus(telemetry.StatusError, execErr.Error())
			span.End()
			r.metrics.RecordJob(job.Type, "failed", time.Since(jobStart))
			r.log.Warn("job failed", zap.String("type", job.Type), zap.String("id", job.ID.String()), zap.String("trace_id", traceID), zap.Error(execErr))
			continue
		}
		if err := r.store.FinishJob(context.Background(), job.ID); err != nil {
			r.log.Error("finish job", zap.String("trace_id", traceID), zap.Error(err))
		}
		span.SetStatus(telemetry.StatusOK, "")
		span.End()
		r.metrics.RecordJob(job.Type, "succeeded", time.Since(jobStart))
	}
}

func (r *Runner) startJobHeartbeat(parent context.Context, jobID uuid.UUID) func() {
	interval := r.ha.JobLeaseTTL / 3
	if interval < time.Second {
		interval = time.Second
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	hbCtx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				reqCtx, stop := context.WithTimeout(hbCtx, 5*time.Second)
				ok, err := r.store.HeartbeatJob(reqCtx, jobID, r.ha.InstanceID, r.ha.JobLeaseTTL)
				stop()
				if err != nil && !errors.Is(err, context.Canceled) {
					r.log.Warn("job lease heartbeat", zap.String("job_id", jobID.String()), zap.Error(err))
				} else if err == nil && !ok {
					return
				}
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
