// Package jobs implements HEXU's database-backed background execution loop.
package jobs

import (
	"context"
	"errors"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/telemetry"
)

// Execute processes one claimed job.
type Execute func(context.Context, store.Job) error

// TickHook runs bounded control-plane maintenance before job claiming.
type TickHook func(context.Context) error

// Runner polls PostgreSQL for work and executes registered handlers.
type Runner struct {
	store      *store.Store
	log        *zap.Logger
	exec       Execute
	period     time.Duration
	beforeTick TickHook
	tracer     *telemetry.Tracer
	metrics    *telemetry.Metrics
}

// New constructs a runner.
func New(st *store.Store, log *zap.Logger, exec Execute, period time.Duration) *Runner {
	if period <= 0 {
		period = 2 * time.Second
	}
	return &Runner{store: st, log: log, exec: exec, period: period}
}

// Run blocks until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) {
	ticker := time.NewTicker(r.period)
	defer ticker.Stop()
	for {
		r.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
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

func (r *Runner) tick(ctx context.Context) {
	if r.beforeTick != nil {
		if err := r.beforeTick(ctx); err != nil && !errors.Is(err, context.Canceled) {
			r.log.Warn("control-plane tick hook", zap.Error(err))
		}
	}
	if err := r.store.ExpireScanLeases(ctx); err != nil && !errors.Is(err, context.Canceled) {
		r.log.Warn("expire scan leases", zap.Error(err))
	}
	for {
		job, err := r.store.ClaimJob(ctx)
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
		traceID := telemetry.TraceIDFromContext(jobCtx)
		if err := r.exec(jobCtx, job); err != nil {
			var cancelled interface{ JobCancellation() bool }
			if errors.As(err, &cancelled) && cancelled.JobCancellation() {
				if cancelErr := r.store.CancelJob(context.Background(), job.ID, err.Error()); cancelErr != nil {
					r.log.Error("cancel job", zap.String("trace_id", traceID), zap.Error(cancelErr))
				}
				span.SetStatus(telemetry.StatusError, "cancelled")
				span.End()
				r.metrics.RecordJob(job.Type, "cancelled", time.Since(jobStart))
				r.log.Info("job cancelled", zap.String("type", job.Type), zap.String("id", job.ID.String()), zap.String("trace_id", traceID), zap.Error(err))
				continue
			}
			retry := job.Attempts < job.MaxAttempts
			delay := 30 * time.Second
			var custom interface{ RetryDelay() time.Duration }
			if errors.As(err, &custom) && custom.RetryDelay() > 0 {
				delay = custom.RetryDelay()
			}
			if failErr := r.store.FailJob(context.Background(), job.ID, err.Error(), retry, delay); failErr != nil {
				r.log.Error("mark job failed", zap.String("trace_id", traceID), zap.Error(failErr))
			}
			span.SetStatus(telemetry.StatusError, err.Error())
			span.End()
			r.metrics.RecordJob(job.Type, "failed", time.Since(jobStart))
			r.log.Warn("job failed", zap.String("type", job.Type), zap.String("id", job.ID.String()), zap.String("trace_id", traceID), zap.Error(err))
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
