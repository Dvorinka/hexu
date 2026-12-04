// Package jobs implements TORQ's database-backed background execution loop.
package jobs

import (
	"context"
	"errors"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/torq/internal/store"
)

// Execute processes one claimed job.
type Execute func(context.Context, store.Job) error

// Runner polls PostgreSQL for work and executes registered handlers.
type Runner struct {
	store  *store.Store
	log    *zap.Logger
	exec   Execute
	period time.Duration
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

func (r *Runner) tick(ctx context.Context) {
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
		if err := r.exec(ctx, job); err != nil {
			retry := job.Attempts < job.MaxAttempts
			if failErr := r.store.FailJob(context.Background(), job.ID, err.Error(), retry, 30*time.Second); failErr != nil {
				r.log.Error("mark job failed", zap.Error(failErr))
			}
			r.log.Warn("job failed", zap.String("type", job.Type), zap.String("id", job.ID.String()), zap.Error(err))
			continue
		}
		if err := r.store.FinishJob(context.Background(), job.ID); err != nil {
			r.log.Error("finish job", zap.Error(err))
		}
	}
}
