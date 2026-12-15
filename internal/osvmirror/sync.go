package osvmirror

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/store"
)

// DefaultURL is the public OSV export bucket.
const DefaultURL = "https://osv-vulnerabilities.storage.googleapis.com"

const (
	batchSize             = 500
	batchMaxBytes         = 16 << 20
	defaultMaxIncremental = 5000
	incrementalWorkers    = 4
)

// Config configures a Syncer.
type Config struct {
	// BaseURL is an http(s) URL of an OSV export laid out like the public
	// bucket (<ecosystem>/all.zip, <ecosystem>/modified_id.csv and
	// <ecosystem>/<id>.json), or a file URL of a local copy.
	BaseURL    string
	Ecosystems []string
	// Interval is the time between syncs; FullRefresh is the age at which a
	// sync re-reads the whole archive, which is also how records deleted
	// upstream leave the mirror.
	Interval    time.Duration
	FullRefresh time.Duration
	// MaxIncremental is the largest number of changed records an incremental
	// sync fetches one by one; more means a full refresh. Zero means 5000.
	MaxIncremental int
	// HTTPClient overrides the client for http(s) sources.
	HTTPClient *http.Client
}

// Store is the persistence a Syncer needs; *store.Store implements it.
type Store interface {
	TryOSVMirrorLock(ctx context.Context) (release func(), ok bool, err error)
	OSVMirrorEcosystem(ctx context.Context, ecosystem string) (store.OSVMirrorEcosystem, error)
	MarkOSVMirrorRunning(ctx context.Context, ecosystem string) error
	UpsertOSVRecords(ctx context.Context, ecosystem string, records []store.OSVRecordRow, seenAt time.Time) error
	DeleteOSVRecordPackages(ctx context.Context, ecosystem string, ids []string) error
	PruneOSVMirror(ctx context.Context, ecosystem string, before time.Time) (int64, error)
	FinishOSVMirrorSync(ctx context.Context, ecosystem string, result store.OSVMirrorSyncResult) error
	FailOSVMirrorSync(ctx context.Context, ecosystem string, syncErr error) error
}

// Syncer keeps the configured ecosystems of the local OSV mirror current.
type Syncer struct {
	cfg   Config
	store Store
	src   source
	log   *zap.Logger
	now   func() time.Time
}

// New validates cfg and returns a Syncer.
func New(cfg Config, st Store, log *zap.Logger) (*Syncer, error) {
	if len(cfg.Ecosystems) == 0 {
		return nil, errors.New("OSV mirror has no ecosystems")
	}
	for _, eco := range cfg.Ecosystems {
		if canonical, ok := Ecosystem(eco); !ok || canonical != eco {
			return nil, fmt.Errorf("unsupported OSV mirror ecosystem %q", eco)
		}
	}
	if cfg.Interval <= 0 || cfg.FullRefresh <= 0 {
		return nil, errors.New("OSV mirror interval and full refresh must be positive")
	}
	if cfg.MaxIncremental <= 0 {
		cfg.MaxIncremental = defaultMaxIncremental
	}
	src, err := newSource(cfg.BaseURL, cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = zap.NewNop()
	}
	return &Syncer{cfg: cfg, store: st, src: src, log: log, now: time.Now}, nil
}

// Run syncs at once and then every Interval until ctx ends.
func (s *Syncer) Run(ctx context.Context) {
	for {
		if err := s.RunOnce(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("osv mirror sync failed", zap.Error(err))
		}
		timer := time.NewTimer(s.cfg.Interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// RunOnce syncs every configured ecosystem once, unless another replica
// holds the mirror lock. One ecosystem's failure does not stop the others.
func (s *Syncer) RunOnce(ctx context.Context) error {
	release, ok, err := s.store.TryOSVMirrorLock(ctx)
	if err != nil {
		return fmt.Errorf("take OSV mirror lock: %w", err)
	}
	if !ok {
		s.log.Debug("osv mirror sync skipped: another replica holds the lock")
		return nil
	}
	defer release()
	var errs []error
	for _, eco := range s.cfg.Ecosystems {
		if err := s.syncEcosystem(ctx, eco); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", eco, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Syncer) syncEcosystem(ctx context.Context, eco string) error {
	state, err := s.store.OSVMirrorEcosystem(ctx, eco)
	if err != nil {
		return err
	}
	if err := s.store.MarkOSVMirrorRunning(ctx, eco); err != nil {
		return err
	}
	fail := func(syncErr error) error {
		if err := s.store.FailOSVMirrorSync(context.WithoutCancel(ctx), eco, syncErr); err != nil {
			return errors.Join(syncErr, err)
		}
		return syncErr
	}
	full := state.BootstrappedAt == nil || state.CursorModified == nil || s.now().Sub(*state.BootstrappedAt) >= s.cfg.FullRefresh
	if !full {
		cursor, written, removed, err := s.incremental(ctx, eco, *state.CursorModified, s.cfg.MaxIncremental)
		switch {
		case errors.Is(err, errTooManyChanges):
			s.log.Info("osv mirror falls back to a full refresh", zap.String("ecosystem", eco))
			// Fall through to the full refresh below.
		case err != nil:
			return fail(err)
		default:
			return s.store.FinishOSVMirrorSync(ctx, eco, store.OSVMirrorSyncResult{
				Cursor: &cursor, Recount: written > 0 || removed > 0})
		}
	}
	started := s.now()
	cursor, stored, skipped, err := s.fullRefresh(ctx, eco, state.RecordCount)
	if err != nil {
		return fail(err)
	}
	if err := s.store.FinishOSVMirrorSync(ctx, eco, store.OSVMirrorSyncResult{Cursor: &cursor, Bootstrapped: true, Skipped: skipped, Recount: true}); err != nil {
		return err
	}
	s.log.Info("osv mirror refreshed", zap.String("ecosystem", eco), zap.Int("records", stored),
		zap.Int("skipped", skipped), zap.Duration("took", s.now().Sub(started)))
	// Apply the records changed since the archive was built, bounded like
	// every incremental: too many changes defer to the next sync's full
	// refresh instead of fetching without limit here.
	cursor, written, removed, err := s.incremental(ctx, eco, cursor, s.cfg.MaxIncremental)
	if errors.Is(err, errTooManyChanges) {
		s.log.Info("osv mirror defers post-refresh changes to a later sync", zap.String("ecosystem", eco))
		return nil
	}
	if err != nil {
		return fail(err)
	}
	return s.store.FinishOSVMirrorSync(ctx, eco, store.OSVMirrorSyncResult{
		Cursor: &cursor, Recount: written > 0 || removed > 0})
}

// stamp is a seen_at time at PostgreSQL's microsecond precision, so rows
// written with it are never older than the stamp itself.
func (s *Syncer) stamp() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// fullRefresh reads the ecosystem's whole archive, stores every record that
// names one of its packages, and prunes what the archive no longer has. It
// refuses to prune when the archive holds fewer than half the records already
// mirrored, which points at a broken export rather than real deletions.
func (s *Syncer) fullRefresh(ctx context.Context, eco string, previous int) (cursor time.Time, stored, skipped int, err error) {
	archive, size, err := s.src.openArchive(ctx, eco+"/all.zip")
	if err != nil {
		return cursor, 0, 0, fmt.Errorf("open %s/all.zip: %w", eco, err)
	}
	defer func() { _ = archive.Close() }()
	seenAt := s.stamp()
	batch := make([]store.OSVRecordRow, 0, batchSize)
	batchBytes := 0
	flush := func() error {
		bad, err := s.upsert(ctx, eco, batch, seenAt)
		stored += len(batch) - len(bad)
		skipped += len(bad)
		batch = batch[:0]
		batchBytes = 0
		return err
	}
	entrySkips, err := eachArchiveRecord(archive, size, func(name string, raw []byte) error {
		row, err := parseRecord(raw, eco)
		if err != nil || row.ID+".json" != name {
			skipped++
			s.log.Debug("osv mirror skipped a record", zap.String("ecosystem", eco), zap.String("entry", name), zap.Error(err))
			return nil
		}
		if len(row.Names) == 0 {
			return nil
		}
		if row.Modified.After(cursor) {
			cursor = row.Modified
		}
		batch = append(batch, row)
		batchBytes += len(row.Raw)
		if len(batch) >= batchSize || batchBytes >= batchMaxBytes {
			return flush()
		}
		return nil
	})
	skipped += entrySkips
	if err != nil {
		return cursor, stored, skipped, err
	}
	if err := flush(); err != nil {
		return cursor, stored, skipped, err
	}
	if stored == 0 || stored < previous/2 {
		return cursor, stored, skipped, fmt.Errorf("%s/all.zip has %d usable records against %d mirrored; keeping the mirror unpruned", eco, stored, previous)
	}
	if _, err := s.store.PruneOSVMirror(ctx, eco, seenAt); err != nil {
		return cursor, stored, skipped, fmt.Errorf("prune: %w", err)
	}
	return cursor, stored, skipped, nil
}

// incremental applies the records modified_id.csv lists as modified at or
// after cursor and returns the newest modified time it is safe to resume
// from, plus how many records were written and removed. Fetches run on a
// bounded worker pool; application stays in listed order. A failed record
// never lets the cursor pass it: the returned cursor is clamped to the
// oldest failure, whose boundary replays (>=) next sync and dedupes by
// record hash. A listed record the export no longer serves, or that no
// longer names a package in eco, leaves the ecosystem's index.
func (s *Syncer) incremental(ctx context.Context, eco string, cursor time.Time, limit int) (time.Time, int, int, error) {
	body, err := s.src.open(ctx, eco+"/modified_id.csv")
	if err != nil {
		return cursor, 0, 0, fmt.Errorf("open %s/modified_id.csv: %w", eco, err)
	}
	entries, err := readModifiedSince(body, cursor, limit)
	_ = body.Close()
	if err != nil {
		return cursor, 0, 0, err
	}
	seenAt := s.stamp()
	// Dedupe by id, first (newest) occurrence wins.
	uniq := entries[:0]
	done := map[string]bool{}
	for _, e := range entries {
		if done[e.ID] {
			continue
		}
		done[e.ID] = true
		uniq = append(uniq, e)
	}
	modifiedByID := make(map[string]time.Time, len(uniq))
	for _, e := range uniq {
		modifiedByID[e.ID] = e.Modified
	}

	// Bounded concurrent fetch; results stay indexed to uniq for ordered apply.
	type fetchResult struct {
		raw []byte
		err error
	}
	results := make([]fetchResult, len(uniq))
	if len(uniq) > 0 {
		idxCh := make(chan int)
		var wg sync.WaitGroup
		workers := incrementalWorkers
		if len(uniq) < workers {
			workers = len(uniq)
		}
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range idxCh {
					raw, ferr := s.fetchRecord(ctx, eco, uniq[i].ID)
					results[i] = fetchResult{raw: raw, err: ferr}
				}
			}()
		}
	send:
		for i := range uniq {
			select {
			case <-ctx.Done():
				break send
			case idxCh <- i:
			}
		}
		close(idxCh)
		wg.Wait()
		if ctx.Err() != nil {
			return cursor, 0, 0, ctx.Err()
		}
	}

	newest := cursor
	var oldestFailed *time.Time
	failAt := func(t time.Time) {
		if oldestFailed == nil || t.Before(*oldestFailed) {
			v := t
			oldestFailed = &v
		}
	}
	written, removed := 0, 0
	var batch []store.OSVRecordRow
	batchBytes := 0
	var gone []string
	flush := func() error {
		bad, err := s.upsert(ctx, eco, batch, seenAt)
		written += len(batch) - len(bad)
		for _, id := range bad {
			if t, ok := modifiedByID[id]; ok {
				failAt(t)
			}
		}
		batch = batch[:0]
		batchBytes = 0
		return err
	}
	for i, e := range uniq {
		if e.Modified.After(newest) {
			newest = e.Modified
		}
		res := results[i]
		if errors.Is(res.err, errNotFound) {
			gone = append(gone, e.ID)
			continue
		}
		if res.err != nil {
			failAt(e.Modified)
			continue
		}
		row, err := parseRecord(res.raw, eco)
		if err != nil || row.ID != e.ID {
			s.log.Warn("osv mirror skipped a changed record", zap.String("ecosystem", eco), zap.String("id", e.ID), zap.Error(err))
			failAt(e.Modified)
			continue
		}
		if len(row.Names) == 0 {
			gone = append(gone, e.ID)
			continue
		}
		batch = append(batch, row)
		batchBytes += len(row.Raw)
		if len(batch) >= batchSize || batchBytes >= batchMaxBytes {
			if err := flush(); err != nil {
				return cursor, 0, 0, err
			}
		}
	}
	if err := flush(); err != nil {
		return cursor, 0, 0, err
	}
	if err := s.store.DeleteOSVRecordPackages(ctx, eco, gone); err != nil {
		return cursor, 0, 0, err
	}
	removed = len(gone)
	safe := newest
	if oldestFailed != nil && oldestFailed.Before(safe) {
		safe = *oldestFailed
	}
	if safe.Before(cursor) {
		safe = cursor
	}
	if len(uniq) > 0 {
		s.log.Info("osv mirror applied changes", zap.String("ecosystem", eco), zap.Int("changed", len(done)), zap.Int("removed", len(gone)), zap.Int("written", written))
	}
	return safe, written, removed, nil
}

// upsert stores a batch. A record PostgreSQL rejects fails its whole batch,
// so a rejected batch is retried record by record and only the rejected
// records are skipped; their ids are returned so the caller can hold the
// sync cursor at or before them.
func (s *Syncer) upsert(ctx context.Context, eco string, batch []store.OSVRecordRow, seenAt time.Time) (skippedIDs []string, err error) {
	if len(batch) == 0 {
		return nil, nil
	}
	err = s.store.UpsertOSVRecords(ctx, eco, batch, seenAt)
	if err == nil || !errors.Is(err, store.ErrOSVRecordData) {
		return nil, err
	}
	for i := range batch {
		if err := s.store.UpsertOSVRecords(ctx, eco, batch[i:i+1], seenAt); err != nil {
			if !errors.Is(err, store.ErrOSVRecordData) {
				return skippedIDs, err
			}
			skippedIDs = append(skippedIDs, batch[i].ID)
			s.log.Warn("osv mirror skipped a record the database rejected", zap.String("ecosystem", eco), zap.String("id", batch[i].ID), zap.Error(err))
		}
	}
	return skippedIDs, nil
}

func (s *Syncer) fetchRecord(ctx context.Context, eco, id string) ([]byte, error) {
	body, err := s.src.open(ctx, eco+"/"+id+".json")
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(body, maxRecordBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s/%s.json: %w", eco, id, err)
	}
	if len(raw) > maxRecordBytes {
		return nil, fmt.Errorf("%s/%s.json is larger than %d bytes", eco, id, maxRecordBytes)
	}
	return raw, nil
}
