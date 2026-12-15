package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// osvMirrorLockKey is the PostgreSQL advisory lock that keeps one OSV mirror
// sync running across control-plane replicas.
const osvMirrorLockKey int64 = 0x6865787573766d31 // "hexusvm1"

// ErrOSVRecordData marks a write PostgreSQL refused because of the data
// itself (SQLSTATE class 22), such as text jsonb cannot hold. The batch can be
// retried without the offending record.
var ErrOSVRecordData = errors.New("osv record rejected by the database")

func osvDataError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && strings.HasPrefix(pgErr.Code, "22") {
		return fmt.Errorf("%w: %w", ErrOSVRecordData, err)
	}
	return err
}

// OSVMirrorEcosystem is the sync state of one mirrored OSV ecosystem.
type OSVMirrorEcosystem struct {
	Ecosystem      string     `json:"ecosystem"`
	Status         string     `json:"status"`
	RecordCount    int        `json:"record_count"`
	SkippedCount   int        `json:"skipped_count"`
	CursorModified *time.Time `json:"cursor_modified"`
	BootstrappedAt *time.Time `json:"bootstrapped_at"`
	LastStartedAt  *time.Time `json:"last_started_at"`
	LastSyncedAt   *time.Time `json:"last_synced_at"`
	LastError      string     `json:"last_error"`
	UpdatedAt      time.Time  `json:"-"`
}

// OSVRecordRow is one OSV record to store, with the normalised names of the
// packages it affects in the ecosystem being synced.
type OSVRecordRow struct {
	ID        string
	Modified  time.Time
	Withdrawn *time.Time
	Raw       []byte
	SHA256    string
	Names     []string
}

const osvMirrorEcosystemCols = `ecosystem, status, record_count, skipped_count, cursor_modified,
	bootstrapped_at, last_started_at, last_synced_at, last_error, updated_at`

func scanOSVMirrorEcosystem(row pgx.Row) (OSVMirrorEcosystem, error) {
	var e OSVMirrorEcosystem
	err := row.Scan(&e.Ecosystem, &e.Status, &e.RecordCount, &e.SkippedCount, &e.CursorModified,
		&e.BootstrappedAt, &e.LastStartedAt, &e.LastSyncedAt, &e.LastError, &e.UpdatedAt)
	return e, err
}

// TryOSVMirrorLock takes the mirror's session advisory lock on a dedicated
// connection. ok is false when another replica holds it; release must be
// called when ok is true.
func (s *Store) TryOSVMirrorLock(ctx context.Context) (release func(), ok bool, err error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, false, err
	}
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, osvMirrorLockKey).Scan(&ok); err != nil {
		conn.Release()
		return nil, false, err
	}
	if !ok {
		conn.Release()
		return nil, false, nil
	}
	return func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, osvMirrorLockKey)
		conn.Release()
	}, true, nil
}

// OSVMirrorEcosystem returns the sync state of ecosystem, creating a pending
// row on first use.
func (s *Store) OSVMirrorEcosystem(ctx context.Context, ecosystem string) (OSVMirrorEcosystem, error) {
	return scanOSVMirrorEcosystem(s.pool.QueryRow(ctx, `
		INSERT INTO osv_mirror_ecosystems (ecosystem) VALUES ($1)
		ON CONFLICT (ecosystem) DO UPDATE SET ecosystem = EXCLUDED.ecosystem
		RETURNING `+osvMirrorEcosystemCols, ecosystem))
}

// ListOSVMirrorEcosystems returns the sync state of every ecosystem that has
// been mirrored, ordered by name.
func (s *Store) ListOSVMirrorEcosystems(ctx context.Context) ([]OSVMirrorEcosystem, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+osvMirrorEcosystemCols+` FROM osv_mirror_ecosystems ORDER BY ecosystem`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OSVMirrorEcosystem{}
	for rows.Next() {
		e, err := scanOSVMirrorEcosystem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// MarkOSVMirrorRunning records the start of a sync.
func (s *Store) MarkOSVMirrorRunning(ctx context.Context, ecosystem string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE osv_mirror_ecosystems SET status='running', last_started_at=now(), updated_at=now()
		WHERE ecosystem=$1`, ecosystem)
	return err
}

// UpsertOSVRecords stores records and indexes their package names under
// ecosystem with seenAt. A record's index rows in ecosystem that this batch
// did not mention are removed, so a record that stops naming a package stops
// matching it. Unchanged records keep their stored copy.
func (s *Store) UpsertOSVRecords(ctx context.Context, ecosystem string, records []OSVRecordRow, seenAt time.Time) error {
	if len(records) == 0 {
		return nil
	}
	ids := make([]string, len(records))
	modified := make([]time.Time, len(records))
	withdrawn := make([]*time.Time, len(records))
	raw := make([]string, len(records))
	sums := make([]string, len(records))
	var names, nameIDs []string
	for i, r := range records {
		ids[i], modified[i], withdrawn[i], raw[i], sums[i] = r.ID, r.Modified, r.Withdrawn, string(r.Raw), r.SHA256
		for _, name := range r.Names {
			names = append(names, name)
			nameIDs = append(nameIDs, r.ID)
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO osv_records (id, modified, withdrawn, record, record_sha256, synced_at)
		SELECT u.id, u.modified, u.withdrawn, u.record::jsonb, u.sha, now()
		FROM unnest($1::text[], $2::timestamptz[], $3::timestamptz[], $4::text[], $5::text[])
			AS u(id, modified, withdrawn, record, sha)
		ON CONFLICT (id) DO UPDATE SET modified=EXCLUDED.modified, withdrawn=EXCLUDED.withdrawn,
			record=EXCLUDED.record, record_sha256=EXCLUDED.record_sha256, synced_at=EXCLUDED.synced_at
		WHERE EXCLUDED.modified >= osv_records.modified
			AND osv_records.record_sha256 IS DISTINCT FROM EXCLUDED.record_sha256`,
		ids, modified, withdrawn, raw, sums); err != nil {
		return fmt.Errorf("upsert osv records: %w", osvDataError(err))
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO osv_record_packages (ecosystem, name, record_id, seen_at)
		SELECT $1, u.name, u.record_id, $4 FROM unnest($2::text[], $3::text[]) AS u(name, record_id)
		ON CONFLICT (ecosystem, name, record_id) DO UPDATE SET seen_at = EXCLUDED.seen_at`,
		ecosystem, names, nameIDs, seenAt); err != nil {
		return fmt.Errorf("index osv record packages: %w", osvDataError(err))
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM osv_record_packages WHERE ecosystem=$1 AND record_id = ANY($2) AND seen_at < $3`,
		ecosystem, ids, seenAt); err != nil {
		return fmt.Errorf("drop stale osv package rows: %w", err)
	}
	return tx.Commit(ctx)
}

// DeleteOSVRecordPackages drops the ecosystem's index rows for records that
// the upstream no longer serves, then any record nothing indexes.
func (s *Store) DeleteOSVRecordPackages(ctx context.Context, ecosystem string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM osv_record_packages WHERE ecosystem=$1 AND record_id = ANY($2)`, ecosystem, ids); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `
		DELETE FROM osv_records r WHERE r.id = ANY($1)
		AND NOT EXISTS (SELECT 1 FROM osv_record_packages p WHERE p.record_id = r.id)`, ids)
	return err
}

// PruneOSVMirror drops the ecosystem's index rows that a full refresh
// starting at before did not see, then records nothing indexes any more.
func (s *Store) PruneOSVMirror(ctx context.Context, ecosystem string, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM osv_record_packages WHERE ecosystem=$1 AND seen_at < $2`, ecosystem, before)
	if err != nil {
		return 0, err
	}
	if _, err := s.pool.Exec(ctx, `
		DELETE FROM osv_records r WHERE NOT EXISTS (SELECT 1 FROM osv_record_packages p WHERE p.record_id = r.id)`); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// OSVMirrorSyncResult is what a finished sync records.
type OSVMirrorSyncResult struct {
	Cursor       *time.Time
	Bootstrapped bool
	Skipped      int
	// Recount recomputes record_count with COUNT(DISTINCT record_id). A sync
	// that wrote and removed nothing passes false to skip that scan.
	Recount bool
}

// FinishOSVMirrorSync marks the ecosystem ready and recounts its records.
// A nil cursor keeps the stored one; skipped replaces the count only after a
// full refresh, which is when the whole archive was read.
func (s *Store) FinishOSVMirrorSync(ctx context.Context, ecosystem string, result OSVMirrorSyncResult) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE osv_mirror_ecosystems SET status='ready',
			cursor_modified = COALESCE($2, cursor_modified),
			bootstrapped_at = CASE WHEN $3 THEN now() ELSE bootstrapped_at END,
			skipped_count = CASE WHEN $3 THEN $4 ELSE skipped_count END,
			record_count = CASE WHEN $5 THEN (SELECT count(DISTINCT record_id) FROM osv_record_packages WHERE ecosystem=$1) ELSE record_count END,
			last_synced_at=now(), last_error='', updated_at=now()
		WHERE ecosystem=$1`, ecosystem, result.Cursor, result.Bootstrapped, result.Skipped, result.Recount)
	return err
}

// ReadyOSVMirrorEcosystems returns the OSV ecosystems whose mirror is
// usable for local matching: a completed bootstrap, status ready, and a
// last successful sync no older than maxAge (default 48h when zero). A
// running or stale ecosystem is absent, so callers fall back to the OSV API.
func (s *Store) ReadyOSVMirrorEcosystems(ctx context.Context, maxAge time.Duration) (map[string]bool, error) {
	if maxAge <= 0 {
		maxAge = 48 * time.Hour
	}
	rows, err := s.pool.Query(ctx, `
		SELECT ecosystem FROM osv_mirror_ecosystems
		WHERE status='ready' AND bootstrapped_at IS NOT NULL
			AND last_synced_at IS NOT NULL AND last_synced_at >= now() - ($1 * interval '1 millisecond')`,
		maxAge.Milliseconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var eco string
		if err := rows.Scan(&eco); err != nil {
			return nil, err
		}
		out[eco] = true
	}
	return out, rows.Err()
}

// LookupOSVMirrorPackages returns the non-withdrawn mirror records indexed
// under ecosystem for any of names (already normalised for the ecosystem),
// keyed by normalised name. Names with no records are absent.
func (s *Store) LookupOSVMirrorPackages(ctx context.Context, ecosystem string, names []string) (map[string][]OSVRecordRow, error) {
	out := map[string][]OSVRecordRow{}
	if len(names) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT p.name, r.id, r.modified, r.withdrawn, r.record::text, r.record_sha256
		FROM osv_record_packages p
		JOIN osv_records r ON r.id = p.record_id
		WHERE p.ecosystem=$1 AND p.name = ANY($2) AND r.withdrawn IS NULL
		ORDER BY p.name, r.id`, ecosystem, names)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, raw string
		var row OSVRecordRow
		if err := rows.Scan(&name, &row.ID, &row.Modified, &row.Withdrawn, &raw, &row.SHA256); err != nil {
			return nil, err
		}
		row.Raw = []byte(raw)
		out[name] = append(out[name], row)
	}
	return out, rows.Err()
}

// FailOSVMirrorSync records a failed sync. An ecosystem that was mirrored
// before stays ready with its previous data and the error; one that never
// completed a full refresh is failed.
func (s *Store) FailOSVMirrorSync(ctx context.Context, ecosystem string, syncErr error) error {
	if syncErr == nil {
		syncErr = errors.New("unknown error")
	}
	msg := syncErr.Error()
	if len(msg) > 2000 {
		msg = strings.ToValidUTF8(msg[:2000], "")
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE osv_mirror_ecosystems SET
			status = CASE WHEN bootstrapped_at IS NULL THEN 'failed' ELSE 'ready' END,
			last_error=$2, updated_at=now()
		WHERE ecosystem=$1`, ecosystem, msg)
	return err
}
