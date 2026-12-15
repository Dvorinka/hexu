package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RepositorySnapshot is one content-addressed inventory of a project tree.
type RepositorySnapshot struct {
	ID            uuid.UUID `json:"id"`
	OrgID         uuid.UUID `json:"org_id"`
	ProjectID     uuid.UUID `json:"project_id"`
	Provider      string    `json:"provider"`
	DefaultBranch string    `json:"default_branch"`
	CommitSHA     string    `json:"commit_sha"`
	TreeSHA       string    `json:"tree_sha"`
	Truncated     bool      `json:"truncated"`
	Error         string    `json:"error"`
	EntryCount    int       `json:"entry_count"`
	ManifestCount int       `json:"manifest_count"`
	LockfileCount int       `json:"lockfile_count"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

const snapshotCols = `id, org_id, project_id, provider, default_branch, commit_sha, tree_sha,
	truncated, error, entry_count, manifest_count, lockfile_count, created_at, updated_at`

func scanSnapshot(row interface{ Scan(...any) error }) (RepositorySnapshot, error) {
	var s RepositorySnapshot
	err := row.Scan(&s.ID, &s.OrgID, &s.ProjectID, &s.Provider, &s.DefaultBranch,
		&s.CommitSHA, &s.TreeSHA, &s.Truncated, &s.Error, &s.EntryCount,
		&s.ManifestCount, &s.LockfileCount, &s.CreatedAt, &s.UpdatedAt)
	return s, err
}

// RepositoryFileEntry is one immutable tree entry within a snapshot.
type RepositoryFileEntry struct {
	ID         uuid.UUID `json:"id"`
	SnapshotID uuid.UUID `json:"snapshot_id"`
	Path       string    `json:"path"`
	EntryType  string    `json:"type"`
	Mode       string    `json:"mode"`
	SizeBytes  *int64    `json:"size_bytes"`
	BlobSHA    string    `json:"blob_sha"`
	Ecosystem  string    `json:"ecosystem"`
	FileKind   string    `json:"file_kind"`
	ConfigType string    `json:"config_type"`
	CreatedAt  time.Time `json:"created_at"`
}

const fileEntrySelectCols = `e.id, e.snapshot_id, e.path, e.entry_type, e.mode, e.size_bytes,
	e.blob_sha, e.ecosystem, e.file_kind, e.config_type, e.created_at`

func scanFileEntry(row interface{ Scan(...any) error }) (RepositoryFileEntry, error) {
	var e RepositoryFileEntry
	err := row.Scan(&e.ID, &e.SnapshotID, &e.Path, &e.EntryType, &e.Mode,
		&e.SizeBytes, &e.BlobSHA, &e.Ecosystem, &e.FileKind, &e.ConfigType, &e.CreatedAt)
	return e, err
}

// PutRepositorySnapshot upserts one snapshot and merges its file entries
// without changing stable entry ids. Counts are derived from the supplied
// entries so metadata cannot diverge from the rows written in the same transaction.
func (s *Store) PutRepositorySnapshot(ctx context.Context, snapshot RepositorySnapshot, entries []RepositoryFileEntry) (RepositorySnapshot, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RepositorySnapshot{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	snapshot.EntryCount = len(entries)
	snapshot.ManifestCount = 0
	snapshot.LockfileCount = 0
	for _, entry := range entries {
		if entry.FileKind == "manifest" || entry.FileKind == "both" {
			snapshot.ManifestCount++
		}
		if entry.FileKind == "lockfile" || entry.FileKind == "both" {
			snapshot.LockfileCount++
		}
	}

	stored, err := scanSnapshot(tx.QueryRow(ctx, `
		INSERT INTO repository_snapshots (org_id, project_id, provider, default_branch,
			commit_sha, tree_sha, truncated, error, entry_count, manifest_count, lockfile_count)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (project_id, commit_sha, tree_sha) DO UPDATE SET
			org_id = EXCLUDED.org_id,
			provider = EXCLUDED.provider,
			default_branch = EXCLUDED.default_branch,
			truncated = EXCLUDED.truncated,
			error = EXCLUDED.error,
			entry_count = EXCLUDED.entry_count,
			manifest_count = EXCLUDED.manifest_count,
			lockfile_count = EXCLUDED.lockfile_count,
			updated_at = now()
		RETURNING `+snapshotCols,
		snapshot.OrgID, snapshot.ProjectID, snapshot.Provider, snapshot.DefaultBranch,
		snapshot.CommitSHA, snapshot.TreeSHA, snapshot.Truncated, snapshot.Error,
		snapshot.EntryCount, snapshot.ManifestCount, snapshot.LockfileCount))
	if err != nil {
		return RepositorySnapshot{}, err
	}
	if len(entries) > 0 {
		for i := range entries {
			entries[i].SnapshotID = stored.ID
		}
		// Entry rows are stable identities once written: manifest ingestion rows
		// reference them, so a repeated snapshot must upsert metadata rather than
		// delete and recreate the set. The temporary table keeps the merge set-based.
		if _, err := tx.Exec(ctx, `
			CREATE TEMPORARY TABLE repository_file_entries_import (
				snapshot_id uuid NOT NULL,
				path text NOT NULL,
				entry_type text NOT NULL,
				mode text NOT NULL,
				size_bytes bigint,
				blob_sha text NOT NULL,
				ecosystem text NOT NULL,
				file_kind text NOT NULL,
				config_type text NOT NULL
			) ON COMMIT DROP`); err != nil {
			return RepositorySnapshot{}, err
		}
		_, err = tx.CopyFrom(ctx, pgx.Identifier{"repository_file_entries_import"},
			[]string{"snapshot_id", "path", "entry_type", "mode", "size_bytes", "blob_sha", "ecosystem", "file_kind", "config_type"},
			pgx.CopyFromSlice(len(entries), func(i int) ([]any, error) {
				return []any{
					entries[i].SnapshotID,
					entries[i].Path,
					entries[i].EntryType,
					entries[i].Mode,
					nullableInt64(entries[i].SizeBytes),
					entries[i].BlobSHA,
					entries[i].Ecosystem,
					entries[i].FileKind,
					entries[i].ConfigType,
				}, nil
			}))
		if err != nil {
			return RepositorySnapshot{}, err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO repository_file_entries (snapshot_id, path, entry_type, mode,
				size_bytes, blob_sha, ecosystem, file_kind, config_type)
			SELECT snapshot_id, path, entry_type, mode, size_bytes, blob_sha, ecosystem, file_kind, config_type
			FROM repository_file_entries_import
			ON CONFLICT (snapshot_id, path) DO UPDATE SET
				entry_type = EXCLUDED.entry_type,
				mode = EXCLUDED.mode,
				size_bytes = EXCLUDED.size_bytes,
				blob_sha = EXCLUDED.blob_sha,
				ecosystem = EXCLUDED.ecosystem,
				file_kind = CASE
					WHEN EXCLUDED.file_kind='config-candidate' AND repository_file_entries.file_kind='config'
					THEN repository_file_entries.file_kind ELSE EXCLUDED.file_kind END,
				config_type = CASE
					WHEN EXCLUDED.file_kind='config-candidate' AND repository_file_entries.file_kind='config'
					THEN repository_file_entries.config_type ELSE EXCLUDED.config_type END`); err != nil {
			return RepositorySnapshot{}, err
		}
		if _, err := tx.Exec(ctx, `
			DELETE FROM manifest_file_ingestions i
			USING repository_file_entries e
			WHERE i.file_entry_id = e.id
				AND i.snapshot_id = $1
				AND e.file_kind NOT IN ('manifest', 'lockfile', 'both', 'config', 'config-candidate')`, stored.ID); err != nil {
			return RepositorySnapshot{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return RepositorySnapshot{}, err
	}
	return stored, nil
}

func nullableInt64(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

// LatestRepositorySnapshot returns the newest inventory snapshot for an org-scoped project.
func (s *Store) LatestRepositorySnapshot(ctx context.Context, orgID, projectID uuid.UUID) (RepositorySnapshot, error) {
	snapshot, err := scanSnapshot(s.pool.QueryRow(ctx, `
		SELECT `+snapshotCols+` FROM repository_snapshots
		WHERE org_id=$1 AND project_id=$2
		ORDER BY updated_at DESC LIMIT 1`, orgID, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RepositorySnapshot{}, ErrNotFound
	}
	return snapshot, err
}

// RepositorySnapshotsForProject returns newest-first snapshot metadata for operator comparison.
func (s *Store) RepositorySnapshotsForProject(ctx context.Context, orgID, projectID uuid.UUID, limit int) ([]RepositorySnapshot, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+snapshotCols+` FROM repository_snapshots
		WHERE org_id=$1 AND project_id=$2
		ORDER BY updated_at DESC, id DESC LIMIT $3`, orgID, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RepositorySnapshot{}
	for rows.Next() {
		snapshot, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, snapshot)
	}
	return out, rows.Err()
}

// RepositorySnapshotByID loads one org/project-scoped immutable snapshot.
func (s *Store) RepositorySnapshotByID(ctx context.Context, orgID, projectID, snapshotID uuid.UUID) (RepositorySnapshot, error) {
	snapshot, err := scanSnapshot(s.pool.QueryRow(ctx, `
		SELECT `+snapshotCols+` FROM repository_snapshots
		WHERE org_id=$1 AND project_id=$2 AND id=$3`, orgID, projectID, snapshotID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RepositorySnapshot{}, ErrNotFound
	}
	return snapshot, err
}

// RepositorySnapshotByCommit returns the newest completed, non-truncated
// snapshot for an exact commit, or ErrNotFound. Inventory reuses it instead
// of re-fetching the same tree.
func (s *Store) RepositorySnapshotByCommit(ctx context.Context, orgID, projectID uuid.UUID, commitSHA string) (RepositorySnapshot, error) {
	snapshot, err := scanSnapshot(s.pool.QueryRow(ctx, `
		SELECT `+snapshotCols+` FROM repository_snapshots
		WHERE org_id=$1 AND project_id=$2 AND commit_sha=$3 AND NOT truncated AND error=''
		ORDER BY updated_at DESC LIMIT 1`, orgID, projectID, commitSHA))
	if errors.Is(err, pgx.ErrNoRows) {
		return RepositorySnapshot{}, ErrNotFound
	}
	return snapshot, err
}

// RepositoryFileEntryByID loads one org-scoped immutable file entry.
func (s *Store) RepositoryFileEntryByID(ctx context.Context, orgID, id uuid.UUID) (RepositoryFileEntry, error) {
	entry, err := scanFileEntry(s.pool.QueryRow(ctx, `
		SELECT `+fileEntrySelectCols+`
		FROM repository_file_entries e
		JOIN repository_snapshots sn ON sn.id = e.snapshot_id
		WHERE e.id=$1 AND sn.org_id=$2`, id, orgID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RepositoryFileEntry{}, ErrNotFound
	}
	return entry, err
}

// RepositoryDependencyEntries lists scan-input entries for a snapshot. The
// name is historical: config entries are fetched as immutable input too, but
// the API layer never submits them to dependency parsing.
func (s *Store) RepositoryDependencyEntries(ctx context.Context, orgID, snapshotID uuid.UUID) ([]RepositoryFileEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+fileEntrySelectCols+`
		FROM repository_file_entries e
		JOIN repository_snapshots s ON s.id = e.snapshot_id
		WHERE e.snapshot_id=$1 AND s.org_id=$2 AND e.file_kind <> 'other'
		ORDER BY e.path`, snapshotID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RepositoryFileEntry{}
	for rows.Next() {
		entry, err := scanFileEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

// ResolveConfigCandidate records the content-proven result for one immutable
// configuration candidate. Unrecognized candidates stop being scan input;
// confirmed candidates become config rows with an explicit type. The WHERE
// clause prevents a stale ingestion pass from overwriting a newer decision.
func (s *Store) ResolveConfigCandidate(ctx context.Context, entryID uuid.UUID, fileKind, configType string) error {
	result, err := s.pool.Exec(ctx, `
		UPDATE repository_file_entries SET file_kind=$2, config_type=$3
		WHERE id=$1 AND file_kind='config-candidate'`, entryID, fileKind, configType)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrConflict
	}
	return nil
}

// EnqueuePushScanJob inserts push-scan evaluation work unless active work for
// the same immutable project snapshot already exists. Distinct snapshots remain
// distinct evidence inputs; repeated inventory retries for one snapshot dedupe.
func (s *Store) EnqueuePushScanJob(ctx context.Context, orgID, projectID uuid.UUID, payload []byte, priority int) (Job, bool, error) {
	if len(payload) == 0 {
		payload = []byte(`{}`)
	}
	if priority == 0 {
		priority = 55
	}
	for attempt := 0; attempt < 2; attempt++ {
		job, err := scanJob(s.pool.QueryRow(ctx, `
			INSERT INTO jobs (org_id, project_id, type, payload, priority)
			VALUES ($1,$2,'project.scan.push',$3,$4)
			ON CONFLICT DO NOTHING
			RETURNING `+jobCols, orgID, projectID, string(payload), priority))
		if err == nil {
			return job, true, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return Job{}, false, err
		}
		job, err = scanJob(s.pool.QueryRow(ctx, `
			SELECT `+jobCols+` FROM jobs
			WHERE org_id=$1 AND project_id=$2 AND type='project.scan.push' AND status IN ('queued','running')
			ORDER BY created_at LIMIT 1`, orgID, projectID))
		if err == nil {
			return job, false, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return Job{}, false, err
		}
	}
	return Job{}, false, ErrNotFound
}

// EnqueueInventoryJob inserts project inventory work unless active work for
// the same immutable target already exists. Payloads without target_commit_sha
// share the empty "latest repository state" target and still coalesce. The
// boolean reports whether this call enqueued it. A conflicting active job can
// complete between the insert and the follow-up select, so retry the insert
// once before reporting that no work exists.
func (s *Store) EnqueueInventoryJob(ctx context.Context, orgID, projectID uuid.UUID, payload []byte, priority int) (Job, bool, error) {
	if len(payload) == 0 {
		payload = []byte(`{}`)
	}
	if priority == 0 {
		priority = 100
	}
	for attempt := 0; attempt < 2; attempt++ {
		job, err := scanJob(s.pool.QueryRow(ctx, `
			INSERT INTO jobs (org_id, project_id, type, payload, priority)
			VALUES ($1,$2,'project.inventory',$3,$4)
			ON CONFLICT DO NOTHING
			RETURNING `+jobCols, orgID, projectID, string(payload), priority))
		if err == nil {
			return job, true, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return Job{}, false, err
		}
		job, err = scanJob(s.pool.QueryRow(ctx, `
			SELECT `+jobCols+` FROM jobs
			WHERE org_id=$1 AND project_id=$2 AND type='project.inventory' AND status IN ('queued','running')
				AND COALESCE(payload->>'target_commit_sha','') = COALESCE($3::jsonb->>'target_commit_sha','')
			ORDER BY created_at LIMIT 1`, orgID, projectID, string(payload)))
		if err == nil {
			return job, false, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return Job{}, false, err
		}
	}
	return Job{}, false, ErrNotFound
}
