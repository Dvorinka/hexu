package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/hexu/internal/blobintegrity"
)

// RepositoryBlob is immutable provider blob content plus integrity metadata.
// Content is intentionally never serialized to the API.
type RepositoryBlob struct {
	ID            uuid.UUID `json:"id"`
	OrgID         uuid.UUID `json:"org_id"`
	Provider      string    `json:"provider"`
	BlobSHA       string    `json:"blob_sha"`
	SizeBytes     int64     `json:"size_bytes"`
	Content       []byte    `json:"-"`
	ContentSHA256 string    `json:"content_sha256"`
	Encoding      string    `json:"encoding"`
	FetchedAt     time.Time `json:"fetched_at"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

const repositoryBlobCols = `id, org_id, provider, blob_sha, size_bytes, content,
	content_sha256, encoding, fetched_at, created_at, updated_at`

func scanRepositoryBlob(row interface{ Scan(...any) error }) (RepositoryBlob, error) {
	var b RepositoryBlob
	err := row.Scan(&b.ID, &b.OrgID, &b.Provider, &b.BlobSHA, &b.SizeBytes, &b.Content,
		&b.ContentSHA256, &b.Encoding, &b.FetchedAt, &b.CreatedAt, &b.UpdatedAt)
	return b, err
}

// PutRepositoryBlob inserts one validated content-addressed blob. Existing rows
// win because the object id already authenticates the bytes; fetch failures and
// size-policy skips must never mutate immutable content.
func (s *Store) PutRepositoryBlob(ctx context.Context, b RepositoryBlob) (RepositoryBlob, error) {
	canonical, err := blobintegrity.ValidateGitBlobSHA(b.BlobSHA, b.Content)
	if err != nil {
		return RepositoryBlob{}, fmt.Errorf("validate repository blob object id: %w", err)
	}
	if int64(len(b.Content)) != b.SizeBytes {
		return RepositoryBlob{}, fmt.Errorf("repository blob size %d does not match content length %d", b.SizeBytes, len(b.Content))
	}
	if got := blobintegrity.ContentSHA256(b.Content); got != strings.ToLower(strings.TrimSpace(b.ContentSHA256)) {
		return RepositoryBlob{}, fmt.Errorf("repository blob sha256 does not match content")
	}
	b.BlobSHA = canonical
	b.ContentSHA256 = blobintegrity.ContentSHA256(b.Content)
	stored, err := scanRepositoryBlob(s.pool.QueryRow(ctx, `
		INSERT INTO repository_blobs (org_id, provider, blob_sha, size_bytes, content,
			content_sha256, encoding, fetched_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (org_id, provider, blob_sha) DO NOTHING
		RETURNING `+repositoryBlobCols,
		b.OrgID, b.Provider, b.BlobSHA, b.SizeBytes, b.Content, b.ContentSHA256,
		b.Encoding, b.FetchedAt))
	if err == nil {
		return stored, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return RepositoryBlob{}, err
	}
	stored, err = s.RepositoryBlobBySHA(ctx, b.OrgID, b.Provider, b.BlobSHA)
	if err != nil {
		return RepositoryBlob{}, fmt.Errorf("load conflicting repository blob: %w", err)
	}
	return stored, nil
}

// RepositoryBlobBySHA loads one blob by its org/provider content address.
func (s *Store) RepositoryBlobBySHA(ctx context.Context, orgID uuid.UUID, provider, blobSHA string) (RepositoryBlob, error) {
	b, err := scanRepositoryBlob(s.pool.QueryRow(ctx, `
		SELECT `+repositoryBlobCols+` FROM repository_blobs
		WHERE org_id=$1 AND provider=$2 AND blob_sha=$3`, orgID, provider, blobSHA))
	if errors.Is(err, pgx.ErrNoRows) {
		return RepositoryBlob{}, ErrNotFound
	}
	return b, err
}

// RepositoryBlobsBySHA loads every stored blob for shas in one query,
// keyed by canonical blob SHA. Missing SHAs are absent from the map.
func (s *Store) RepositoryBlobsBySHA(ctx context.Context, orgID uuid.UUID, provider string, shas []string) (map[string]RepositoryBlob, error) {
	out := map[string]RepositoryBlob{}
	if len(shas) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+repositoryBlobCols+` FROM repository_blobs
		WHERE org_id=$1 AND provider=$2 AND blob_sha = ANY($3)`, orgID, provider, shas)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		b, err := scanRepositoryBlob(rows)
		if err != nil {
			return nil, err
		}
		out[b.BlobSHA] = b
	}
	return out, rows.Err()
}

// RepositoryBlobByID loads one org-scoped blob including content for parser validation.
func (s *Store) RepositoryBlobByID(ctx context.Context, orgID, id uuid.UUID) (RepositoryBlob, error) {
	b, err := scanRepositoryBlob(s.pool.QueryRow(ctx, `
		SELECT `+repositoryBlobCols+` FROM repository_blobs WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RepositoryBlob{}, ErrNotFound
	}
	return b, err
}

var (
	// ErrMaterializationIncomplete means at least one dependency file lacks fetched immutable bytes.
	ErrMaterializationIncomplete = errors.New("manifest materialization incomplete")
	// ErrMaterializationTooLarge means the reconstructed input exceeds the leased artifact bound.
	ErrMaterializationTooLarge = errors.New("manifest materialization too large")
)

// MaterializationFile is one regular manifest/lockfile reconstructed from immutable blob evidence.
type MaterializationFile struct {
	Path      string
	BlobSHA   string
	SizeBytes int64
	Content   []byte
}

// ManifestMaterializationFiles returns every fetched blob of the requested file
// kinds for a snapshot in deterministic path order. It refuses partial
// reconstruction and preflights the aggregate byte size before loading contents.
func (s *Store) ManifestMaterializationFiles(ctx context.Context, orgID, snapshotID uuid.UUID, fileKinds []string, maxBytes int64) ([]MaterializationFile, int, error) {
	var dependencyFiles, incomplete int
	var totalBytes int64
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*),
			count(*) FILTER (WHERE i.id IS NULL OR i.status <> 'fetched' OR b.id IS NULL),
			coalesce(sum(b.size_bytes) FILTER (WHERE i.status = 'fetched' AND b.id IS NOT NULL), 0)
		FROM repository_file_entries e
		JOIN repository_snapshots sn ON sn.id = e.snapshot_id
		LEFT JOIN manifest_file_ingestions i ON i.file_entry_id = e.id
		LEFT JOIN repository_blobs b ON b.id = i.repository_blob_id
		WHERE e.snapshot_id=$1 AND sn.org_id=$2 AND e.file_kind = ANY($3)
			AND (e.file_kind <> 'config' OR e.config_type <> '')`,
		snapshotID, orgID, fileKinds).Scan(&dependencyFiles, &incomplete, &totalBytes); err != nil {
		return nil, 0, err
	}
	if incomplete != 0 {
		return nil, incomplete, ErrMaterializationIncomplete
	}
	if totalBytes > maxBytes {
		return nil, 0, ErrMaterializationTooLarge
	}
	rows, err := s.pool.Query(ctx, `
		SELECT e.path, b.blob_sha, b.size_bytes, b.content
		FROM repository_file_entries e
		JOIN repository_snapshots sn ON sn.id = e.snapshot_id
		JOIN manifest_file_ingestions i ON i.file_entry_id = e.id
		JOIN repository_blobs b ON b.id = i.repository_blob_id
		WHERE e.snapshot_id=$1 AND sn.org_id=$2 AND e.file_kind = ANY($3) AND i.status='fetched'
			AND (e.file_kind <> 'config' OR e.config_type <> '')
		ORDER BY e.path`, snapshotID, orgID, fileKinds)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	files := make([]MaterializationFile, 0, dependencyFiles)
	for rows.Next() {
		var file MaterializationFile
		if err := rows.Scan(&file.Path, &file.BlobSHA, &file.SizeBytes, &file.Content); err != nil {
			return nil, 0, err
		}
		if int64(len(file.Content)) != file.SizeBytes {
			return nil, 0, fmt.Errorf("materialization blob %s size does not match content", file.BlobSHA)
		}
		if _, err := blobintegrity.ValidateGitBlobSHA(file.BlobSHA, file.Content); err != nil {
			return nil, 0, fmt.Errorf("materialization blob %s failed integrity validation: %w", file.BlobSHA, err)
		}
		files = append(files, file)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(files) != dependencyFiles {
		return nil, 0, ErrMaterializationIncomplete
	}
	return files, 0, nil
}

// SnapshotMaterializationIncompleteCount counts dependency files that cannot be
// reconstructed from fetched immutable blob evidence. Scan automation uses this
// as a preflight so it does not queue work guaranteed to fail materialization.
func (s *Store) SnapshotMaterializationIncompleteCount(ctx context.Context, orgID, snapshotID uuid.UUID) (int, error) {
	var incomplete int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*)
		FROM repository_file_entries e
		JOIN repository_snapshots sn ON sn.id = e.snapshot_id
		LEFT JOIN manifest_file_ingestions i ON i.file_entry_id = e.id
		LEFT JOIN repository_blobs b ON b.id = i.repository_blob_id
		WHERE e.snapshot_id=$1 AND sn.org_id=$2 AND e.file_kind IN ('manifest','lockfile','both')
			AND (i.id IS NULL OR i.status <> 'fetched' OR b.id IS NULL)`,
		snapshotID, orgID).Scan(&incomplete)
	return incomplete, err
}

// SnapshotPendingParseCount counts fetched dependency files in snapshotID still waiting on parser completion.
func (s *Store) SnapshotPendingParseCount(ctx context.Context, orgID, snapshotID uuid.UUID) (int, error) {
	var pending int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*)
		FROM manifest_file_ingestions i
		JOIN repository_file_entries e ON e.id = i.file_entry_id
		WHERE i.org_id=$1 AND i.snapshot_id=$2
			AND e.file_kind IN ('manifest','lockfile','both')
			AND i.status = 'fetched'
			AND i.parser_status IN ('queued', 'not_requested')`,
		orgID, snapshotID).Scan(&pending)
	return pending, err
}

// SnapshotInputFileCounts counts immutable dependency and configuration input
// files in one snapshot. Counts are file-entry facts, not parse outcomes.
func (s *Store) SnapshotInputFileCounts(ctx context.Context, orgID, snapshotID uuid.UUID) (dependencyFiles, configFiles int, err error) {
	err = s.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE e.file_kind IN ('manifest','lockfile','both')),
			count(*) FILTER (WHERE e.file_kind='config' AND e.config_type <> '')
		FROM repository_file_entries e
		JOIN repository_snapshots sn ON sn.id=e.snapshot_id
		WHERE e.snapshot_id=$1 AND sn.org_id=$2`, snapshotID, orgID).Scan(&dependencyFiles, &configFiles)
	return dependencyFiles, configFiles, err
}

// ManifestFileIngestion is the per-file handoff state for one snapshot entry.
type ManifestFileIngestion struct {
	ID                uuid.UUID  `json:"id"`
	OrgID             uuid.UUID  `json:"org_id"`
	SnapshotID        uuid.UUID  `json:"snapshot_id"`
	FileEntryID       uuid.UUID  `json:"file_entry_id"`
	RepositoryBlobID  *uuid.UUID `json:"repository_blob_id"`
	Status            string     `json:"status"`
	Error             string     `json:"error"`
	MaxBytes          int64      `json:"max_bytes"`
	ParseJobID        *uuid.UUID `json:"parse_job_id"`
	ParserStatus      string     `json:"parser_status"`
	ParserError       string     `json:"parser_error"`
	ParserDetail      string     `json:"parser_detail"`
	ParserCompletedAt *time.Time `json:"parser_completed_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

const manifestIngestionCols = `id, org_id, snapshot_id, file_entry_id, repository_blob_id,
	status, error, max_bytes, parse_job_id, parser_status, parser_error, parser_detail,
	parser_completed_at, created_at, updated_at`

const manifestIngestionSelectCols = `i.id, i.org_id, i.snapshot_id, i.file_entry_id, i.repository_blob_id,
	i.status, i.error, i.max_bytes, i.parse_job_id, i.parser_status, i.parser_error,
	i.parser_detail, i.parser_completed_at, i.created_at, i.updated_at`

func scanManifestIngestion(row interface{ Scan(...any) error }) (ManifestFileIngestion, error) {
	var i ManifestFileIngestion
	err := row.Scan(&i.ID, &i.OrgID, &i.SnapshotID, &i.FileEntryID, &i.RepositoryBlobID,
		&i.Status, &i.Error, &i.MaxBytes, &i.ParseJobID, &i.ParserStatus, &i.ParserError,
		&i.ParserDetail, &i.ParserCompletedAt, &i.CreatedAt, &i.UpdatedAt)
	return i, err
}

// PutManifestFileIngestion records the ingestion decision for one immutable file entry.
// Parser handoff fields are deliberately preserved across inventory retries.
func (s *Store) PutManifestFileIngestion(ctx context.Context, i ManifestFileIngestion) (ManifestFileIngestion, error) {
	return scanManifestIngestion(s.pool.QueryRow(ctx, `
		INSERT INTO manifest_file_ingestions (org_id, snapshot_id, file_entry_id,
			repository_blob_id, status, error, max_bytes)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (file_entry_id) DO UPDATE SET
			repository_blob_id = EXCLUDED.repository_blob_id,
			status = EXCLUDED.status,
			error = EXCLUDED.error,
			max_bytes = EXCLUDED.max_bytes,
			updated_at = now()
		RETURNING `+manifestIngestionCols,
		i.OrgID, i.SnapshotID, i.FileEntryID, i.RepositoryBlobID, i.Status, i.Error, i.MaxBytes))
}

// ManifestIngestionByID loads one org-scoped ingestion row.
func (s *Store) ManifestIngestionByID(ctx context.Context, orgID, id uuid.UUID) (ManifestFileIngestion, error) {
	i, err := scanManifestIngestion(s.pool.QueryRow(ctx, `
		SELECT `+manifestIngestionCols+` FROM manifest_file_ingestions WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ManifestFileIngestion{}, ErrNotFound
	}
	return i, err
}

// ManifestIngestionView exposes ingestion state with blob metadata but never blob bytes.
type ManifestIngestionView struct {
	ManifestFileIngestion
	Blob *RepositoryBlob `json:"blob"`
}

// ManifestIngestionsForSnapshot lists ingestion rows with content-addressed blob metadata.
func (s *Store) ManifestIngestionsForSnapshot(ctx context.Context, orgID, snapshotID uuid.UUID) ([]ManifestIngestionView, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+manifestIngestionSelectCols+`,
			b.id, b.org_id, b.provider, b.blob_sha, b.size_bytes, b.content_sha256,
			b.encoding, b.fetched_at, b.created_at, b.updated_at
		FROM manifest_file_ingestions i
		JOIN repository_snapshots sn ON sn.id = i.snapshot_id
		JOIN repository_file_entries e ON e.id = i.file_entry_id
		LEFT JOIN repository_blobs b ON b.id = i.repository_blob_id
		WHERE i.snapshot_id=$1 AND sn.org_id=$2
		ORDER BY e.path`, snapshotID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ManifestIngestionView{}
	for rows.Next() {
		var ingestion ManifestFileIngestion
		var blobID, blobOrgID *uuid.UUID
		var provider, blobSHA, contentSHA, encoding *string
		var sizeBytes *int64
		var fetchedAt, blobCreatedAt, blobUpdatedAt *time.Time
		if err := rows.Scan(&ingestion.ID, &ingestion.OrgID, &ingestion.SnapshotID, &ingestion.FileEntryID,
			&ingestion.RepositoryBlobID, &ingestion.Status, &ingestion.Error, &ingestion.MaxBytes,
			&ingestion.ParseJobID, &ingestion.ParserStatus, &ingestion.ParserError, &ingestion.ParserDetail,
			&ingestion.ParserCompletedAt, &ingestion.CreatedAt, &ingestion.UpdatedAt,
			&blobID, &blobOrgID, &provider, &blobSHA, &sizeBytes, &contentSHA, &encoding,
			&fetchedAt, &blobCreatedAt, &blobUpdatedAt); err != nil {
			return nil, err
		}
		view := ManifestIngestionView{ManifestFileIngestion: ingestion}
		if blobID != nil {
			view.Blob = &RepositoryBlob{
				ID: *blobID, OrgID: *blobOrgID, Provider: *provider, BlobSHA: *blobSHA,
				SizeBytes: *sizeBytes, ContentSHA256: *contentSHA, Encoding: *encoding,
				FetchedAt: *fetchedAt, CreatedAt: *blobCreatedAt, UpdatedAt: *blobUpdatedAt,
			}
		}
		out = append(out, view)
	}
	return out, rows.Err()
}

// SetManifestParseQueued links an ingestion row to its active parse job.
func (s *Store) SetManifestParseQueued(ctx context.Context, ingestionID, jobID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE manifest_file_ingestions
		SET parse_job_id=$2, parser_status='queued', parser_error='', parser_detail='', parser_completed_at=NULL, updated_at=now()
		WHERE id=$1`, ingestionID, jobID)
	return err
}

// SetManifestParseResult records a terminal parser-dispatch state.
func (s *Store) SetManifestParseResult(ctx context.Context, ingestionID, jobID uuid.UUID, status, parseErr, detail string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE manifest_file_ingestions
		SET parse_job_id=$2, parser_status=$3, parser_error=$4, parser_detail=$5, parser_completed_at=now(), updated_at=now()
		WHERE id=$1`, ingestionID, jobID, status, parseErr, detail)
	return err
}

// EnqueueDependencyParseJob inserts parse work unless an active job for the
// same ingestion row already exists. The boolean reports whether this call enqueued it.
func (s *Store) EnqueueDependencyParseJob(ctx context.Context, orgID, projectID, ingestionID uuid.UUID) (Job, bool, error) {
	payload, _ := json.Marshal(map[string]string{"manifest_ingestion_id": ingestionID.String()})
	for attempt := 0; attempt < 2; attempt++ {
		job, err := scanJob(s.pool.QueryRow(ctx, `
			INSERT INTO jobs (org_id, project_id, type, payload, priority)
			VALUES ($1,$2,'project.dependency.parse',$3,70)
			ON CONFLICT DO NOTHING
			RETURNING `+jobCols, orgID, projectID, string(payload)))
		if err == nil {
			return job, true, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return Job{}, false, err
		}
		job, err = scanJob(s.pool.QueryRow(ctx, `
			SELECT `+jobCols+` FROM jobs
			WHERE org_id=$1 AND project_id=$2 AND type='project.dependency.parse'
				AND status IN ('queued','running') AND payload->>'manifest_ingestion_id'=$3
			ORDER BY created_at LIMIT 1`, orgID, projectID, ingestionID.String()))
		if err == nil {
			return job, false, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return Job{}, false, err
		}
	}
	return Job{}, false, ErrNotFound
}
