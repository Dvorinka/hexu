// Package artifacts implements HEXU's verified control-plane and S3-compatible
// object-store artifact byte plane. PostgreSQL stores references only; immutable
// bytes live under a local root, an S3-compatible bucket, or both during
// zero-downtime migration.
package artifacts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
)

var (
	// ErrNotFound marks a missing object.
	ErrNotFound = errors.New("artifact not found")
	// ErrConflict marks an immutable-key collision with different bytes.
	ErrConflict = errors.New("artifact conflict")
	// ErrIntegrity marks digest, size, or object-type mismatch.
	ErrIntegrity = errors.New("artifact integrity mismatch")
	// ErrUnsupportedStorage marks a declared backend this implementation does not serve.
	ErrUnsupportedStorage = errors.New("artifact storage backend unsupported")
)

const (
	// StorageControlPlane identifies the local control-plane filesystem backend.
	StorageControlPlane = "control-plane"
	// StorageObjectStore identifies an S3-compatible object-store backend.
	StorageObjectStore = "object-store"
)

// Config selects active artifact backends. At least one backend for
// DefaultStorage must be enabled; configuring both enables dual-backend reads
// while routing new writes to DefaultStorage.
type Config struct {
	DefaultStorage string
	LocalDir       string
	S3             *S3Config
}

// BackendStatus summarizes active artifact storage backends without secrets.
type BackendStatus struct {
	DefaultBackend       string
	ControlPlaneEnabled  bool
	ObjectStoreEnabled   bool
	ObjectStoreEndpoint  string
	ObjectStoreBucket    string
	ObjectStoreRegion    string
	ObjectStorePrefix    string
	ObjectStorePathStyle bool
}

// Store is HEXU's multi-backend artifact byte store. It is safe for concurrent use.
type Store struct {
	defaultStorage string
	root           *os.Root
	s3             *s3Backend
}

// Open creates or opens a local-only control-plane artifact store. Newly created
// directories and objects are private to the control-plane user.
func Open(dir string) (*Store, error) {
	return OpenWithConfig(Config{DefaultStorage: StorageControlPlane, LocalDir: dir})
}

// OpenWithConfig opens local and/or S3-compatible artifact backends and sets
// the default storage backend for new writes.
func OpenWithConfig(cfg Config) (*Store, error) {
	defaultStorage := strings.TrimSpace(cfg.DefaultStorage)
	if defaultStorage == "" {
		defaultStorage = StorageControlPlane
	}
	if defaultStorage != StorageControlPlane && defaultStorage != StorageObjectStore {
		return nil, fmt.Errorf("default artifact storage %q must be control-plane or object-store", defaultStorage)
	}
	if strings.Contains(cfg.LocalDir, "\x00") {
		return nil, fmt.Errorf("artifact directory is invalid")
	}
	if defaultStorage == StorageControlPlane && strings.TrimSpace(cfg.LocalDir) == "" {
		return nil, fmt.Errorf("artifact directory is invalid")
	}
	if defaultStorage == StorageObjectStore && cfg.S3 == nil {
		return nil, fmt.Errorf("object-store S3 configuration is required when default storage is object-store")
	}

	var root *os.Root
	if strings.TrimSpace(cfg.LocalDir) != "" {
		opened, err := openLocalRoot(cfg.LocalDir)
		if err != nil {
			return nil, err
		}
		root = opened
	}

	var s3 *s3Backend
	if cfg.S3 != nil {
		opened, err := newS3Backend(*cfg.S3)
		if err != nil {
			if root != nil {
				_ = root.Close()
			}
			return nil, err
		}
		s3 = opened
	}

	return &Store{defaultStorage: defaultStorage, root: root, s3: s3}, nil
}

func openLocalRoot(dir string) (*os.Root, error) {
	if strings.TrimSpace(dir) == "" || strings.Contains(dir, "\x00") {
		return nil, fmt.Errorf("artifact directory is invalid")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve artifact directory: %w", err)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("create artifact directory: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("stat artifact directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("artifact directory is not a directory")
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("open artifact directory: %w", err)
	}
	return root, nil
}

// DefaultStorage returns the storage backend identifier used for new writes.
func (s *Store) DefaultStorage() string {
	if s == nil {
		return ""
	}
	return s.defaultStorage
}

// Supports reports whether storage ("control-plane" or "object-store") is configured.
func (s *Store) Supports(storage string) bool {
	if s == nil {
		return false
	}
	switch storage {
	case StorageControlPlane:
		return s.root != nil
	case StorageObjectStore:
		return s.s3 != nil
	default:
		return false
	}
}

// Status returns secret-free metadata describing active artifact backends.
func (s *Store) Status() BackendStatus {
	if s == nil {
		return BackendStatus{}
	}
	st := BackendStatus{
		DefaultBackend:      s.defaultStorage,
		ControlPlaneEnabled: s.root != nil,
		ObjectStoreEnabled:  s.s3 != nil,
	}
	if s.s3 != nil {
		st.ObjectStoreEndpoint = s.s3.sanitizedEndpoint()
		st.ObjectStoreBucket = s.s3.bucket
		st.ObjectStoreRegion = s.s3.region
		st.ObjectStorePrefix = s.s3.keyPrefix
		st.ObjectStorePathStyle = s.s3.pathStyle
	}
	return st
}

// Close releases underlying storage handles.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.root != nil {
		if err := s.root.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.s3 != nil {
		if err := s.s3.close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// OrgKeyPrefix is the tenant namespace required for scan-worker artifact access.
func OrgKeyPrefix(orgID uuid.UUID) string { return "orgs/" + orgID.String() + "/" }

// RunKeyPrefix is the output namespace required for one leased scan run.
func RunKeyPrefix(orgID, runID uuid.UUID) string {
	return OrgKeyPrefix(orgID) + "scan-runs/" + runID.String() + "/"
}

func objectName(key string) string { return filepath.FromSlash(key) }

// Put writes an object atomically to the referenced backend after proving its
// digest and size. Existing objects are immutable: identical bytes make the
// write idempotent, while different bytes are rejected rather than replacing evidence.
func (s *Store) Put(ctx context.Context, ref scancontract.ArtifactRef, r io.Reader) (string, int64, error) {
	if err := scancontract.ValidateArtifactRef(ref, "artifact"); err != nil {
		return "", 0, err
	}
	if s == nil || !s.Supports(ref.Storage) {
		return "", 0, fmt.Errorf("%w: %s", ErrUnsupportedStorage, ref.Storage)
	}
	switch ref.Storage {
	case StorageControlPlane:
		return s.putLocal(ctx, ref, r)
	case StorageObjectStore:
		return s.s3.put(ctx, ref, r)
	default:
		return "", 0, fmt.Errorf("%w: %s", ErrUnsupportedStorage, ref.Storage)
	}
}

func (s *Store) putLocal(ctx context.Context, ref scancontract.ArtifactRef, r io.Reader) (string, int64, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	name := objectName(ref.Key)
	parent := path.Dir(ref.Key)
	if parent != "." {
		if err := s.root.MkdirAll(filepath.FromSlash(parent), 0o700); err != nil {
			return "", 0, fmt.Errorf("create artifact parent: %w", err)
		}
	}
	tmpName := ".tmp-" + randomHex()
	tmpPath := path.Join(parent, tmpName)
	if parent == "." {
		tmpPath = tmpName
	}
	tmp, err := s.root.OpenFile(filepath.FromSlash(tmpPath), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, fmt.Errorf("create temporary artifact: %w", err)
	}
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = s.root.Remove(filepath.FromSlash(tmpPath))
		}
	}()

	hash := sha256.New()
	// The declared size is part of the untrusted reference. Read at most one byte
	// beyond it so an oversized stream cannot become an unbounded local write.
	size, copyErr := io.Copy(tmp, io.TeeReader(io.LimitReader(r, ref.SizeBytes+1), hash))
	if copyErr != nil {
		return "", 0, fmt.Errorf("write artifact bytes: %w", copyErr)
	}
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if size != ref.SizeBytes {
		return digest, size, fmt.Errorf("%w: size is %d, expected %d", ErrIntegrity, size, ref.SizeBytes)
	}
	if digest != ref.SHA256 {
		return digest, size, fmt.Errorf("%w: sha256 is %s, expected %s", ErrIntegrity, digest, ref.SHA256)
	}
	if err := tmp.Sync(); err != nil {
		return digest, size, fmt.Errorf("sync artifact bytes: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return digest, size, fmt.Errorf("close artifact bytes: %w", err)
	}
	if err := s.root.Link(filepath.FromSlash(tmpPath), name); err != nil {
		if errors.Is(err, fs.ErrExist) {
			if verifyErr := s.Verify(ctx, ref); verifyErr == nil {
				committed = true
				_ = s.root.Remove(filepath.FromSlash(tmpPath))
				return digest, size, nil
			} else if errors.Is(verifyErr, ErrIntegrity) || errors.Is(verifyErr, ErrNotFound) {
				return digest, size, fmt.Errorf("%w: existing object for key %q differs", ErrConflict, ref.Key)
			} else {
				return digest, size, verifyErr
			}
		}
		return digest, size, fmt.Errorf("commit artifact: %w", err)
	}
	committed = true
	_ = s.root.Remove(filepath.FromSlash(tmpPath))
	if err := s.syncParent(parent); err != nil {
		return digest, size, err
	}
	return digest, size, nil
}

func (s *Store) syncParent(parent string) error {
	name := filepath.FromSlash(parent)
	dir, err := s.root.Open(name)
	if err != nil {
		return fmt.Errorf("open artifact parent for sync: %w", err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync artifact parent: %w", err)
	}
	return nil
}

func randomHex() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// Open returns bytes for an already verified immutable reference. Callers that
// need evidence assurance before persisting or streaming should use Verify first.
func (s *Store) Open(ctx context.Context, ref scancontract.ArtifactRef) (io.ReadCloser, error) {
	if err := scancontract.ValidateArtifactRef(ref, "artifact"); err != nil {
		return nil, err
	}
	if s == nil || !s.Supports(ref.Storage) {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedStorage, ref.Storage)
	}
	switch ref.Storage {
	case StorageControlPlane:
		return s.openLocal(ctx, ref)
	case StorageObjectStore:
		return s.s3.open(ctx, ref)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedStorage, ref.Storage)
	}
}

func (s *Store) openLocal(ctx context.Context, ref scancontract.ArtifactRef) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := s.root.Lstat(objectName(ref.Key))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, ref.Key)
		}
		return nil, fmt.Errorf("stat artifact: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrIntegrity, ref.Key)
	}
	if info.Size() != ref.SizeBytes {
		return nil, fmt.Errorf("%w: size is %d, expected %d", ErrIntegrity, info.Size(), ref.SizeBytes)
	}
	f, err := s.root.Open(objectName(ref.Key))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, ref.Key)
		}
		return nil, fmt.Errorf("open artifact: %w", err)
	}
	return f, nil
}

// Verify reads the complete object and proves exact size and SHA-256. It is
// deliberately independent of client-supplied metadata.
func (s *Store) Verify(ctx context.Context, ref scancontract.ArtifactRef) error {
	f, err := s.Open(ctx, ref)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(f, ref.SizeBytes+1))
	if err != nil {
		return fmt.Errorf("read artifact bytes: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if size != ref.SizeBytes {
		return fmt.Errorf("%w: size is %d, expected %d", ErrIntegrity, size, ref.SizeBytes)
	}
	if digest != ref.SHA256 {
		return fmt.Errorf("%w: sha256 is %s, expected %s", ErrIntegrity, digest, ref.SHA256)
	}
	return nil
}
