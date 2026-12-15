package api

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/inventory"
	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/updatecontract"
)

func (s *Server) streamSnapshotMaterializationTar(c *gin.Context, orgID, projectID uuid.UUID, snapshotID *uuid.UUID, commitSHA string, inputKinds []string, maxBytes int64, subject string) {
	s.streamSnapshotMaterializationTarFiltered(c, orgID, projectID, snapshotID, commitSHA, inputKinds, nil, maxBytes, subject)
}

func (s *Server) streamSnapshotMaterializationTarFiltered(c *gin.Context, orgID, projectID uuid.UUID, snapshotID *uuid.UUID, commitSHA string, inputKinds []string, targetPaths []string, maxBytes int64, subject string) {
	if snapshotID == nil {
		fail(c, http.StatusConflict, "materialization_unavailable", subject+" has no repository snapshot target")
		return
	}
	snapshot, err := s.Store.RepositorySnapshotByID(c.Request.Context(), orgID, projectID, *snapshotID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "repository snapshot not found for this "+subject)
			return
		}
		s.internalError(c, err)
		return
	}
	if snapshot.CommitSHA != commitSHA {
		fail(c, http.StatusConflict, "materialization_mismatch", "snapshot commit does not match the immutable "+subject+" target")
		return
	}
	if snapshot.Truncated || snapshot.Error != "" {
		fail(c, http.StatusConflict, "materialization_unavailable", "repository snapshot inventory is incomplete")
		return
	}
	files, incomplete, err := s.Store.ManifestMaterializationFiles(c.Request.Context(), orgID, snapshot.ID, inputKinds, maxBytes)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrMaterializationIncomplete):
			fail(c, http.StatusConflict, "materialization_incomplete", strconv.Itoa(incomplete)+" "+subject+" input files do not have fetched immutable blob bytes")
		case errors.Is(err, store.ErrMaterializationTooLarge):
			fail(c, http.StatusRequestEntityTooLarge, "materialization_too_large", subject+" input materialization exceeds the leased disk bound")
		default:
			s.internalError(c, err)
		}
		return
	}
	if len(targetPaths) > 0 {
		filtered := make([]store.MaterializationFile, 0, len(files))
		for _, f := range files {
			if updatecontract.MatchesTargetPaths(f.Path, targetPaths) {
				filtered = append(filtered, f)
			}
		}
		files = filtered
		if len(files) == 0 {
			fail(c, http.StatusConflict, "materialization_unavailable", "no repository files matched scoped target_paths")
			return
		}
	}
	// Stream the deterministic tar through a bounded temp spool file so
	// multi-64 MiB archives are never duplicated as in-memory buffers.
	spool, size, digest, err := manifestTarSpool(files)
	if err != nil {
		s.internalError(c, err)
		return
	}
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spool.Name())
	}()
	c.Header("Content-Type", "application/x-tar")
	c.Header("Content-Length", strconv.FormatInt(size, 10))
	c.Header("X-Hexu-Materialization-Files", strconv.Itoa(len(files)))
	c.Header("X-Hexu-Materialization-SHA256", digest)
	if _, err := io.Copy(c.Writer, spool); err != nil {
		return
	}
}

// manifestTarSpool writes the same deterministic tar as manifestTar to a
// temp spool file, hashing on the fly, and returns it rewound for streaming.
func manifestTarSpool(files []store.MaterializationFile) (*os.File, int64, string, error) {
	ordered := append([]store.MaterializationFile(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	spool, err := os.CreateTemp("", "hexu-materialization-*.tar")
	if err != nil {
		return nil, 0, "", err
	}
	cleanup := func(err error) (*os.File, int64, string, error) {
		_ = spool.Close()
		_ = os.Remove(spool.Name())
		return nil, 0, "", err
	}
	hash := sha256.New()
	writer := tar.NewWriter(io.MultiWriter(spool, hash))
	modTime := time.Unix(0, 0).UTC()
	seen := map[string]bool{}
	for _, file := range ordered {
		if err := inventory.ValidateRepositoryPath(file.Path); err != nil {
			return cleanup(err)
		}
		if seen[file.Path] {
			return cleanup(fmt.Errorf("duplicate materialization path %q", file.Path))
		}
		seen[file.Path] = true
		if int64(len(file.Content)) != file.SizeBytes {
			return cleanup(fmt.Errorf("materialization file %q size does not match content", file.Path))
		}
		header := &tar.Header{
			Name: file.Path, Mode: 0o644, Size: file.SizeBytes, ModTime: modTime,
			Typeflag: tar.TypeReg, Format: tar.FormatPAX,
		}
		if err := writer.WriteHeader(header); err != nil {
			return cleanup(err)
		}
		if _, err := writer.Write(file.Content); err != nil {
			return cleanup(err)
		}
	}
	if err := writer.Close(); err != nil {
		return cleanup(err)
	}
	info, err := spool.Stat()
	if err != nil {
		return cleanup(err)
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		return cleanup(err)
	}
	return spool, info.Size(), hex.EncodeToString(hash.Sum(nil)), nil
}

// manifestTar canonically encodes reconstructed dependency files as a tar of
// regular files only. Ordering, modes, and timestamps are fixed so two workers
// receive byte-identical input for the same immutable snapshot.
func manifestTar(files []store.MaterializationFile) ([]byte, error) {
	ordered := append([]store.MaterializationFile(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	modTime := time.Unix(0, 0).UTC()
	seen := map[string]bool{}
	for _, file := range ordered {
		if err := inventory.ValidateRepositoryPath(file.Path); err != nil {
			return nil, err
		}
		if seen[file.Path] {
			return nil, fmt.Errorf("duplicate materialization path %q", file.Path)
		}
		seen[file.Path] = true
		if int64(len(file.Content)) != file.SizeBytes {
			return nil, fmt.Errorf("materialization file %q size does not match content", file.Path)
		}
		header := &tar.Header{
			Name: file.Path, Mode: 0o644, Size: file.SizeBytes, ModTime: modTime,
			Typeflag: tar.TypeReg, Format: tar.FormatPAX,
		}
		if err := writer.WriteHeader(header); err != nil {
			return nil, err
		}
		if _, err := writer.Write(file.Content); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return archive.Bytes(), nil
}
