package api

import (
	"archive/tar"
	"bytes"
	"fmt"
	"sort"
	"time"

	"github.com/dvorinka/torq/internal/inventory"
	"github.com/dvorinka/torq/internal/store"
)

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
