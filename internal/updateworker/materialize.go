package updateworker

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/dvorinka/hexu/internal/inventory"
)

// extractManifestTar unpacks the control plane's regular-file-only tar stream
// into a fresh disposable directory, enforcing path validation, uniqueness, and
// leased byte limits before writing any file.
func extractManifestTar(data []byte, destination string, maxBytes int64) (int, error) {
	reader := tar.NewReader(bytes.NewReader(data))
	var total int64
	count := 0
	seen := map[string]bool{}
	cleanDest := filepath.Clean(destination)
	rootPrefix := cleanDest + string(os.PathSeparator)

	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("read materialization tar: %w", err)
		}
		if header.Typeflag != tar.TypeReg {
			return 0, fmt.Errorf("materialization entry %q is not a regular file", header.Name)
		}
		if err := inventory.ValidateRepositoryPath(header.Name); err != nil {
			return 0, err
		}
		if seen[header.Name] {
			return 0, fmt.Errorf("materialization contains duplicate path %q", header.Name)
		}
		seen[header.Name] = true
		if header.Size < 0 || total+header.Size > maxBytes {
			return 0, fmt.Errorf("materialized files exceed leased disk byte limit")
		}

		target := filepath.Join(cleanDest, filepath.FromSlash(header.Name))
		if target != cleanDest && !bytes.HasPrefix([]byte(target), []byte(rootPrefix)) {
			return 0, fmt.Errorf("materialization path escapes destination")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return 0, err
		}
		file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return 0, err
		}
		written, copyErr := io.Copy(file, reader)
		closeErr := file.Close()
		if copyErr != nil {
			return 0, copyErr
		}
		if closeErr != nil {
			return 0, closeErr
		}
		if written != header.Size {
			return 0, fmt.Errorf("materialization file %q is truncated", header.Name)
		}
		total += written
		count++
	}
	return count, nil
}
