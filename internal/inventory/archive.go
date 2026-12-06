package inventory

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

var (
	// ErrArchiveTooLarge marks compressed, expanded, per-file, total, or count overflow.
	ErrArchiveTooLarge = errors.New("repository archive exceeds configured bounds")
	// ErrArchiveEmpty marks archives containing no scannable regular files after sanitization.
	ErrArchiveEmpty = errors.New("repository archive contains no scannable regular files")
	// ErrInvalidArchive marks corrupt archives, traversal attempts, or duplicate paths.
	ErrInvalidArchive = errors.New("repository archive is invalid")
)

// ArchiveLimits bounds compressed upload size, decompressed tar expansion,
// aggregate regular-file payload, per-file size, and entry count.
type ArchiveLimits struct {
	MaxCompressedBytes int64
	MaxExpandedBytes   int64
	MaxTotalBytes      int64
	MaxFileBytes       int64
	MaxFiles           int
}

// DefaultArchiveLimits returns bounded defaults compatible with isolated worker tmpfs sizing.
func DefaultArchiveLimits() ArchiveLimits {
	return ArchiveLimits{
		MaxCompressedBytes: 64 << 20,
		MaxExpandedBytes:   128 << 20,
		MaxTotalBytes:      64 << 20,
		MaxFileBytes:       8 << 20,
		MaxFiles:           20000,
	}
}

func (l ArchiveLimits) normalized() ArchiveLimits {
	def := DefaultArchiveLimits()
	if l.MaxCompressedBytes <= 0 {
		l.MaxCompressedBytes = def.MaxCompressedBytes
	}
	if l.MaxExpandedBytes <= 0 {
		l.MaxExpandedBytes = def.MaxExpandedBytes
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = def.MaxTotalBytes
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = def.MaxFileBytes
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = def.MaxFiles
	}
	return l
}

// ArchiveSummary describes one deterministically re-packed repository archive.
type ArchiveSummary struct {
	FileCount       int
	TotalBytes      int64
	SHA256          string
	SkippedSpecial  int
	SkippedMetadata int
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type archiveEntry struct {
	path string
	body []byte
}

// SanitizeRepositoryArchive reads an untrusted .tar or .tar.gz repository archive,
// verifies safety and size bounds, strips optional GitHub wrapper directory and
// .git metadata, drops non-regular entries (symlinks, links, devices), and emits a
// deterministic, content-addressed regular-file-only tar archive.
func SanitizeRepositoryArchive(r io.Reader, stripTopDir bool, limits ArchiveLimits) ([]byte, ArchiveSummary, error) {
	limits = limits.normalized()

	compCounter := &countingReader{r: io.LimitReader(r, limits.MaxCompressedBytes+1)}
	bufReader := bufio.NewReaderSize(compCounter, 4096)
	magic, peekErr := bufReader.Peek(2)
	if peekErr != nil && peekErr != io.EOF {
		return nil, ArchiveSummary{}, fmt.Errorf("%w: %v", ErrInvalidArchive, peekErr)
	}
	if compCounter.n > limits.MaxCompressedBytes {
		return nil, ArchiveSummary{}, ErrArchiveTooLarge
	}

	var expCounter *countingReader
	if len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(bufReader)
		if err != nil {
			if compCounter.n > limits.MaxCompressedBytes {
				return nil, ArchiveSummary{}, ErrArchiveTooLarge
			}
			return nil, ArchiveSummary{}, fmt.Errorf("%w: invalid gzip header: %v", ErrInvalidArchive, err)
		}
		defer func() { _ = gz.Close() }()
		expCounter = &countingReader{r: io.LimitReader(gz, limits.MaxExpandedBytes+1)}
	} else {
		expCounter = &countingReader{r: io.LimitReader(bufReader, limits.MaxExpandedBytes+1)}
	}

	tr := tar.NewReader(expCounter)
	var summary ArchiveSummary
	var entries []archiveEntry
	seen := make(map[string]bool)

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if compCounter.n > limits.MaxCompressedBytes || expCounter.n > limits.MaxExpandedBytes {
			return nil, ArchiveSummary{}, ErrArchiveTooLarge
		}
		if err != nil {
			return nil, ArchiveSummary{}, fmt.Errorf("%w: corrupt tar entry: %v", ErrInvalidArchive, err)
		}

		switch header.Typeflag {
		case tar.TypeDir, tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			summary.SkippedSpecial++
			continue
		case tar.TypeReg:
		default:
			return nil, ArchiveSummary{}, fmt.Errorf("%w: unsupported tar entry type %q for %q", ErrInvalidArchive, header.Typeflag, header.Name)
		}

		clean, skipMeta, err := normalizeArchiveEntryPath(header.Name, stripTopDir)
		if err != nil {
			return nil, ArchiveSummary{}, err
		}
		if skipMeta {
			summary.SkippedMetadata++
			continue
		}
		if seen[clean] {
			return nil, ArchiveSummary{}, fmt.Errorf("%w: duplicate archive path %q", ErrInvalidArchive, clean)
		}
		seen[clean] = true

		if header.Size < 0 {
			return nil, ArchiveSummary{}, fmt.Errorf("%w: negative file size for %q", ErrInvalidArchive, clean)
		}
		if header.Size > limits.MaxFileBytes {
			return nil, ArchiveSummary{}, fmt.Errorf("%w: file %q exceeds max file bytes (%d > %d)", ErrArchiveTooLarge, clean, header.Size, limits.MaxFileBytes)
		}
		if summary.FileCount+1 > limits.MaxFiles {
			return nil, ArchiveSummary{}, fmt.Errorf("%w: file count exceeds limit (%d)", ErrArchiveTooLarge, limits.MaxFiles)
		}
		if summary.TotalBytes+header.Size > limits.MaxTotalBytes {
			return nil, ArchiveSummary{}, fmt.Errorf("%w: total payload exceeds limit (%d)", ErrArchiveTooLarge, limits.MaxTotalBytes)
		}

		body, err := io.ReadAll(io.LimitReader(tr, header.Size+1))
		if compCounter.n > limits.MaxCompressedBytes || expCounter.n > limits.MaxExpandedBytes {
			return nil, ArchiveSummary{}, ErrArchiveTooLarge
		}
		if err != nil {
			return nil, ArchiveSummary{}, fmt.Errorf("%w: read %q: %v", ErrInvalidArchive, clean, err)
		}
		if int64(len(body)) != header.Size {
			return nil, ArchiveSummary{}, fmt.Errorf("%w: file %q size mismatch (%d != %d)", ErrInvalidArchive, clean, len(body), header.Size)
		}

		entries = append(entries, archiveEntry{path: clean, body: body})
		summary.FileCount++
		summary.TotalBytes += header.Size
	}

	if compCounter.n > limits.MaxCompressedBytes || expCounter.n > limits.MaxExpandedBytes {
		return nil, ArchiveSummary{}, ErrArchiveTooLarge
	}
	if summary.FileCount == 0 {
		return nil, ArchiveSummary{}, ErrArchiveEmpty
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].path < entries[j].path })
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	modTime := time.Unix(0, 0).UTC()
	for _, entry := range entries {
		hdr := &tar.Header{
			Name:     entry.path,
			Mode:     0o644,
			Size:     int64(len(entry.body)),
			ModTime:  modTime,
			Typeflag: tar.TypeReg,
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, ArchiveSummary{}, err
		}
		if _, err := tw.Write(entry.body); err != nil {
			return nil, ArchiveSummary{}, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, ArchiveSummary{}, err
	}
	raw := out.Bytes()
	sum := sha256.Sum256(raw)
	summary.SHA256 = hex.EncodeToString(sum[:])
	return raw, summary, nil
}

func normalizeArchiveEntryPath(raw string, stripTopDir bool) (string, bool, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') || strings.HasPrefix(raw, "/") {
		return "", false, fmt.Errorf("%w: unsafe archive path %q", ErrInvalidArchive, raw)
	}
	name := raw
	for strings.HasPrefix(name, "./") {
		name = strings.TrimPrefix(name, "./")
	}
	if stripTopDir {
		idx := strings.IndexByte(name, '/')
		if idx <= 0 {
			return "", false, fmt.Errorf("%w: archive entry %q missing top-level directory", ErrInvalidArchive, raw)
		}
		top := name[:idx]
		if top == "." || top == ".." {
			return "", false, fmt.Errorf("%w: unsafe archive root %q", ErrInvalidArchive, raw)
		}
		name = name[idx+1:]
	}
	if name == "" || strings.HasSuffix(name, "/") {
		return "", false, fmt.Errorf("%w: invalid regular file path %q", ErrInvalidArchive, raw)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false, fmt.Errorf("%w: unsafe segment in archive path %q", ErrInvalidArchive, raw)
		}
	}
	if name == ".git" || strings.HasPrefix(name, ".git/") {
		return "", true, nil
	}
	if err := ValidateRepositoryPath(name); err != nil {
		return "", false, fmt.Errorf("%w: %v", ErrInvalidArchive, err)
	}
	return name, false, nil
}
