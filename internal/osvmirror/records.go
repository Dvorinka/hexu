package osvmirror

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dvorinka/hexu/internal/store"
)

const (
	// maxRecordBytes caps one OSV record; the largest in the export is about
	// 1.1 MiB.
	maxRecordBytes = 8 << 20
	// maxArchiveEntries and maxArchiveBytes bound one archive; npm, the
	// largest, has about 234,000 records and 379 MiB of JSON.
	maxArchiveEntries = 2_000_000
	maxArchiveBytes   = 8 << 30
	maxNameBytes      = 512
	// maxAffectedEntries and maxPackageLinks bound one record's package-link
	// expansion, so a hostile record cannot fan out into unbounded index rows.
	maxAffectedEntries = 1024
	maxPackageLinks    = 256
)

var recordIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// errTooManyChanges reports more changes than an incremental sync applies.
var errTooManyChanges = errors.New("too many changed records for an incremental sync")

type recordHeader struct {
	ID        string     `json:"id"`
	Modified  time.Time  `json:"modified"`
	Withdrawn *time.Time `json:"withdrawn"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
	} `json:"affected"`
}

// parseRecord validates one OSV record and returns the row to store, indexed
// under the normalised names of the packages it affects in ecosystem.
func parseRecord(raw []byte, ecosystem string) (store.OSVRecordRow, error) {
	if !utf8.Valid(raw) {
		return store.OSVRecordRow{}, errors.New("record is not valid UTF-8")
	}
	// PostgreSQL jsonb cannot hold a NUL character.
	if bytes.Contains(raw, []byte(`\u0000`)) {
		return store.OSVRecordRow{}, errors.New("record contains a NUL character")
	}
	var h recordHeader
	if err := json.Unmarshal(raw, &h); err != nil {
		return store.OSVRecordRow{}, fmt.Errorf("decode record: %w", err)
	}
	if !recordIDPattern.MatchString(h.ID) {
		return store.OSVRecordRow{}, fmt.Errorf("record id %q is not a valid OSV id", h.ID)
	}
	if h.Modified.IsZero() {
		return store.OSVRecordRow{}, fmt.Errorf("record %s has no modified time", h.ID)
	}
	if len(h.Affected) > maxAffectedEntries {
		return store.OSVRecordRow{}, fmt.Errorf("record %s has %d affected entries, more than %d", h.ID, len(h.Affected), maxAffectedEntries)
	}
	names := map[string]bool{}
	for _, a := range h.Affected {
		eco, _, _ := strings.Cut(a.Package.Ecosystem, ":")
		if !strings.EqualFold(strings.TrimSpace(eco), ecosystem) {
			continue
		}
		if n := NormalizeName(ecosystem, a.Package.Name); n != "" && len(n) <= maxNameBytes {
			names[n] = true
			if len(names) > maxPackageLinks {
				return store.OSVRecordRow{}, fmt.Errorf("record %s links more than %d packages in %s", h.ID, maxPackageLinks, ecosystem)
			}
		}
	}
	row := store.OSVRecordRow{ID: h.ID, Modified: h.Modified.UTC(), Raw: raw}
	if h.Withdrawn != nil {
		w := h.Withdrawn.UTC()
		row.Withdrawn = &w
	}
	sum := sha256.Sum256(raw)
	row.SHA256 = hex.EncodeToString(sum[:])
	for n := range names {
		row.Names = append(row.Names, n)
	}
	sort.Strings(row.Names)
	return row, nil
}

// eachArchiveRecord calls fn with the name and contents of every record in an
// OSV export archive, which holds one <id>.json per record. Entries that are
// not records, or too large to be one, are skipped and counted; a damaged
// entry fails the whole read.
// zipEntryCount reads the entry count from the ZIP end-of-central-directory
// record (total entries, uint16 at offset 10) without allocating the central
// directory. ok is false for ZIP64 archives, where the count is checked after
// zip.NewReader instead. A count above maxArchiveEntries is rejected here,
// before any per-entry slice is allocated.
func zipEntryCountPrecheck(r io.ReaderAt, size int64) error {
	const eocdFixed = 22
	const maxComment = 65535
	tail := size
	if tail > eocdFixed+maxComment {
		tail = eocdFixed + maxComment
	}
	if tail < eocdFixed {
		return nil // let zip.NewReader report the malformed archive
	}
	buf := make([]byte, tail)
	if _, err := r.ReadAt(buf, size-tail); err != nil && err != io.EOF {
		return fmt.Errorf("read archive tail: %w", err)
	}
	// EOCD signature PK\x05\x06, searched from the end so a comment that
	// itself contains the signature cannot shadow the real record when the
	// comment length is honoured below.
	for i := len(buf) - eocdFixed; i >= 0; i-- {
		if buf[i] == 'P' && buf[i+1] == 'K' && buf[i+2] == 5 && buf[i+3] == 6 {
			commentLen := int(buf[i+20]) | int(buf[i+21])<<8
			if i+eocdFixed+commentLen != len(buf) {
				continue
			}
			count := int(buf[i+10]) | int(buf[i+11])<<8
			if count == 0xffff {
				return nil // ZIP64: checked after zip.NewReader
			}
			if count > maxArchiveEntries {
				return fmt.Errorf("archive central directory claims %d entries, more than %d", count, maxArchiveEntries)
			}
			return nil
		}
	}
	return nil // no EOCD found; zip.NewReader reports it
}

func eachArchiveRecord(r io.ReaderAt, size int64, fn func(name string, raw []byte) error) (skipped int, err error) {
	if err := zipEntryCountPrecheck(r, size); err != nil {
		return 0, err
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return 0, fmt.Errorf("open archive: %w", err)
	}
	if len(zr.File) > maxArchiveEntries {
		return 0, fmt.Errorf("archive has %d entries, more than %d", len(zr.File), maxArchiveEntries)
	}
	var total uint64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if strings.ContainsAny(f.Name, `/\`) || !strings.HasSuffix(f.Name, ".json") || f.UncompressedSize64 > maxRecordBytes {
			skipped++
			continue
		}
		if total += f.UncompressedSize64; total > maxArchiveBytes {
			return skipped, fmt.Errorf("archive expands beyond %d bytes", int64(maxArchiveBytes))
		}
		raw, err := readArchiveEntry(f)
		if err != nil {
			return skipped, fmt.Errorf("read %s: %w", f.Name, err)
		}
		if err := fn(f.Name, raw); err != nil {
			return skipped, err
		}
	}
	return skipped, nil
}

// readArchiveEntry reads one entry to its end, which is where archive/zip
// checks its size and CRC-32.
func readArchiveEntry(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, maxRecordBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRecordBytes {
		return nil, fmt.Errorf("entry is larger than %d bytes", maxRecordBytes)
	}
	return data, nil
}

type modifiedEntry struct {
	Modified time.Time
	ID       string
}

// readModifiedSince reads an ecosystem's modified_id.csv, which lists every
// record as "<RFC 3339 modified time>,<id>" newest first, and returns the
// entries modified at or after cursor. It stops at the first entry before
// the cursor, so an incremental sync reads only the head of the file. More
// than limit entries returns errTooManyChanges; limit 0 means no limit.
func readModifiedSince(r io.Reader, cursor time.Time, limit int) ([]modifiedEntry, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 4096)
	var out []modifiedEntry
	var prev time.Time
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		stamp, id, ok := strings.Cut(text, ",")
		if !ok || !recordIDPattern.MatchString(id) {
			return nil, fmt.Errorf("modified_id.csv line %d: want <modified>,<id>", line)
		}
		modified, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			return nil, fmt.Errorf("modified_id.csv line %d: %w", line, err)
		}
		if !prev.IsZero() && modified.After(prev) {
			return nil, fmt.Errorf("modified_id.csv line %d: entries are not sorted newest first", line)
		}
		prev = modified
		// Entries at exactly the cursor replay (>=): the previous sync may
		// have stopped at this boundary, and replay dedupes by record hash.
		if modified.Before(cursor) {
			return out, nil
		}
		if limit > 0 && len(out) == limit {
			return nil, errTooManyChanges
		}
		out = append(out, modifiedEntry{Modified: modified.UTC(), ID: id})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read modified_id.csv: %w", err)
	}
	return out, nil
}
