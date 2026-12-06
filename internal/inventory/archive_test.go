package inventory

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"strings"
	"testing"
)

type rawTarItem struct {
	name     string
	typeflag byte
	body     string
	linkname string
}

func buildTestArchive(t *testing.T, gzipped bool, items []rawTarItem) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for _, it := range items {
		tf := it.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     it.name,
			Typeflag: tf,
			Mode:     0o644,
			Linkname: it.linkname,
		}
		if tf == tar.TypeReg {
			hdr.Size = int64(len(it.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write header %s: %v", it.name, err)
		}
		if hdr.Size > 0 {
			if _, err := tw.Write([]byte(it.body)); err != nil {
				t.Fatalf("write body %s: %v", it.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if !gzipped {
		return tarBuf.Bytes()
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(tarBuf.Bytes()); err != nil {
		t.Fatalf("write gzip: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return gzBuf.Bytes()
}

func readCanonicalEntries(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	out := make(map[string]string)
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read canonical entry: %v", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			t.Fatalf("non-regular typeflag %q in sanitized output for %s", hdr.Typeflag, hdr.Name)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read entry body %s: %v", hdr.Name, err)
		}
		out[hdr.Name] = string(data)
	}
	return out
}

func TestSanitizeRepositoryArchiveDeterministicAndStripsUnsafeEntries(t *testing.T) {
	itemsA := []rawTarItem{
		{name: "org-repo-deadbeef/", typeflag: tar.TypeDir},
		{name: "org-repo-deadbeef/.git/HEAD", body: "ref: refs/heads/main\n"},
		{name: "org-repo-deadbeef/docs/latest", typeflag: tar.TypeSymlink, linkname: "../README.md"},
		{name: "org-repo-deadbeef/dev/null", typeflag: tar.TypeChar},
		{name: "org-repo-deadbeef/src/app.env", body: "TOKEN=example\n"},
		{name: "org-repo-deadbeef/README.md", body: "# repo\n"},
	}
	itemsB := []rawTarItem{
		{name: "org-repo-deadbeef/README.md", body: "# repo\n"},
		{name: "org-repo-deadbeef/src/app.env", body: "TOKEN=example\n"},
	}

	gzA := buildTestArchive(t, true, itemsA)
	rawB := buildTestArchive(t, false, itemsB)

	outA, sumA, err := SanitizeRepositoryArchive(bytes.NewReader(gzA), true, DefaultArchiveLimits())
	if err != nil {
		t.Fatalf("SanitizeRepositoryArchive gzA: %v", err)
	}
	outB, sumB, err := SanitizeRepositoryArchive(bytes.NewReader(rawB), true, DefaultArchiveLimits())
	if err != nil {
		t.Fatalf("SanitizeRepositoryArchive rawB: %v", err)
	}
	if sumA.FileCount != 2 || sumA.SkippedSpecial != 2 || sumA.SkippedMetadata != 1 {
		t.Fatalf("unexpected summary A: %+v", sumA)
	}
	if sumA.SHA256 == "" || sumA.SHA256 != sumB.SHA256 || !bytes.Equal(outA, outB) {
		t.Fatalf("sanitized archive output is not deterministic: %s vs %s", sumA.SHA256, sumB.SHA256)
	}
	entries := readCanonicalEntries(t, outA)
	if entries["README.md"] != "# repo\n" || entries["src/app.env"] != "TOKEN=example\n" {
		t.Fatalf("unexpected sanitized entries: %+v", entries)
	}
}

func TestSanitizeRepositoryArchiveRejectsUnsafeEmptyAndOversized(t *testing.T) {
	for _, tc := range []struct {
		name     string
		stripTop bool
		gzipped  bool
		limits   ArchiveLimits
		items    []rawTarItem
		wantErr  error
	}{
		{
			name:    "traversal path",
			items:   []rawTarItem{{name: "../etc/passwd", body: "x"}},
			wantErr: ErrInvalidArchive,
		},
		{
			name:    "absolute path",
			items:   []rawTarItem{{name: "/etc/passwd", body: "x"}},
			wantErr: ErrInvalidArchive,
		},
		{
			name:    "backslash path",
			items:   []rawTarItem{{name: `src\evil.txt`, body: "x"}},
			wantErr: ErrInvalidArchive,
		},
		{
			name:    "duplicate normalized path",
			items:   []rawTarItem{{name: "./a.txt", body: "1"}, {name: "a.txt", body: "2"}},
			wantErr: ErrInvalidArchive,
		},
		{
			name:    "empty after stripping metadata and symlinks",
			items:   []rawTarItem{{name: ".git/HEAD", body: "ref"}, {name: "link", typeflag: tar.TypeSymlink, linkname: "x"}},
			wantErr: ErrArchiveEmpty,
		},
		{
			name:    "file count exceeded",
			limits:  ArchiveLimits{MaxFiles: 1},
			items:   []rawTarItem{{name: "a.txt", body: "1"}, {name: "b.txt", body: "2"}},
			wantErr: ErrArchiveTooLarge,
		},
		{
			name:    "per-file limit exceeded",
			limits:  ArchiveLimits{MaxFileBytes: 4},
			items:   []rawTarItem{{name: "big.txt", body: "12345"}},
			wantErr: ErrArchiveTooLarge,
		},
		{
			name:    "zip-bomb expanded limit exceeded",
			gzipped: true,
			limits:  ArchiveLimits{MaxCompressedBytes: 64 << 10, MaxExpandedBytes: 1024, MaxTotalBytes: 64 << 20, MaxFileBytes: 64 << 20, MaxFiles: 100},
			items:   []rawTarItem{{name: "bomb.txt", body: strings.Repeat("Z", 8192)}},
			wantErr: ErrArchiveTooLarge,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildTestArchive(t, tc.gzipped, tc.items)
			_, _, err := SanitizeRepositoryArchive(bytes.NewReader(raw), tc.stripTop, tc.limits)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: got err=%v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}
}
