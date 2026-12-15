package osvmirror

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dvorinka/hexu/internal/intel"
)

const (
	userAgent = "HEXU/0.1 osv-mirror"
	// rangeChunk is the size of one range request. npm's archive, the largest
	// at about 213 MiB, takes some 30 requests.
	rangeChunk = 8 << 20
	// rangeKeep is how many chunks stay cached. archive/zip reads the central
	// directory at the end first and then the entries in order.
	rangeKeep = 3
)

// errNotFound reports a file the export does not have.
var errNotFound = errors.New("not found")

// errUpstreamRotated reports that the upstream archive changed while a
// range download was in flight. The caller retries the whole sync.
var errUpstreamRotated = errors.New("upstream archive changed during download; retry the sync")

// generationOf returns the object generation pinned from a response: its
// ETag, or the X-Goog-Generation header of a Google Cloud Storage object.
func generationOf(h http.Header) string {
	if v := strings.TrimSpace(h.Get("ETag")); v != "" {
		return v
	}
	return strings.TrimSpace(h.Get("X-Goog-Generation"))
}

// archiveFile is an archive opened for random access.
type archiveFile interface {
	io.ReaderAt
	io.Closer
}

// source reads files of an OSV export: archives by random access and the
// other files as streams.
type source interface {
	openArchive(ctx context.Context, path string) (archiveFile, int64, error)
	open(ctx context.Context, path string) (io.ReadCloser, error)
}

// newSource returns the source for base: an http(s) URL of an OSV export,
// such as the public bucket, or a file URL of a local copy.
func newSource(base string, client *http.Client) (source, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("OSV mirror URL must be an http(s) or file URL without credentials, query or fragment")
	}
	switch strings.ToLower(u.Scheme) {
	case "file":
		if (u.Host != "" && u.Host != "localhost") || !filepath.IsAbs(u.Path) {
			return nil, fmt.Errorf("OSV mirror file URL must name an absolute local directory")
		}
		return fileSource{root: filepath.Clean(u.Path)}, nil
	case "http", "https":
		if u.Hostname() == "" || intel.BlockedHost(u.Hostname()) {
			return nil, fmt.Errorf("OSV mirror URL host is missing or blocked")
		}
		if client == nil {
			client = &http.Client{Timeout: 2 * time.Minute, CheckRedirect: intel.RedirectPolicy(u)}
		}
		u.Path = strings.TrimRight(u.Path, "/")
		return &httpSource{base: u, client: client}, nil
	}
	return nil, fmt.Errorf("OSV mirror URL must use http, https or file")
}

// Describe returns base without anything but scheme, host and path, for
// status output.
func Describe(base string) string {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

type fileSource struct{ root string }

func (f fileSource) path(p string) string { return filepath.Join(f.root, filepath.FromSlash(p)) }

func (f fileSource) openArchive(_ context.Context, p string) (archiveFile, int64, error) {
	file, err := os.Open(f.path(p))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, errNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, 0, err
	}
	return file, info.Size(), nil
}

func (f fileSource) open(_ context.Context, p string) (io.ReadCloser, error) {
	file, err := os.Open(f.path(p))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNotFound
	}
	return file, err
}

type httpSource struct {
	base   *url.URL
	client *http.Client
}

// url escapes each path segment: OSV ecosystem directories can contain
// spaces ("GitHub Actions").
func (h *httpSource) url(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return h.base.String() + "/" + strings.Join(segs, "/")
}

func (h *httpSource) open(ctx context.Context, p string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.url(p), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp.Body, nil
	case http.StatusNotFound:
		_ = resp.Body.Close()
		return nil, errNotFound
	}
	_ = resp.Body.Close()
	return nil, fmt.Errorf("GET %s: upstream returned %s", p, resp.Status)
}

func (h *httpSource) openArchive(ctx context.Context, p string) (archiveFile, int64, error) {
	r := &rangeReader{ctx: ctx, client: h.client, url: h.url(p), name: p, chunk: rangeChunk, keep: rangeKeep, chunks: map[int64][]byte{}}
	_, size, err := r.get(0, 0)
	if err != nil {
		return nil, 0, err
	}
	if size <= 0 {
		return nil, 0, fmt.Errorf("GET %s: empty archive", p)
	}
	r.size = size
	return r, size, nil
}

// rangeReader is an io.ReaderAt over one remote file, read with HTTP range
// requests of chunk bytes and a small FIFO cache of chunks.
type rangeReader struct {
	ctx    context.Context
	client *http.Client
	url    string
	name   string
	size   int64
	chunk  int64
	keep   int

	mu       sync.Mutex
	chunks   map[int64][]byte
	order    []int64
	requests int
	// generation pins the object version captured on the first chunk; every
	// later chunk must carry the same generation (or none).
	generation string
}

// Close drops the cached chunks; each request has already closed its body.
func (r *rangeReader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.chunks, r.order = map[int64][]byte{}, nil
	return nil
}

func (r *rangeReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for n < len(p) && off+int64(n) < r.size {
		pos := off + int64(n)
		idx := pos / r.chunk
		data, err := r.chunkAt(idx)
		if err != nil {
			return n, err
		}
		n += copy(p[n:], data[pos-idx*r.chunk:])
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (r *rangeReader) chunkAt(idx int64) ([]byte, error) {
	if data, ok := r.chunks[idx]; ok {
		return data, nil
	}
	start := idx * r.chunk
	end := min(start+r.chunk, r.size) - 1
	data, _, err := r.get(start, end)
	if err != nil {
		return nil, err
	}
	if len(r.order) >= r.keep {
		delete(r.chunks, r.order[0])
		r.order = r.order[1:]
	}
	r.chunks[idx] = data
	r.order = append(r.order, idx)
	return data, nil
}

// get fetches bytes start..end and returns them with the file size from
// Content-Range, retrying network errors, 429 and 5xx twice.
func (r *rangeReader) get(start, end int64) ([]byte, int64, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(time.Duration(attempt) * 2 * time.Second)
			select {
			case <-r.ctx.Done():
				timer.Stop()
				return nil, 0, r.ctx.Err()
			case <-timer.C:
			}
		}
		data, size, retry, err := r.getOnce(start, end)
		if err == nil {
			return data, size, nil
		}
		if !retry || r.ctx.Err() != nil {
			return nil, 0, err
		}
		lastErr = err
	}
	return nil, 0, lastErr
}

func (r *rangeReader) getOnce(start, end int64) (data []byte, size int64, retry bool, err error) {
	req, err := http.NewRequestWithContext(r.ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return nil, 0, false, err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	req.Header.Set("User-Agent", userAgent)
	if r.generation != "" && strings.HasPrefix(r.generation, `"`) {
		// Strong validators can be sent back as a precondition; weak or
		// generation-number validators are compared on the response instead.
		req.Header.Set("If-Match", r.generation)
	}
	r.requests++
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, 0, true, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusPartialContent:
		if gen := generationOf(resp.Header); gen != "" {
			if r.generation == "" {
				r.generation = gen
			} else if gen != r.generation {
				return nil, 0, false, fmt.Errorf("GET %s: %w (generation %s, was %s)", r.name, errUpstreamRotated, gen, r.generation)
			}
		}
	case resp.StatusCode == http.StatusPreconditionFailed:
		return nil, 0, false, fmt.Errorf("GET %s: %w", r.name, errUpstreamRotated)
	case resp.StatusCode == http.StatusNotFound:
		return nil, 0, false, errNotFound
	case resp.StatusCode == http.StatusOK:
		return nil, 0, false, fmt.Errorf("GET %s: the server ignored the Range header; the OSV mirror URL must support HTTP range requests", r.name)
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, 0, true, fmt.Errorf("GET %s: upstream returned %s", r.name, resp.Status)
	default:
		return nil, 0, false, fmt.Errorf("GET %s: upstream returned %s", r.name, resp.Status)
	}
	var gotStart, gotEnd int64
	if _, err := fmt.Sscanf(resp.Header.Get("Content-Range"), "bytes %d-%d/%d", &gotStart, &gotEnd, &size); err != nil || gotStart != start || gotEnd != end || size <= end {
		return nil, 0, false, fmt.Errorf("GET %s: unexpected Content-Range %q for bytes %d-%d", r.name, resp.Header.Get("Content-Range"), start, end)
	}
	data = make([]byte, end-start+1)
	if _, err := io.ReadFull(resp.Body, data); err != nil {
		return nil, 0, true, fmt.Errorf("GET %s: %w", r.name, err)
	}
	return data, size, false, nil
}
