package intel

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// EPSSParser normalizes the EPSS gzip CSV row by row. Malformed identity or
// probability values fail the stream rather than silently corrupting
// exploit-likelihood evidence.
type EPSSParser struct {
	reader     *csv.Reader
	maxRows    int
	seen       map[string]bool
	seenHeader bool
	revision   strings.Builder
	count      int
}

func NewEPSSParser(r io.Reader, maxRows int) (*EPSSParser, error) {
	if maxRows <= 0 {
		maxRows = 1000000
	}
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("open EPSS gzip: %w", err)
	}
	reader := csv.NewReader(zr)
	reader.FieldsPerRecord = -1
	return &EPSSParser{reader: reader, maxRows: maxRows, seen: map[string]bool{}}, nil
}

func (p *EPSSParser) Revision() string { return strings.TrimSuffix(p.revision.String(), ";") }

// Next returns the next normalized EPSS row, or ok=false at end of stream.
func (p *EPSSParser) Next() (Item, bool, error) {
	for {
		record, err := p.reader.Read()
		if err == io.EOF {
			if !p.seenHeader || p.count == 0 {
				return Item{}, false, fmt.Errorf("EPSS feed has no scored rows")
			}
			return Item{}, false, nil
		}
		if err != nil {
			return Item{}, false, fmt.Errorf("read EPSS csv: %w", err)
		}
		if len(record) == 0 {
			continue
		}
		if strings.HasPrefix(record[0], "#") {
			p.revision.WriteString(strings.TrimPrefix(strings.Join(record, ","), "#") + ";")
			continue
		}
		if !p.seenHeader {
			if len(record) != 3 || record[0] != "cve" || record[1] != "epss" || record[2] != "percentile" {
				return Item{}, false, fmt.Errorf("EPSS header is %q, want cve,epss,percentile", strings.Join(record, ","))
			}
			p.seenHeader = true
			continue
		}
		if len(record) != 3 || len(strings.Join(record, "")) > 128 || !validCVE(record[0]) {
			return Item{}, false, fmt.Errorf("EPSS row %d has invalid shape or CVE", p.count+1)
		}
		if p.seen[record[0]] {
			return Item{}, false, fmt.Errorf("EPSS row %s is duplicated", record[0])
		}
		score, err := probability(record[1])
		if err != nil {
			return Item{}, false, fmt.Errorf("EPSS score for %s: %w", record[0], err)
		}
		percentile, err := probability(record[2])
		if err != nil {
			return Item{}, false, fmt.Errorf("EPSS percentile for %s: %w", record[0], err)
		}
		p.seen[record[0]] = true
		raw, sum, err := digestJSON(map[string]string{"cve": record[0], "epss": record[1], "percentile": record[2]})
		if err != nil {
			return Item{}, false, err
		}
		p.count++
		if p.count > p.maxRows {
			return Item{}, false, fmt.Errorf("EPSS row count exceeds bound %d", p.maxRows)
		}
		return Item{
			ExternalID: record[0], EPSSScore: &score, EPSSPercentile: &percentile,
			EvidenceURL: "https://www.first.org/epss/", ReferenceURLs: []string{},
			Raw: raw, RawSHA256: sum,
		}, true, nil
	}
}

func validateIntelURL(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Hostname() == "" || parsed.User != nil {
		return nil, fmt.Errorf("intelligence URL must be valid HTTP(S) without embedded credentials")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, fmt.Errorf("intelligence URL must use HTTP(S)")
	}
	if isBlockedIntelHost(parsed.Hostname()) {
		return nil, fmt.Errorf("intelligence URL host is blocked")
	}
	return parsed, nil
}

// SpoolFile is a bounded on-disk copy of one upstream feed. The caller owns
// cleanup and must call Remove. Spooling lets a 200+ MiB ZIP archive be
// parsed entry by entry without ever holding it plus its parsed copy in RAM.
type SpoolFile struct {
	Path         string
	Size         int64
	SHA256       string
	ETag         string
	LastModified string
}

func (s *SpoolFile) Remove() error {
	if s == nil || s.Path == "" {
		return nil
	}
	return os.Remove(s.Path)
}

// FetchToSpool streams one bounded feed to a temporary file while computing
// its SHA-256 and capturing ETag/Last-Modified. A 304 response to an
// If-None-Match header supplied in headers reports notModified=true with a
// nil spool. maxBytes <= 0 defaults to 96 MiB.
func FetchToSpool(ctx context.Context, rawURL string, maxBytes int64, headers map[string]string) (*SpoolFile, bool, error) {
	if maxBytes <= 0 {
		maxBytes = 96 << 20
	}
	parsed, err := validateIntelURL(rawURL)
	if err != nil {
		return nil, false, err
	}
	client := &http.Client{
		Timeout:       90 * time.Second,
		CheckRedirect: validateIntelRedirect(parsed),
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "HEXU/0.1 vulnerability-intelligence-sync")
	for k, v := range headers {
		if strings.TrimSpace(k) != "" && v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified {
		return nil, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("upstream returned %s", resp.Status)
	}
	tmp, err := os.CreateTemp(os.TempDir(), "hexu-intel-*")
	if err != nil {
		return nil, false, fmt.Errorf("create intelligence spool: %w", err)
	}
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		cleanup()
		return nil, false, err
	}
	if written > maxBytes {
		cleanup()
		return nil, false, fmt.Errorf("upstream feed exceeds %d bytes", maxBytes)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return nil, false, err
	}
	return &SpoolFile{
		Path:         tmp.Name(),
		Size:         written,
		SHA256:       hex.EncodeToString(hash.Sum(nil)),
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
	}, false, nil
}
