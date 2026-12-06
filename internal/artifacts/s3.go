package artifacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/scancontract"
)

const (
	defaultS3Region         = "us-east-1"
	defaultS3Timeout        = 30 * time.Second
	minS3Timeout            = 2 * time.Second
	maxS3Timeout            = 5 * time.Minute
	inMemorySpoolLimitBytes = 8 << 20
)

var (
	s3BucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	s3RegionPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	s3PrefixPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,127}$`)
)

// S3Config configures the S3-compatible object-store artifact backend.
type S3Config struct {
	Endpoint          string
	Bucket            string
	Region            string
	AccessKeyID       string
	SecretAccessKey   string
	SessionToken      string
	KeyPrefix         string
	PathStyle         bool
	AllowInsecureHTTP bool
	RequestTimeout    time.Duration
	HTTPClient        *http.Client
	Now               func() time.Time
}

type s3Backend struct {
	endpoint  *url.URL
	bucket    string
	region    string
	creds     s3Credentials
	keyPrefix string
	pathStyle bool
	timeout   time.Duration
	http      *http.Client
	now       func() time.Time
}

func newS3Backend(cfg S3Config) (*s3Backend, error) {
	rawEndpoint := strings.TrimSpace(cfg.Endpoint)
	if rawEndpoint == "" || strings.ContainsAny(rawEndpoint, "\x00\r\n") {
		return nil, fmt.Errorf("object-store S3 endpoint is required")
	}
	parsed, err := url.Parse(rawEndpoint)
	if err != nil {
		return nil, fmt.Errorf("parse object-store S3 endpoint: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("object-store S3 endpoint scheme must be http or https")
	}
	if scheme == "http" && !cfg.AllowInsecureHTTP {
		return nil, fmt.Errorf("object-store S3 endpoint must use https unless insecure HTTP is explicitly allowed")
	}
	if strings.TrimSpace(parsed.Host) == "" || parsed.Hostname() == "" {
		return nil, fmt.Errorf("object-store S3 endpoint must include a host")
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("object-store S3 endpoint must not contain userinfo")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("object-store S3 endpoint must not include query or fragment")
	}
	parsed.Scheme = scheme
	parsed.Path = strings.TrimRight(parsed.Path, "/")

	bucket := strings.TrimSpace(cfg.Bucket)
	if !s3BucketPattern.MatchString(bucket) || strings.Contains(bucket, "..") || strings.Contains(bucket, ".-") || strings.Contains(bucket, "-.") {
		return nil, fmt.Errorf("object-store S3 bucket %q is invalid", cfg.Bucket)
	}

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = defaultS3Region
	}
	if !s3RegionPattern.MatchString(region) {
		return nil, fmt.Errorf("object-store S3 region %q is invalid", cfg.Region)
	}

	accessKey := strings.TrimSpace(cfg.AccessKeyID)
	secretKey := strings.TrimSpace(cfg.SecretAccessKey)
	sessionToken := strings.TrimSpace(cfg.SessionToken)
	if accessKey == "" || strings.ContainsAny(accessKey, "\x00\r\n") {
		return nil, fmt.Errorf("object-store S3 access key id is required")
	}
	if secretKey == "" || strings.ContainsAny(secretKey, "\x00\r\n") {
		return nil, fmt.Errorf("object-store S3 secret access key is required")
	}
	if strings.ContainsAny(sessionToken, "\x00\r\n") {
		return nil, fmt.Errorf("object-store S3 session token is invalid")
	}

	prefix := strings.TrimSpace(cfg.KeyPrefix)
	if prefix != "" {
		if strings.HasPrefix(prefix, "/") || strings.HasSuffix(prefix, "/") || strings.ContainsAny(prefix, "\\\x00") || !s3PrefixPattern.MatchString(prefix) {
			return nil, fmt.Errorf("object-store S3 key prefix %q is invalid", cfg.KeyPrefix)
		}
		for _, seg := range strings.Split(prefix, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return nil, fmt.Errorf("object-store S3 key prefix %q contains invalid segments", cfg.KeyPrefix)
			}
		}
	}

	timeout := cfg.RequestTimeout
	if timeout == 0 {
		timeout = defaultS3Timeout
	}
	if timeout < minS3Timeout || timeout > maxS3Timeout {
		return nil, fmt.Errorf("object-store S3 request timeout must be between %s and %s", minS3Timeout, maxS3Timeout)
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		copied := *client
		if copied.CheckRedirect == nil {
			copied.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		client = &copied
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &s3Backend{
		endpoint: parsed,
		bucket:   bucket,
		region:   region,
		creds: s3Credentials{
			AccessKeyID:     accessKey,
			SecretAccessKey: secretKey,
			SessionToken:    sessionToken,
		},
		keyPrefix: prefix,
		pathStyle: cfg.PathStyle,
		timeout:   timeout,
		http:      client,
		now:       nowFn,
	}, nil
}

func (b *s3Backend) sanitizedEndpoint() string {
	return b.endpoint.Scheme + "://" + b.endpoint.Host + b.endpoint.Path
}

func (b *s3Backend) objectURL(key string) *url.URL {
	fullKey := key
	if b.keyPrefix != "" {
		fullKey = b.keyPrefix + "/" + key
	}
	u := *b.endpoint
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	if b.pathStyle {
		u.Path = b.endpoint.Path + "/" + b.bucket + "/" + fullKey
	} else {
		u.Host = b.bucket + "." + b.endpoint.Host
		u.Path = b.endpoint.Path + "/" + fullKey
	}
	return &u
}

func (b *s3Backend) sanitizeMessage(msg string) string {
	for _, secret := range []string{b.creds.SecretAccessKey, b.creds.SessionToken, b.creds.AccessKeyID} {
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "[redacted]")
		}
	}
	return msg
}

func (b *s3Backend) close() error {
	if b.http != nil && b.http.Transport != nil {
		if closer, ok := b.http.Transport.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}
	return nil
}

type cancelReadCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelReadCloser) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

func (b *s3Backend) put(ctx context.Context, ref scancontract.ArtifactRef, r io.Reader) (string, int64, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}

	var (
		memBuf  bytes.Buffer
		tmpFile *os.File
		size    int64
		digest  string
	)
	defer func() {
		if tmpFile != nil {
			name := tmpFile.Name()
			_ = tmpFile.Close()
			_ = os.Remove(name)
		}
	}()

	hash := sha256.New()
	limited := io.LimitReader(r, ref.SizeBytes+1)
	if ref.SizeBytes <= inMemorySpoolLimitBytes {
		n, err := io.Copy(&memBuf, io.TeeReader(limited, hash))
		if err != nil {
			return "", 0, fmt.Errorf("spool artifact bytes: %w", err)
		}
		size = n
	} else {
		f, err := os.CreateTemp("", "hexu-s3-put-*")
		if err != nil {
			return "", 0, fmt.Errorf("create artifact spool file: %w", err)
		}
		tmpFile = f
		n, err := io.Copy(tmpFile, io.TeeReader(limited, hash))
		if err != nil {
			return "", 0, fmt.Errorf("spool artifact bytes: %w", err)
		}
		size = n
	}
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	digest = hex.EncodeToString(hash.Sum(nil))
	if size != ref.SizeBytes {
		return digest, size, fmt.Errorf("%w: size is %d, expected %d", ErrIntegrity, size, ref.SizeBytes)
	}
	if digest != ref.SHA256 {
		return digest, size, fmt.Errorf("%w: sha256 is %s, expected %s", ErrIntegrity, digest, ref.SHA256)
	}

	target := b.objectURL(ref.Key)

	headCtx, headCancel := context.WithTimeout(ctx, b.timeout)
	headReq, err := http.NewRequestWithContext(headCtx, http.MethodHead, target.String(), nil)
	if err != nil {
		headCancel()
		return "", 0, fmt.Errorf("construct S3 HEAD request: %w", err)
	}
	signS3Request(headReq, b.creds, b.region, emptyPayloadSHA256, b.now())
	headResp, err := b.http.Do(headReq)
	if err != nil {
		headCancel()
		return "", 0, fmt.Errorf("head object-store artifact %q: %s", ref.Key, b.sanitizeMessage(err.Error()))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(headResp.Body, 4096))
	_ = headResp.Body.Close()
	headCancel()

	switch headResp.StatusCode {
	case http.StatusOK:
		if verifyErr := b.verify(ctx, ref); verifyErr == nil {
			return digest, size, nil
		} else if errors.Is(verifyErr, ErrIntegrity) || errors.Is(verifyErr, ErrNotFound) {
			return digest, size, fmt.Errorf("%w: existing object for key %q differs", ErrConflict, ref.Key)
		} else {
			return digest, size, verifyErr
		}
	case http.StatusNotFound:
		// Object absent; proceed with conditional PUT.
	default:
		return "", 0, fmt.Errorf("head object-store artifact %q: unexpected status %d", ref.Key, headResp.StatusCode)
	}

	putCtx, putCancel := context.WithTimeout(ctx, b.timeout)
	defer putCancel()

	var body io.ReadCloser
	var getBody func() (io.ReadCloser, error)
	if size == 0 {
		body = http.NoBody
		getBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
	} else if tmpFile == nil {
		raw := memBuf.Bytes()
		body = io.NopCloser(bytes.NewReader(raw))
		getBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }
	} else {
		body = io.NopCloser(io.NewSectionReader(tmpFile, 0, size))
		getBody = func() (io.ReadCloser, error) { return io.NopCloser(io.NewSectionReader(tmpFile, 0, size)), nil }
	}

	putReq, err := http.NewRequestWithContext(putCtx, http.MethodPut, target.String(), body)
	if err != nil {
		return "", 0, fmt.Errorf("construct S3 PUT request: %w", err)
	}
	putReq.ContentLength = size
	putReq.GetBody = getBody
	putReq.Header.Set("Content-Type", ref.MediaType)
	putReq.Header.Set("If-None-Match", "*")
	putReq.Header.Set("X-Amz-Meta-Hexu-Sha256", digest)
	putReq.Header.Set("X-Amz-Meta-Hexu-Kind", string(ref.Kind))
	signS3Request(putReq, b.creds, b.region, digest, b.now())

	putResp, err := b.http.Do(putReq)
	if err != nil {
		return "", 0, fmt.Errorf("put object-store artifact %q: %s", ref.Key, b.sanitizeMessage(err.Error()))
	}
	errSnippet, _ := io.ReadAll(io.LimitReader(putResp.Body, 4096))
	_ = putResp.Body.Close()

	switch putResp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return digest, size, nil
	case http.StatusPreconditionFailed, http.StatusConflict:
		if verifyErr := b.verify(ctx, ref); verifyErr == nil {
			return digest, size, nil
		} else if errors.Is(verifyErr, ErrIntegrity) || errors.Is(verifyErr, ErrNotFound) {
			return digest, size, fmt.Errorf("%w: existing object for key %q differs", ErrConflict, ref.Key)
		} else {
			return digest, size, verifyErr
		}
	default:
		snippet := strings.TrimSpace(b.sanitizeMessage(string(errSnippet)))
		if len(snippet) > 256 {
			snippet = snippet[:256]
		}
		if snippet != "" {
			return "", 0, fmt.Errorf("put object-store artifact %q: unexpected status %d (%s)", ref.Key, putResp.StatusCode, snippet)
		}
		return "", 0, fmt.Errorf("put object-store artifact %q: unexpected status %d", ref.Key, putResp.StatusCode)
	}
}

func (b *s3Backend) open(ctx context.Context, ref scancontract.ArtifactRef) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, b.timeout)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, b.objectURL(ref.Key).String(), nil)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("construct S3 GET request: %w", err)
	}
	signS3Request(req, b.creds, b.region, emptyPayloadSHA256, b.now())

	resp, err := b.http.Do(req)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("get object-store artifact %q: %s", ref.Key, b.sanitizeMessage(err.Error()))
	}
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("%w: %s", ErrNotFound, ref.Key)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("get object-store artifact %q: unexpected status %d", ref.Key, resp.StatusCode)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != ref.SizeBytes {
		_ = resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("%w: size is %d, expected %d", ErrIntegrity, resp.ContentLength, ref.SizeBytes)
	}
	return &cancelReadCloser{ReadCloser: resp.Body, cancel: cancel}, nil
}

func (b *s3Backend) verify(ctx context.Context, ref scancontract.ArtifactRef) error {
	reader, err := b.open(ctx, ref)
	if err != nil {
		return err
	}
	defer func() { _ = reader.Close() }()

	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(reader, ref.SizeBytes+1))
	if err != nil {
		return fmt.Errorf("read object-store artifact bytes: %w", err)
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
