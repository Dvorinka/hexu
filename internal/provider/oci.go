package provider

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/notifications"
)

var ociManifestAccept = strings.Join([]string{
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.oci.image.index.v1+json",
}, ", ")

// OCIClient is a minimal OCI Distribution v2 client: /v2/ ping with Bearer
// token exchange (Docker Hub, GHCR, Harbor, Quay, custom registries) or Basic
// auth, plus tag -> immutable digest resolution. Image bytes are never
// fetched here; scan workers pull by digest through their own boundary.
type OCIClient struct {
	base               string
	username           string
	secret             string
	insecureSkipVerify bool
	allowPrivate       bool
	http               *http.Client
	cachedToken        string
}

// NewOCIClient builds an SSRF-checked registry client. registryURL may omit
// the scheme (https assumed) and may be http only for private/local hosts.
func NewOCIClient(registryURL, username, secret string, insecureSkipVerify bool) (*OCIClient, error) {
	raw := strings.TrimSpace(registryURL)
	if raw == "" {
		return nil, fmt.Errorf("registry_url is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, allowPrivate, err := notifications.ValidateWebhookURL(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid registry_url: %w", err)
	}
	if u.RawQuery != "" {
		return nil, fmt.Errorf("registry_url must not contain query parameters")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	httpClient := sharedProviderHTTPClient(20*time.Second, allowPrivate)
	if insecureSkipVerify {
		cloned := *httpClient
		cloned.Transport = insecureTransport(httpClient.Transport)
		httpClient = &cloned
	}
	return &OCIClient{
		base: strings.TrimRight(u.String(), "/"), username: strings.TrimSpace(username),
		secret: secret, insecureSkipVerify: insecureSkipVerify, allowPrivate: allowPrivate, http: httpClient,
	}, nil
}

func insecureTransport(base http.RoundTripper) http.RoundTripper {
	if tr, ok := base.(*http.Transport); ok {
		clone := tr.Clone()
		if clone.TLSClientConfig == nil {
			clone.TLSClientConfig = &tls.Config{}
		}
		clone.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec // operator-opted-in per connection
		return clone
	}
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec
}

// BaseURL returns the normalized registry base URL.
func (c *OCIClient) BaseURL() string { return c.base }

type bearerChallenge struct {
	Realm   string
	Service string
	Scope   string
}

func parseBearerChallenge(header string) (bearerChallenge, bool) {
	var out bearerChallenge
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(header)), "bearer") {
		return out, false
	}
	rest := strings.TrimSpace(header[len("Bearer"):])
	for _, pair := range strings.Split(rest, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch strings.ToLower(k) {
		case "realm":
			out.Realm = v
		case "service":
			out.Service = v
		case "scope":
			out.Scope = v
		}
	}
	return out, out.Realm != ""
}

func (c *OCIClient) fetchToken(ctx context.Context, ch bearerChallenge) (string, error) {
	realm, err := url.Parse(ch.Realm)
	if err != nil || realm.Host == "" {
		return "", fmt.Errorf("registry returned an invalid bearer realm")
	}
	q := realm.Query()
	if ch.Service != "" {
		q.Set("service", ch.Service)
	}
	if ch.Scope != "" {
		q.Set("scope", ch.Scope)
	}
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	if c.username != "" || c.secret != "" {
		req.SetBasicAuth(c.username, c.secret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("registry token exchange failed: %d %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", fmt.Errorf("decode registry token response: %w", err)
	}
	token := out.Token
	if token == "" {
		token = out.AccessToken
	}
	if token == "" {
		return "", fmt.Errorf("registry token response was empty")
	}
	return token, nil
}

// doToken performs req, exchanging a bearer token on a 401 challenge once.
func (c *OCIClient) doToken(ctx context.Context, build func(token string) (*http.Request, error)) (*http.Response, []byte, error) {
	req, err := build("")
	if err != nil {
		return nil, nil, err
	}
	if c.cachedToken == "" && c.username != "" {
		req.SetBasicAuth(c.username, c.secret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	_ = resp.Body.Close()
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, body, nil
	}
	ch, ok := parseBearerChallenge(resp.Header.Get("WWW-Authenticate"))
	if !ok {
		if c.username != "" && c.cachedToken == "" {
			return resp, body, nil // basic auth already attempted
		}
		return resp, body, nil
	}
	token, err := c.fetchToken(ctx, ch)
	if err != nil {
		return resp, body, err
	}
	c.cachedToken = token
	req2, err := build(token)
	if err != nil {
		return nil, nil, err
	}
	resp2, err := c.http.Do(req2)
	if err != nil {
		return nil, nil, err
	}
	body2, err := io.ReadAll(io.LimitReader(resp2.Body, 16<<20))
	_ = resp2.Body.Close()
	if err != nil {
		return nil, nil, err
	}
	return resp2, body2, nil
}

// Verify checks registry connectivity and credentials via GET /v2/.
func (c *OCIClient) Verify(ctx context.Context) error {
	resp, body, err := c.doToken(ctx, func(token string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/v2/", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return req, nil
	})
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("registry /v2/ check failed: %d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// Ping is Verify under the distribution-spec name.
func (c *OCIClient) Ping(ctx context.Context) error { return c.Verify(ctx) }

// ResolveDigest resolves repository:tag to an immutable sha256: digest using
// the Docker-Content-Digest header, falling back to hashing the manifest.
func (c *OCIClient) ResolveDigest(ctx context.Context, repository, tag string) (string, error) {
	repository = strings.Trim(strings.TrimSpace(repository), "/")
	tag = strings.TrimSpace(tag)
	if repository == "" || strings.Contains(repository, "..") {
		return "", fmt.Errorf("repository is required")
	}
	if tag == "" {
		tag = "latest"
	}
	if strings.HasPrefix(tag, "sha256:") {
		return tag, nil
	}
	manifestURL := c.base + "/v2/" + repository + "/manifests/" + url.PathEscape(tag)
	resp, body, err := c.doToken(ctx, func(token string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", ociManifestAccept)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return req, nil
	})
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("registry manifest %s:%s: %d %s", repository, tag, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if digest := strings.TrimSpace(resp.Header.Get("Docker-Content-Digest")); digest != "" {
		return digest, nil
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
