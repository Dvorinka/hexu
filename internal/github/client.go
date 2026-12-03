// Package github implements the narrow GitHub API surface TORQ needs.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is a token-authenticated GitHub API client.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// New constructs a client. Empty base uses github.com.
func New(base, token string) *Client {
	if base == "" {
		base = "https://api.github.com"
	}
	return &Client{base: strings.TrimRight(base, "/"), token: token, http: &http.Client{Timeout: 20 * time.Second}}
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("github %s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// ManifestConversion is the credential bundle returned by the manifest flow.
type ManifestConversion struct {
	ID            int64  `json:"id"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	PEM           string `json:"pem"`
	WebhookSecret string `json:"webhook_secret"`
	HTMLURL       string `json:"html_url"`
}

// ConvertManifestCode exchanges GitHub's one-time manifest code for app credentials.
func (c *Client) ConvertManifestCode(ctx context.Context, code string) (ManifestConversion, error) {
	var out ManifestConversion
	err := c.do(ctx, http.MethodPost, "/app-manifests/"+url.PathEscape(code)+"/conversions", map[string]any{}, &out)
	return out, err
}

// Repository is the repository subset TORQ stores.
type Repository struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	HTMLURL       string `json:"html_url"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
}

// ListInstallationRepositories lists every repository visible to an installation token.
func (c *Client) ListInstallationRepositories(ctx context.Context) ([]Repository, error) {
	out := []Repository{}
	for page := 1; page <= 20; page++ {
		var res struct {
			Repositories []Repository `json:"repositories"`
			TotalCount   int          `json:"total_count"`
		}
		path := fmt.Sprintf("/installation/repositories?per_page=100&page=%d", page)
		if err := c.do(ctx, http.MethodGet, path, nil, &res); err != nil {
			return nil, err
		}
		out = append(out, res.Repositories...)
		if len(out) >= res.TotalCount || len(res.Repositories) == 0 {
			return out, nil
		}
	}
	return out, fmt.Errorf("installation repository pagination exceeded 20 pages")
}
