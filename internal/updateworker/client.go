package updateworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/telemetry"
	"github.com/dvorinka/hexu/internal/updatecontract"
)

// Client talks to HEXU's worker-token API without any database or GitHub App access.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// NewClient constructs a bounded HTTP client authenticated with a worker token.
func NewClient(server, token string) *Client {
	return &Client{
		base:  strings.TrimRight(server, "/"),
		token: token,
		http:  &http.Client{Timeout: 30 * time.Second},
	}
}

// StatusError captures non-expected control-plane HTTP responses.
type StatusError struct {
	Code   int
	Detail string
}

func (e StatusError) Error() string {
	return fmt.Sprintf("api status %d: %s", e.Code, e.Detail)
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, headers map[string]string, expected int, out any) error {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	telemetry.InjectHTTPHeaders(ctx, req.Header)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s", redactSecrets(err.Error(), c.token))
	}
	defer func() { _ = res.Body.Close() }()

	data, readErr := io.ReadAll(io.LimitReader(res.Body, 8*1024*1024))
	if readErr != nil {
		return readErr
	}
	if res.StatusCode != expected {
		detail := redactSecrets(string(bytes.TrimSpace(data)), c.token)
		return StatusError{Code: res.StatusCode, Detail: detail}
	}
	if out != nil && len(data) != 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Claim leases the next queued update run, or returns nil when no work is queued.
func (c *Client) Claim(ctx context.Context) (*updatecontract.WorkEnvelope, error) {
	var response struct {
		Work *updatecontract.WorkEnvelope `json:"work"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/update-worker/claim", nil, nil, http.StatusOK, &response); err != nil {
		return nil, err
	}
	return response.Work, nil
}

// HeartbeatResponse mirrors the control plane's lease renewal and cancellation payload.
type HeartbeatResponse struct {
	UpdateRunID        uuid.UUID `json:"update_run_id"`
	LeaseID            uuid.UUID `json:"lease_id"`
	LeaseExpiresAt     time.Time `json:"lease_expires_at"`
	Cancel             bool      `json:"cancel"`
	CancellationReason string    `json:"cancellation_reason"`
}

// Heartbeat renews the active worker lease and reports operator cancellation.
func (c *Client) Heartbeat(ctx context.Context, runID uuid.UUID) (HeartbeatResponse, error) {
	var response HeartbeatResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/update-worker/runs/"+runID.String()+"/heartbeat", nil, nil, http.StatusOK, &response)
	return response, err
}

// Materialize downloads and SHA-256-verifies the immutable manifest tar stream.
func (c *Client) Materialize(ctx context.Context, runID uuid.UUID, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/update-worker/runs/"+runID.String()+"/materialize", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	telemetry.InjectHTTPHeaders(ctx, req.Header)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s", redactSecrets(err.Error(), c.token))
	}
	defer func() { _ = res.Body.Close() }()

	data, readErr := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if readErr != nil {
		return nil, readErr
	}
	if res.StatusCode != http.StatusOK {
		return nil, StatusError{
			Code:   res.StatusCode,
			Detail: redactSecrets(string(bytes.TrimSpace(data)), c.token),
		}
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("materialization exceeds leased disk byte limit")
	}
	want := strings.TrimSpace(res.Header.Get("X-Hexu-Materialization-SHA256"))
	if want != "" {
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != want {
			return nil, fmt.Errorf("materialization digest mismatch: got %s, want %s", got, want)
		}
	}
	return data, nil
}

// BrokeredCredential holds an ephemeral single-repository installation token for apply.
type BrokeredCredential struct {
	Token       string            `json:"token"`
	Provider    string            `json:"provider"`
	Repository  string            `json:"repository"`
	Permissions map[string]string `json:"permissions"`
	ExpiresAt   time.Time         `json:"expires_at"`
}

// IssueCredential requests an ephemeral apply-only scoped token for the leased run.
func (c *Client) IssueCredential(ctx context.Context, runID uuid.UUID) (BrokeredCredential, error) {
	var cred BrokeredCredential
	if err := c.do(ctx, http.MethodPost, "/api/v1/update-worker/runs/"+runID.String()+"/credentials", nil, nil, http.StatusCreated, &cred); err != nil {
		return BrokeredCredential{}, err
	}
	if strings.TrimSpace(cred.Token) == "" || strings.TrimSpace(cred.Repository) == "" {
		return BrokeredCredential{}, fmt.Errorf("broker response omitted token or repository")
	}
	return cred, nil
}

// RevokeCredential asks the control plane to immediately revoke the active run's token.
func (c *Client) RevokeCredential(ctx context.Context, runID uuid.UUID) error {
	var response struct {
		Revoked bool `json:"revoked"`
	}
	return c.do(ctx, http.MethodPost, "/api/v1/update-worker/runs/"+runID.String()+"/credentials/revoke", nil, nil, http.StatusOK, &response)
}

// Complete posts the final plan, PR, failure, or cancellation result envelope.
func (c *Client) Complete(ctx context.Context, result updatecontract.ResultEnvelope) error {
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	var response struct {
		OK bool `json:"ok"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/update-worker/runs/"+result.UpdateRunID.String()+"/result", body, map[string]string{"Content-Type": "application/json"}, http.StatusOK, &response); err != nil {
		return err
	}
	if !response.OK {
		return fmt.Errorf("update result was not accepted")
	}
	return nil
}

func redactSecrets(text string, secrets ...string) string {
	out := text
	for _, secret := range secrets {
		trimmed := strings.TrimSpace(secret)
		if trimmed != "" {
			out = strings.ReplaceAll(out, trimmed, "[REDACTED]")
		}
	}
	return out
}
