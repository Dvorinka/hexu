package agentworker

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

	"github.com/dvorinka/hexu/internal/agentcontract"
	"github.com/dvorinka/hexu/internal/telemetry"
)

// Client communicates with HEXU's /api/v1/agent-worker routes with zero DB access.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// NewClient constructs a bounded HTTP client authenticated with an agent worker token.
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
		return StatusError{Code: res.StatusCode, Detail: redactSecrets(string(bytes.TrimSpace(data)), c.token)}
	}
	if out != nil && len(data) != 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Claim leases the next queued propose or approved apply task matching capabilities.
func (c *Client) Claim(ctx context.Context) (*agentcontract.WorkEnvelope, error) {
	var response struct {
		Work *agentcontract.WorkEnvelope `json:"work"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/agent-worker/claim", nil, nil, http.StatusOK, &response); err != nil {
		return nil, err
	}
	return response.Work, nil
}

// HeartbeatResponse carries lease renewal and cooperative cancellation status.
type HeartbeatResponse struct {
	AgentRunID         uuid.UUID `json:"agent_run_id"`
	LeaseID            uuid.UUID `json:"lease_id"`
	LeaseExpiresAt     time.Time `json:"lease_expires_at"`
	Cancel             bool      `json:"cancel"`
	CancellationReason string    `json:"cancellation_reason"`
}

// Heartbeat extends the run lease and returns any control-plane cancellation notice.
func (c *Client) Heartbeat(ctx context.Context, runID uuid.UUID) (HeartbeatResponse, error) {
	var response HeartbeatResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/agent-worker/runs/"+runID.String()+"/heartbeat", nil, nil, http.StatusOK, &response)
	return response, err
}

// Materialize downloads and verifies the immutable repository snapshot tar stream.
func (c *Client) Materialize(ctx context.Context, runID uuid.UUID, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/agent-worker/runs/"+runID.String()+"/materialize", nil)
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
		return nil, StatusError{Code: res.StatusCode, Detail: redactSecrets(string(bytes.TrimSpace(data)), c.token)}
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("materialization exceeds leased disk byte limit")
	}
	if want := strings.TrimSpace(res.Header.Get("X-Hexu-Materialization-SHA256")); want != "" {
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != want {
			return nil, fmt.Errorf("materialization digest mismatch: got %s, want %s", got, want)
		}
	}
	return data, nil
}

// BrokeredCredential holds an ephemeral single-repository write token during apply.
type BrokeredCredential struct {
	Token       string            `json:"token"`
	Provider    string            `json:"provider"`
	Repository  string            `json:"repository"`
	Permissions map[string]string `json:"permissions"`
	ExpiresAt   time.Time         `json:"expires_at"`
}

// IssueCredential requests a task-scoped apply credential from the control plane.
func (c *Client) IssueCredential(ctx context.Context, runID uuid.UUID) (BrokeredCredential, error) {
	var cred BrokeredCredential
	if err := c.do(ctx, http.MethodPost, "/api/v1/agent-worker/runs/"+runID.String()+"/credentials", nil, nil, http.StatusCreated, &cred); err != nil {
		return BrokeredCredential{}, err
	}
	if strings.TrimSpace(cred.Token) == "" || strings.TrimSpace(cred.Repository) == "" {
		return BrokeredCredential{}, fmt.Errorf("broker response omitted token or repository")
	}
	return cred, nil
}

// RevokeCredential immediately revokes any active credential grant for the leased run.
func (c *Client) RevokeCredential(ctx context.Context, runID uuid.UUID) error {
	var response struct {
		Revoked bool `json:"revoked"`
	}
	return c.do(ctx, http.MethodPost, "/api/v1/agent-worker/runs/"+runID.String()+"/credentials/revoke", nil, nil, http.StatusOK, &response)
}

// Complete posts the terminal propose or apply result envelope to HEXU.
func (c *Client) Complete(ctx context.Context, result agentcontract.ResultEnvelope) error {
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	var response struct {
		OK bool `json:"ok"`
	}
	return c.do(ctx, http.MethodPost, "/api/v1/agent-worker/runs/"+result.AgentRunID.String()+"/result", body, map[string]string{"Content-Type": "application/json"}, http.StatusOK, &response)
}
