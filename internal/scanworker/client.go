package scanworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/scancontract"
	"github.com/dvorinka/hexu/internal/telemetry"
)

// Client is the worker-token API client. It has no database access.
type Client struct {
	base  string
	token string
	http  *http.Client
}

func NewClient(server, token string) *Client {
	return &Client{base: server, token: token, http: &http.Client{Timeout: 20 * time.Second}}
}

type StatusError struct {
	Code   int
	Detail string
}

func (e StatusError) Error() string { return fmt.Sprintf("api status %d: %s", e.Code, e.Detail) }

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
		return err
	}
	defer func() { _ = res.Body.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(res.Body, 8*1024*1024))
	if readErr != nil {
		return readErr
	}
	if res.StatusCode != expected {
		return StatusError{Code: res.StatusCode, Detail: string(bytes.TrimSpace(data))}
	}
	if out != nil && len(data) != 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (c *Client) Claim(ctx context.Context) (*scancontract.WorkEnvelope, error) {
	var response struct {
		Work *scancontract.WorkEnvelope `json:"work"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/scan-worker/claim", nil, nil, http.StatusOK, &response); err != nil {
		return nil, err
	}
	return response.Work, nil
}

type Heartbeat struct {
	LeaseID            uuid.UUID `json:"lease_id"`
	LeaseExpiresAt     time.Time `json:"lease_expires_at"`
	Cancel             bool      `json:"cancel"`
	CancellationReason string    `json:"cancellation_reason"`
}

func (c *Client) Heartbeat(ctx context.Context, runID uuid.UUID) (Heartbeat, error) {
	var response Heartbeat
	err := c.do(ctx, http.MethodPost, "/api/v1/scan-worker/runs/"+runID.String()+"/heartbeat", nil, nil, http.StatusOK, &response)
	return response, err
}

// streamToTempFile streams body to a disk-backed temp file bounded by
// maxBytes, hashing on the fly, and verifies size/digest before returning
// the rewound file. Callers own the file and must remove it.
func streamToTempFile(body io.Reader, maxBytes int64, wantSHA string, wantSize int64) (*os.File, error) {
	file, err := os.CreateTemp("", "hexu-scan-input-*")
	if err != nil {
		return nil, err
	}
	cleanup := func(err error) (*os.File, error) {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, err
	}
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(body, maxBytes+1))
	if err != nil {
		return cleanup(err)
	}
	if written > maxBytes {
		return cleanup(fmt.Errorf("input artifact exceeds leased byte limit"))
	}
	if wantSize >= 0 && written != wantSize {
		return cleanup(fmt.Errorf("input artifact size %d does not match expected %d", written, wantSize))
	}
	if wantSHA != "" {
		if got := hex.EncodeToString(hash.Sum(nil)); got != wantSHA {
			return cleanup(fmt.Errorf("input artifact digest mismatch: got %s, want %s", got, wantSHA))
		}
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return cleanup(err)
	}
	return file, nil
}

func readStatusDetail(body io.Reader) string {
	data, _ := io.ReadAll(io.LimitReader(body, 8192))
	return string(bytes.TrimSpace(data))
}

// MaterializeToFile streams the materialization tar to a temp file and
// verifies its SHA-256 header digest before returning it.
func (c *Client) MaterializeToFile(ctx context.Context, runID uuid.UUID, maxBytes int64) (*os.File, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/scan-worker/runs/"+runID.String()+"/materialize", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	telemetry.InjectHTTPHeaders(ctx, req.Header)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, StatusError{Code: res.StatusCode, Detail: readStatusDetail(res.Body)}
	}
	return streamToTempFile(res.Body, maxBytes, res.Header.Get("X-Hexu-Materialization-SHA256"), -1)
}

func (c *Client) Materialize(ctx context.Context, runID uuid.UUID, maxBytes int64) ([]byte, error) {
	file, err := c.MaterializeToFile(ctx, runID, maxBytes)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}()
	return io.ReadAll(file)
}

// DownloadInputArtifactToFile streams one leased input artifact to a temp
// file, verifying size and SHA-256 against the reference before returning.
func (c *Client) DownloadInputArtifactToFile(ctx context.Context, runID uuid.UUID, ref scancontract.ArtifactRef, maxBytes int64) (*os.File, error) {
	if ref.SizeBytes < 0 || ref.SizeBytes > maxBytes {
		return nil, fmt.Errorf("input artifact size %d exceeds leased limit %d", ref.SizeBytes, maxBytes)
	}
	endpoint := fmt.Sprintf(
		"%s/api/v1/scan-worker/runs/%s/artifacts/input?key=%s&sha256=%s",
		c.base, runID.String(), url.QueryEscape(ref.Key), url.QueryEscape(ref.SHA256),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	telemetry.InjectHTTPHeaders(ctx, req.Header)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, StatusError{Code: res.StatusCode, Detail: readStatusDetail(res.Body)}
	}
	return streamToTempFile(res.Body, maxBytes, ref.SHA256, ref.SizeBytes)
}

func (c *Client) DownloadInputArtifact(ctx context.Context, runID uuid.UUID, ref scancontract.ArtifactRef, maxBytes int64) ([]byte, error) {
	file, err := c.DownloadInputArtifactToFile(ctx, runID, ref, maxBytes)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}()
	return io.ReadAll(file)
}

func (c *Client) UploadArtifact(ctx context.Context, runID uuid.UUID, artifact scancontract.ArtifactRef, data []byte) (scancontract.ArtifactRef, error) {
	headers := map[string]string{
		"Content-Type":               artifact.MediaType,
		"X-Hexu-Artifact-Kind":       string(artifact.Kind),
		"X-Hexu-Artifact-Key":        artifact.Key,
		"X-Hexu-Artifact-SHA256":     artifact.SHA256,
		"X-Hexu-Artifact-Size-Bytes": strconv.FormatInt(artifact.SizeBytes, 10),
	}
	if artifact.Schema != "" {
		headers["X-Hexu-Artifact-Schema"] = artifact.Schema
	}
	var response struct {
		Artifact scancontract.ArtifactRef `json:"artifact"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/scan-worker/runs/"+runID.String()+"/artifacts", data, headers, http.StatusOK, &response); err != nil {
		return scancontract.ArtifactRef{}, err
	}
	if response.Artifact.Kind != artifact.Kind ||
		response.Artifact.Key != artifact.Key ||
		response.Artifact.SHA256 != artifact.SHA256 ||
		response.Artifact.SizeBytes != artifact.SizeBytes ||
		response.Artifact.MediaType != artifact.MediaType ||
		response.Artifact.Schema != artifact.Schema ||
		(response.Artifact.Storage != "control-plane" && response.Artifact.Storage != "object-store") {
		return scancontract.ArtifactRef{}, fmt.Errorf("artifact upload response does not match verified reference")
	}
	return response.Artifact, nil
}

// RegistryCredential is a short-lived brokered registry login for one
// digest-pinned remote pull. The password transits only in this response
// and in scanner process env inside the sandbox; it is never persisted
// or logged by the worker.
type RegistryCredential struct {
	GrantID   uuid.UUID `json:"grant_id"`
	Registry  string    `json:"registry"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (c *Client) IssueRegistryCredential(ctx context.Context, runID uuid.UUID) (RegistryCredential, error) {
	var cred RegistryCredential
	if err := c.do(ctx, http.MethodPost, "/api/v1/scan-worker/runs/"+runID.String()+"/registry-credential", []byte("{}"), map[string]string{"Content-Type": "application/json"}, http.StatusCreated, &cred); err != nil {
		return RegistryCredential{}, err
	}
	return cred, nil
}

func (c *Client) RevokeRegistryCredential(ctx context.Context, runID, grantID uuid.UUID) error {
	body, err := json.Marshal(map[string]string{"grant_id": grantID.String()})
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, "/api/v1/scan-worker/runs/"+runID.String()+"/registry-credential/revoke", body, map[string]string{"Content-Type": "application/json"}, http.StatusNoContent, nil)
}

func (c *Client) Complete(ctx context.Context, result scancontract.ResultEnvelope) error {
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	var response struct {
		OK bool `json:"ok"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/scan-worker/runs/"+result.ScanRunID.String()+"/result", body, map[string]string{"Content-Type": "application/json"}, http.StatusOK, &response); err != nil {
		return err
	}
	if !response.OK {
		return fmt.Errorf("scan result was not accepted")
	}
	return nil
}
