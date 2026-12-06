package mcp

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

const maxAPIResponseBytes = 8 << 20

// Client is an authenticated operator API client. By default HEXU MCP exposes
// read-only GET tools; write calls are opt-in and server-enforced via scopes.
type Client struct {
	base  string
	token string
	http  *http.Client
}

func NewClient(server, token string) *Client {
	return &Client{base: strings.TrimRight(server, "/"), token: token, http: &http.Client{Timeout: 20 * time.Second}}
}

func (c *Client) get(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	return c.doJSON(ctx, http.MethodGet, path, query, nil, http.StatusOK)
}

func (c *Client) post(ctx context.Context, path string, payload map[string]any) (map[string]any, error) {
	return c.doJSON(ctx, http.MethodPost, path, nil, payload, http.StatusOK, http.StatusCreated, http.StatusAccepted)
}

func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, payload map[string]any, expected ...int) (map[string]any, error) {
	endpoint := c.base + path
	if encoded := query.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "hexu-mcp/"+serverVersion)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HEXU API request failed: %s", c.redact(err.Error()))
	}
	defer func() { _ = res.Body.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(res.Body, maxAPIResponseBytes+1))
	if readErr != nil {
		return nil, fmt.Errorf("read HEXU API response: %s", c.redact(readErr.Error()))
	}
	if len(data) > maxAPIResponseBytes {
		return nil, fmt.Errorf("HEXU API response exceeds the %d byte limit", maxAPIResponseBytes)
	}
	statusOK := false
	for _, want := range expected {
		if res.StatusCode == want {
			statusOK = true
			break
		}
	}
	if !statusOK {
		return nil, fmt.Errorf("HEXU API returned status %d: %s", res.StatusCode, c.redact(errorDetail(data)))
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("HEXU API returned malformed JSON")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("HEXU API returned trailing data after the JSON document")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("HEXU API returned JSON %T instead of an object", value)
	}
	redactJSONStrings(object, c.token)
	return object, nil
}

func errorDetail(data []byte) string {
	var body struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &body) == nil && strings.TrimSpace(body.Error.Message) != "" {
		return boundedLine(body.Error.Message, 300)
	}
	text := boundedLine(string(data), 300)
	if text == "" {
		return "empty error response"
	}
	return text
}

func boundedLine(value string, max int) string {
	value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
	if len(value) > max {
		return value[:max] + "..."
	}
	return value
}

func (c *Client) redact(value string) string {
	if c.token == "" {
		return value
	}
	return strings.ReplaceAll(value, c.token, "[redacted]")
}

func redactJSONStrings(value any, token string) {
	if token == "" {
		return
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			if text, ok := item.(string); ok {
				typed[key] = strings.ReplaceAll(text, token, "[redacted]")
			} else {
				redactJSONStrings(item, token)
			}
		}
	case []any:
		for i, item := range typed {
			if text, ok := item.(string); ok {
				typed[i] = strings.ReplaceAll(text, token, "[redacted]")
			} else {
				redactJSONStrings(item, token)
			}
		}
	}
}
