package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

const (
	protocolVersion = "2025-11-25"

	serverVersion = "0.1.0"
	maxFrameBytes = 1 << 20

	parseError     = -32700
	invalidRequest = -32600
	methodNotFound = -32601
	invalidParams  = -32602
	internalError  = -32603
)

var errFrameTooLarge = errors.New("MCP frame exceeds byte limit")

// Server speaks newline-delimited JSON-RPC 2.0 over stdio. stdout is reserved
// exclusively for protocol messages.
type Server struct {
	client         *Client
	enableWrite    bool
	initializeSeen bool
	initialized    bool
}

// ServerOptions configures optional opt-in MCP server capabilities.
type ServerOptions struct {
	EnableWrite bool
}

func NewServer(client *Client) *Server {
	return &Server{client: client}
}

func NewServerWithOptions(client *Client, opts ServerOptions) *Server {
	return &Server{client: client, enableWrite: opts.EnableWrite}
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type wireMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

// Serve processes stdin frames until EOF. Each response is exactly one JSON
// object followed by one newline.
func (s *Server) Serve(ctx context.Context, input io.Reader, output io.Writer) error {
	reader := bufio.NewReader(input)
	writer := bufio.NewWriter(output)
	for {
		frame, err := readFrame(reader, maxFrameBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return writer.Flush()
			}
			if errors.Is(err, errFrameTooLarge) {
				if writeErr := writeResponse(writer, errorResponse(nullID(), invalidRequest, "Invalid JSON-RPC request: frame exceeds 1 MiB")); writeErr != nil {
					return writeErr
				}
				continue
			}
			return err
		}
		response := s.handleFrame(ctx, frame)
		if response == nil {
			continue
		}
		if err := writeResponse(writer, response); err != nil {
			return err
		}
	}
}

func writeResponse(writer *bufio.Writer, response *rpcResponse) error {
	data, err := json.Marshal(response)
	if err != nil {
		data, _ = json.Marshal(errorResponse(nullID(), internalError, "Internal error"))
	}
	if _, err := writer.Write(data); err != nil {
		return err
	}
	if err := writer.WriteByte('\n'); err != nil {
		return err
	}
	return writer.Flush()
}

func readFrame(reader *bufio.Reader, maximum int) ([]byte, error) {
	var frame bytes.Buffer
	oversized := false
	for {
		part, err := reader.ReadSlice('\n')
		if len(part) > 0 && !oversized {
			if frame.Len()+len(part) > maximum {
				oversized = true
			} else {
				frame.Write(part)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if oversized {
				return nil, errFrameTooLarge
			}
			if frame.Len() == 0 {
				return nil, io.EOF
			}
			return trimFrame(frame.Bytes()), nil
		}
		if err != nil {
			return nil, err
		}
		if oversized {
			return nil, errFrameTooLarge
		}
		return trimFrame(frame.Bytes()), nil
	}
}

func trimFrame(frame []byte) []byte {
	frame = bytes.TrimSuffix(frame, []byte("\n"))
	frame = bytes.TrimSuffix(frame, []byte("\r"))
	return frame
}

func (s *Server) handleFrame(ctx context.Context, frame []byte) (response *rpcResponse) {
	defer func() {
		if recover() != nil {
			response = errorResponse(nullID(), internalError, "Internal error")
		}
	}()
	var message wireMessage
	if err := json.Unmarshal(frame, &message); err != nil {
		return errorResponse(nullID(), parseError, "Parse error")
	}
	if message.JSONRPC != "2.0" || message.Method == "" {
		if message.Method == "" && (len(message.Result) != 0 || len(message.Error) != 0) {
			return nil
		}
		return errorResponse(requestID(message.ID), invalidRequest, "Invalid JSON-RPC request")
	}
	if len(message.ID) == 0 {
		s.handleNotification(message.Method)
		return nil
	}
	if !validRequestID(message.ID) {
		return errorResponse(nullID(), invalidRequest, "Invalid JSON-RPC request id")
	}

	switch {
	case message.Method == "initialize":
		if s.initializeSeen {
			return errorResponse(message.ID, invalidRequest, "initialize may only be sent once")
		}
	case message.Method == "ping":
		// Ping is allowed before and after initialization.
	case !s.initializeSeen:
		return errorResponse(message.ID, invalidRequest, "initialize must be the first request")
	case !s.initialized:
		return errorResponse(message.ID, invalidRequest, "notifications/initialized is required before operation requests")
	}

	switch message.Method {
	case "initialize":
		return s.handleInitialize(message.ID, message.Params)
	case "ping":
		return resultResponse(message.ID, map[string]any{})
	case "tools/list":
		return s.handleToolsList(message.ID, message.Params)
	case "tools/call":
		return s.handleToolsCall(ctx, message.ID, message.Params)
	default:
		return errorResponse(message.ID, methodNotFound, "Method not found")
	}
}

func (s *Server) handleNotification(method string) {
	if method == "notifications/initialized" && s.initializeSeen {
		s.initialized = true
	}
}

func (s *Server) handleInitialize(id json.RawMessage, raw json.RawMessage) *rpcResponse {
	params, err := objectParams(raw)
	if err != nil {
		return errorResponse(id, invalidParams, "Invalid initialize params")
	}
	requestedProtocol, ok := params["protocolVersion"].(string)
	if !ok || strings.TrimSpace(requestedProtocol) == "" {
		return errorResponse(id, invalidParams, "initialize params require a protocolVersion string")
	}
	if _, ok := params["capabilities"].(map[string]any); !ok {
		return errorResponse(id, invalidParams, "initialize params require a capabilities object")
	}
	clientInfo, ok := params["clientInfo"].(map[string]any)
	if !ok {
		return errorResponse(id, invalidParams, "initialize params require a clientInfo object")
	}
	name, nameOK := clientInfo["name"].(string)
	version, versionOK := clientInfo["version"].(string)
	if !nameOK || !versionOK || strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" {
		return errorResponse(id, invalidParams, "clientInfo requires non-empty name and version strings")
	}

	s.initializeSeen = true
	negotiatedProtocol := protocolVersion
	if requestedProtocol == protocolVersion {
		negotiatedProtocol = requestedProtocol
	}
	instructions := "HEXU exposes read-only tools backed by the authenticated HEXU HTTP API. Write tools are disabled unless HEXU_MCP_ENABLE_WRITE=true and backed by an explicit agent:write token scope; approvals stay operator-only."
	if s.enableWrite {
		instructions = "HEXU exposes read-only tools plus opt-in scoped agent proposal/cancellation tools backed by the authenticated HEXU HTTP API (requires agent:write API token scope; human approval remains outside MCP)."
	}
	return resultResponse(id, map[string]any{
		"protocolVersion": negotiatedProtocol,
		"capabilities": map[string]any{
			"tools": map[string]any{"listChanged": false},
		},
		"serverInfo": map[string]any{
			"name":    "hexu-mcp",
			"version": serverVersion,
		},
		"instructions": instructions,
	})
}

func (s *Server) handleToolsList(id json.RawMessage, raw json.RawMessage) *rpcResponse {
	if len(raw) != 0 && string(raw) != "null" {
		params, err := objectParams(raw)
		if err != nil {
			return errorResponse(id, invalidParams, "Invalid tools/list params")
		}
		for key, value := range params {
			if key == "_meta" {
				continue
			}
			if key != "cursor" {
				return errorResponse(id, invalidParams, "Invalid tools/list params")
			}
			cursor, ok := value.(string)
			if !ok || cursor != "" {
				return errorResponse(id, invalidParams, "Invalid or unsupported tools/list cursor")
			}
		}
	}
	return resultResponse(id, map[string]any{"tools": toolListForMode(s.enableWrite)})
}

func (s *Server) handleToolsCall(ctx context.Context, id json.RawMessage, raw json.RawMessage) *rpcResponse {
	params, err := objectParams(raw)
	if err != nil {
		return errorResponse(id, invalidParams, "Invalid tools/call params")
	}
	for key := range params {
		if key != "name" && key != "arguments" && key != "_meta" {
			return errorResponse(id, invalidParams, "Invalid tools/call params")
		}
	}
	name, ok := params["name"].(string)
	if !ok || strings.TrimSpace(name) == "" || len(name) > 128 {
		return errorResponse(id, invalidParams, "tools/call params require a bounded tool name string")
	}
	if !toolExistsForMode(name, s.enableWrite) {
		return errorResponse(id, invalidParams, "Unknown tool: "+boundedLine(name, 128))
	}
	arguments := map[string]any{}
	if value, present := params["arguments"]; present {
		argumentObject, ok := value.(map[string]any)
		if !ok {
			return errorResponse(id, invalidParams, "tools/call arguments must be an object")
		}
		arguments = argumentObject
	}
	object, summary, err := callToolForMode(ctx, s.client, name, arguments, s.enableWrite)
	if err != nil {
		return resultResponse(id, toolErrorResult(err))
	}
	return resultResponse(id, map[string]any{
		"content": []any{
			map[string]any{"type": "text", "text": summary},
		},
		"structuredContent": object,
		"isError":           false,
	})
}

func toolExistsForMode(name string, enableWrite bool) bool {
	for _, definition := range tools() {
		if definition.name == name && (!definition.write || enableWrite) {
			return true
		}
	}
	return false
}

func toolErrorResult(err error) map[string]any {
	return map[string]any{
		"content": []any{
			map[string]any{"type": "text", "text": boundedLine(err.Error(), 500)},
		},
		"isError": true,
	}
}

func objectParams(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("params are required")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("params must be an object")
	}
	return object, nil
}

func validRequestID(raw json.RawMessage) bool {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return false
	}
	switch typed := value.(type) {
	case string:
		return true
	case float64:
		return !math.IsNaN(typed) && !math.IsInf(typed, 0)
	default:
		return false
	}
}

func resultResponse(id json.RawMessage, result any) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: cloneRaw(id), Result: result}
}

func errorResponse(id json.RawMessage, code int, message string) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: cloneRaw(id), Error: &rpcError{Code: code, Message: message}}
}

func requestID(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return nullID()
	}
	return id
}

func nullID() json.RawMessage { return json.RawMessage("null") }

func cloneRaw(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return nullID()
	}
	out := make(json.RawMessage, len(raw))
	copy(out, raw)
	return out
}
