package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"wifi-studio/internal/config"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiengine"
)

const (
	serverName      = "wifi-studio"
	serverVersion   = "0.1.1"
	protocolVersion = "2024-11-05"
)

// ErrMCPDisabled is returned when --mcp is invoked while mcp_enabled is false in Settings.
var ErrMCPDisabled = errors.New("wifi-studio: MCP server is disabled: enable 'MCP Server (--mcp)' in WiFi Studio Settings first")

// CheckOptIn enforces the Default-Deny Opt-In Invariant for MCP execution.
func CheckOptIn(enabled bool) error {
	if !enabled {
		return ErrMCPDisabled
	}
	return nil
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type toolHandler func(ctx context.Context, args json.RawMessage) (any, error)

// Server implements a zero-dependency JSON-RPC 2.0 stdio MCP server for wifi-studio.
type Server struct {
	engine     *wifiengine.Engine
	exportsDir string
	mu         sync.Mutex
	handlers   map[string]toolHandler
}

// NewServer creates a mutex-serialized MCP server wrapping engine.
// An optional exportsDir overrides the sandboxed ~/wifi-studio/exports/ directory for listing/deleting .pcap files.
func NewServer(engine *wifiengine.Engine, exportsDir ...string) *Server {
	expDir := ""
	if len(exportsDir) > 0 {
		expDir = strings.TrimSpace(exportsDir[0])
	} else {
		expDir, _ = config.ExportsDir()
	}
	s := &Server{
		engine:     engine,
		exportsDir: expDir,
		handlers:   make(map[string]toolHandler, 24),
	}
	s.registerScanTools()
	s.registerSecurityTools()
	s.registerEDCTools()
	s.registerNetTools()
	s.registerStoreTools()
	return s
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 requests from r and writes responses to w.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	enc := json.NewEncoder(w)
	for sc.Scan() {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		resp, notify := s.handleLine(ctx, []byte(line))
		if notify {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Server) handleLine(ctx context.Context, raw []byte) (rpcResponse, bool) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}}, false
	}
	if len(req.ID) == 0 && strings.HasPrefix(req.Method, "notifications/") {
		return rpcResponse{}, true
	}
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0", ID: req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": serverName, "version": serverVersion},
			},
		}, false
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, false
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0", ID: req.ID,
			Result: map[string]any{"tools": ToolSchemas()},
		}, false
	case "tools/call":
		return s.handleToolCall(ctx, req), false
	default:
		return rpcResponse{
			JSONRPC: "2.0", ID: req.ID,
			Error: &rpcError{Code: -32601, Message: fmt.Sprintf("unsupported method %q", req.Method)},
		}, false
	}
}

func (s *Server) handleToolCall(ctx context.Context, req rpcRequest) rpcResponse {
	var p toolCallParams
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
	}
	fn, ok := s.handlers[p.Name]
	if !ok {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "unknown tool: " + p.Name}}
	}
	if s.engine == nil {
		return toolErrorResponse(req.ID, errors.New("wifi-studio engine unavailable"))
	}
	s.mu.Lock()
	res, err := fn(ctx, p.Arguments)
	s.mu.Unlock()
	if err != nil {
		return toolErrorResponse(req.ID, err)
	}
	blob, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return toolErrorResponse(req.ID, fmt.Errorf("encode response: %w", err))
	}
	return rpcResponse{
		JSONRPC: "2.0", ID: req.ID,
		Result: map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(blob)}},
		},
	}
}

func toolErrorResponse(id json.RawMessage, err error) rpcResponse {
	return rpcResponse{
		JSONRPC: "2.0", ID: id,
		Result: map[string]any{
			"isError": true,
			"content": []map[string]any{{"type": "text", "text": err.Error()}},
		},
	}
}

func unmarshalArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func (s *Server) ensureScan(ctx context.Context) (wifiengine.EngineSnapshot, error) {
	snap := s.engine.Snapshot()
	if len(snap.APs) > 0 {
		return snap, nil
	}
	if _, err := s.engine.ScanNow(ctx, false); err != nil {
		return snap, err
	}
	return s.engine.Snapshot(), nil
}

func findAPByBSSID(snap wifiengine.EngineSnapshot, bssid string) (wifiengine.APSnapshot, bool) {
	want := wifidrv.NormalizeMAC(bssid)
	if want == "" {
		return wifiengine.APSnapshot{}, false
	}
	for _, ap := range snap.APs {
		if ap.BSSID == want {
			return ap, true
		}
	}
	return wifiengine.APSnapshot{}, false
}
