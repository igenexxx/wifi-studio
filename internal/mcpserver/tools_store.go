package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const pcapExt = ".pcap"

func (s *Server) registerStoreTools() {
	s.handlers["wifi_export_pcap"] = s.toolExportPCAP
	s.handlers["wifi_captures_list"] = s.toolCapturesList
	s.handlers["wifi_captures_delete"] = s.toolCapturesDelete
}

func (s *Server) toolExportPCAP(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Name  string `json:"name"`
		BSSID string `json:"bssid"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if _, err := s.ensureScan(ctx); err != nil {
		return nil, err
	}
	path, count, err := s.engine.ExportBeaconsPCAP(args.Name, args.BSSID)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"path":        path,
		"filename":    filepath.Base(path),
		"frame_count": count,
		"format":      "libpcap_dlt127_radiotap",
	}, nil
}

type exportFileInfo struct {
	Name       string `json:"name"`
	SizeBytes  int64  `json:"size_bytes"`
	ModifiedAt string `json:"modified_at"`
	Kind       string `json:"kind"`
}

func (s *Server) toolCapturesList(_ context.Context, _ json.RawMessage) (any, error) {
	captures, err := s.engine.ListCaptures()
	if err != nil {
		return nil, err
	}
	exports, err := listPCAPExports(s.exportsDir)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"capture_count": len(captures),
		"captures":      captures,
		"export_count":  len(exports),
		"exports":       exports,
		"total_count":   len(captures) + len(exports),
	}, nil
}

func listPCAPExports(dir string) ([]exportFileInfo, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]exportFileInfo, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), pcapExt) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, exportFileInfo{
			Name:       e.Name(),
			SizeBytes:  info.Size(),
			ModifiedAt: info.ModTime().UTC().Format(time.RFC3339),
			Kind:       "pcap",
		})
	}
	slices.SortFunc(out, func(a, b exportFileInfo) int {
		if c := cmp.Compare(b.ModifiedAt, a.ModifiedAt); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out, nil
}

func (s *Server) toolCapturesDelete(_ context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Name    string `json:"name"`
		Confirm bool   `json:"confirm"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if !args.Confirm {
		return nil, fmt.Errorf("confirm=true is required to delete a capture or export file")
	}
	clean, err := validateSandboxFilename(args.Name)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(strings.ToLower(clean), pcapExt) {
		if strings.TrimSpace(s.exportsDir) == "" {
			return nil, fmt.Errorf("exports directory unavailable")
		}
		baseDir := filepath.Clean(s.exportsDir)
		fullPath := filepath.Join(baseDir, clean)
		if filepath.Dir(fullPath) != baseDir {
			return nil, fmt.Errorf("invalid filename %q: escapes sandbox", args.Name)
		}
		if err := os.Remove(fullPath); err != nil {
			return nil, err
		}
		return map[string]any{"deleted": clean, "kind": "pcap"}, nil
	}
	if err := s.engine.DeleteCapture(clean); err != nil {
		return nil, err
	}
	return map[string]any{"deleted": clean, "kind": "wifijson"}, nil
}

func validateSandboxFilename(name string) (string, error) {
	clean := strings.TrimSpace(name)
	if clean == "" || clean == "." || clean == ".." ||
		strings.Contains(clean, "..") ||
		strings.ContainsAny(clean, `/\`) ||
		strings.ContainsRune(clean, '\x00') {
		return "", fmt.Errorf("invalid filename %q: path traversal rejected", name)
	}
	return clean, nil
}
