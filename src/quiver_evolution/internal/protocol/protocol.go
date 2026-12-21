package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

const (
	Version        = "1.0"
	MaxMessageSize = 1048576 // 1 MiB
)

// Request represents a strict Go-to-Python JSONL protocol message.
type Request struct {
	Version   string         `json:"version"`
	RequestID string         `json:"request_id"`
	Operation string         `json:"operation"`
	Payload   map[string]any `json:"payload"`
}

// ProtocolError represents a structured error returned by the Python worker.
type ProtocolError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Response represents a strict Python-to-Go JSONL protocol reply.
type Response struct {
	Version   string         `json:"version"`
	RequestID string         `json:"request_id"`
	Status    string         `json:"status"`
	Result    map[string]any `json:"result,omitempty"`
	Error     *ProtocolError `json:"error,omitempty"`
}

// ValidateRequest enforces strict schema rules on outbound requests.
func ValidateRequest(req Request) error {
	if req.Version != Version {
		return fmt.Errorf("unsupported protocol version %q", req.Version)
	}
	if strings.TrimSpace(req.RequestID) == "" {
		return errors.New("request_id is required")
	}
	if strings.TrimSpace(req.Operation) == "" {
		return errors.New("operation is required")
	}
	if req.Payload == nil {
		return errors.New("payload must not be null")
	}
	return nil
}

// validateStrictJSON rejects duplicate object keys, malformed JSON, and trailing values.
func validateStrictJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := consumeJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON data")
		}
		return err
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("unterminated JSON object")
		}
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
	return nil
}

type boundedBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - b.buffer.Len()
	if remaining <= 0 {
		return 0, errors.New("worker output exceeded configured limit")
	}
	if len(p) > remaining {
		n, _ := b.buffer.Write(p[:remaining])
		return n, errors.New("worker output exceeded configured limit")
	}
	return b.buffer.Write(p)
}

// ParseResponse strictly decodes a single JSONL line from the Python worker.
func ParseResponse(raw []byte, expectedRequestID string, maxBytes int) (Response, error) {
	if maxBytes <= 0 {
		maxBytes = MaxMessageSize
	}
	if len(raw) == 0 {
		return Response{}, errors.New("empty protocol response")
	}
	if len(raw) > maxBytes {
		return Response{}, fmt.Errorf("protocol response exceeds max size (%d > %d)", len(raw), maxBytes)
	}

	if err := validateStrictJSON(raw); err != nil {
		return Response{}, fmt.Errorf("strict response JSON validation failed: %w", err)
	}
	var resp Response
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		return Response{}, fmt.Errorf("malformed response JSON: %w", err)
	}
	if resp.Version != Version {
		return Response{}, fmt.Errorf("unsupported response version %q", resp.Version)
	}
	if resp.RequestID != expectedRequestID {
		return Response{}, fmt.Errorf("request_id mismatch: got %q, want %q", resp.RequestID, expectedRequestID)
	}
	if resp.Status != "ok" && resp.Status != "error" {
		return Response{}, fmt.Errorf("invalid response status %q", resp.Status)
	}
	if resp.Status == "ok" && (resp.Result == nil || resp.Error != nil) {
		return Response{}, errors.New("ok status requires result object and forbids error object")
	}
	if resp.Status == "error" && (resp.Error == nil || strings.TrimSpace(resp.Error.Code) == "" || strings.TrimSpace(resp.Error.Message) == "" || resp.Result != nil) {
		return Response{}, errors.New("error status requires a complete structured error and forbids result")
	}
	return resp, nil
}

// Execute runs a bounded single-request invocation against the Python worker subprocess.
func Execute(ctx context.Context, pythonBin, workerScript, workDir string, req Request, timeout time.Duration, maxBytes int) (Response, error) {
	if err := ValidateRequest(req); err != nil {
		return Response{}, err
	}
	if maxBytes <= 0 {
		maxBytes = MaxMessageSize
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	encoded, err := json.Marshal(req)
	if err != nil {
		return Response{}, fmt.Errorf("marshal request: %w", err)
	}
	if len(encoded) > maxBytes {
		return Response{}, fmt.Errorf("request exceeds max size (%d > %d)", len(encoded), maxBytes)
	}
	encoded = append(encoded, '\n')

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, pythonBin, "-B", workerScript)
	cmd.Dir = workDir
	cmd.Stdin = bytes.NewReader(encoded)

	stdout := &boundedBuffer{limit: maxBytes}
	stderr := &boundedBuffer{limit: 16 * 1024}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Run(); err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return Response{}, fmt.Errorf("worker timed out after %s", timeout)
		}
		if errors.Is(runCtx.Err(), context.Canceled) {
			return Response{}, errors.New("worker execution canceled")
		}
		return Response{}, fmt.Errorf("worker failed (%v): %s", err, strings.TrimSpace(stderr.buffer.String()))
	}

	scanner := bufio.NewScanner(&stdout.buffer)
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, maxBytes)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return Response{}, fmt.Errorf("read worker output: %w", err)
		}
		return Response{}, errors.New("worker produced no output")
	}

	responseLine := append([]byte(nil), scanner.Bytes()...)
	if scanner.Scan() {
		return Response{}, errors.New("worker emitted more than one protocol response line")
	}
	if err := scanner.Err(); err != nil {
		return Response{}, fmt.Errorf("read worker output: %w", err)
	}
	return ParseResponse(responseLine, req.RequestID, maxBytes)
}
