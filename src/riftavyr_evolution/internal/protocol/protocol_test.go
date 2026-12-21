package protocol

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestValidateRequestAndStrictParseResponse(t *testing.T) {
	validReq := Request{
		Version:   Version,
		RequestID: "req-1",
		Operation: "health_check",
		Payload:   map[string]any{},
	}
	if err := ValidateRequest(validReq); err != nil {
		t.Fatalf("expected valid request, got %v", err)
	}

	// Null payload must be rejected
	nullPayloadReq := validReq
	nullPayloadReq.Payload = nil
	if err := ValidateRequest(nullPayloadReq); err == nil {
		t.Fatalf("expected null payload to fail validation")
	}

	// Unsupported version must be rejected
	badVerReq := validReq
	badVerReq.Version = "9.9"
	if err := ValidateRequest(badVerReq); err == nil {
		t.Fatalf("expected unsupported version to fail validation")
	}

	// Valid response
	rawOK := []byte(`{"version":"1.0","request_id":"req-1","status":"ok","result":{"worker_ready":true}}`)
	resp, err := ParseResponse(rawOK, "req-1", MaxMessageSize)
	if err != nil || resp.Status != "ok" {
		t.Fatalf("expected valid response, got resp=%+v err=%v", resp, err)
	}

	// Unknown field rejection
	rawUnknown := []byte(`{"version":"1.0","request_id":"req-1","status":"ok","extra":123}`)
	if _, err := ParseResponse(rawUnknown, "req-1", MaxMessageSize); err == nil {
		t.Fatalf("expected unknown field in response to fail")
	}

	// Oversized rejection
	if _, err := ParseResponse(rawOK, "req-1", 10); err == nil {
		t.Fatalf("expected oversized response to fail")
	}

	// Duplicate keys and trailing JSON values must be rejected.
	duplicate := []byte(`{"version":"1.0","request_id":"req-1","status":"ok","result":{"worker_ready":true,"worker_ready":false}}`)
	if _, err := ParseResponse(duplicate, "req-1", MaxMessageSize); err == nil {
		t.Fatal("expected duplicate nested keys to fail")
	}
	trailing := append(append([]byte(nil), rawOK...), []byte(` {"second":true}`)...)
	if _, err := ParseResponse(trailing, "req-1", MaxMessageSize); err == nil {
		t.Fatal("expected trailing JSON to fail")
	}
	missingResult := []byte(`{"version":"1.0","request_id":"req-1","status":"ok"}`)
	if _, err := ParseResponse(missingResult, "req-1", MaxMessageSize); err == nil {
		t.Fatal("expected ok response without result to fail")
	}
}

func TestExecuteRejectsMultipleOutputLinesAndBoundsOutput(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "worker.py")
	response := `{"version":"1.0","request_id":"req-extra","status":"ok","result":{"ok":true}}`
	if err := os.WriteFile(script, []byte("print("+strconv.Quote(response)+")\nprint("+strconv.Quote(response)+")\n"), 0600); err != nil {
		t.Fatal(err)
	}
	req := Request{Version: Version, RequestID: "req-extra", Operation: "health_check", Payload: map[string]any{}}
	if _, err := Execute(context.Background(), "python3", script, dir, req, time.Second, 4096); err == nil {
		t.Fatal("expected multiple worker response lines to be rejected")
	}
	largeScript := filepath.Join(dir, "large.py")
	if err := os.WriteFile(largeScript, []byte("print('x' * 100000)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), "python3", largeScript, dir, req, time.Second, 1024); err == nil {
		t.Fatal("expected oversized worker output to be bounded and rejected")
	}
}
