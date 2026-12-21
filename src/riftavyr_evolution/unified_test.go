package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEvidenceBundleCrossLanguageContract(t *testing.T) {
	inbox := t.TempDir()
	scan := `{"schema_version":"scan-result-v1","run_id":"scan-1","timestamp":"2026-01-01T00:00:00Z",
	"target_id":"app.test","analyzer_version":"1.0",
	"stages":[{"stage_id":"http_probing","status":"error","duration_ms":5}],
	"findings":[{"finding_id":"f1","vuln_class":"sql_injection","cwe":"CWE-89","owasp":"A03:2021",
	"severity":"high","confidence":0.8,"location":{"endpoint":"GET /a","parameter":"id"},
	"evidence":"verdict=LIKELY evidence_ids=e1","stage_id":"http_probing","duration_ms":0}]}`
	if err := os.WriteFile(filepath.Join(inbox, "scan-1.json"), []byte(scan), 0o600); err != nil {
		t.Fatal(err)
	}
	o := NewOrchestrator(".", "python3", io.Discard)
	bundle, err := o.readBundle(context.Background(), inbox, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Executions) != 1 || len(bundle.Rejected) != 0 {
		t.Fatalf("unexpected bundle: %+v", bundle)
	}
	e := bundle.Executions[0]
	if e.Status != "incomplete" || len(e.Records) != 2 || e.Records[0].Status != "unverified" {
		t.Fatalf("unexpected execution: %+v", e)
	}
}
