---
name: sqlmap
description: SQLMap is owned by the independent sqlmap_assessment pipeline stage. Use only the bounded, scope-validated query-parameter assessment contract.
---

# SQLMap Pipeline Contract

SQLMap is executed only by `sqlmap_assessment`, through `StageToolClient` and the
shared ScannerToolGateway. Do not invoke it from Nuclei, an agent shell, or a parallel
subprocess wrapper.

Allowed automation profile:
- Target must originate from the Stage 8 browser-capture artifact or API/JavaScript intelligence artifact.
- Candidate must be an in-scope HTTP(S) URL with a concrete query parameter.
- Supported methods are GET and POST when the tested parameter is in the URL query.
- Use an explicit `-p` parameter.
- Keep `--batch`, risk 1, level 1-2, and the gateway-selected proxy path.
- Time-based technique is excluded unless the authoritative scanner policy explicitly enables it.
- Keep authentication context references and evidence provenance; do not copy credentials into command arguments or artifacts.
- If request-body values or an authenticated replay request are unavailable, record the limitation instead of fabricating request data.
- Preserve raw execution evidence only after credential and URL-value redaction.

Forbidden in this pipeline:
- Database enumeration or dumping (`--dbs`, `--tables`, `--columns`, `--dump`).
- Operating-system shell/command execution.
- File read/write operations against the target.
- Tamper chains or proxy-bypass flags.
- Blind execution against every discovered URL.
- Direct-network fallback when configured proxy enforcement is unavailable.

A SQLMap match is a likely finding, not a final confirmed vulnerability. Preserve the
source candidate, invocation, and evidence references for deterministic downstream
verification. A failed or inconclusive run must not be interpreted as proof that SQL
injection is absent.
