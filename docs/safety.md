# Safety model

1. **Scope in three places.** The scope engine (`core/scope_engine.py`), the tool gateway and the egress proxy (`egress_proxy.py`) each enforce the allow-list: scheme, host, port, excluded paths, resolved IP and redirects. The proxy connects to the IP it validated, which defeats DNS rebinding. `--target` never widens the scope file.
2. **Private ranges denied.** Loopback, private, link-local and CGNAT addresses are blocked unless `allow_private_ips: true` (lab use only; also needs `browser.lab_mode: true` for browser capture).
3. **Risk classes.** `read_only`, `controlled_test`, `state_changing`, `active_probe` (`config/permissions.yaml`). `deny_destructive: true`. Each agent role has a `max_risk` ceiling and an allow-list of capabilities.
4. **Human approval.** `always_approve` tools stop for a decision. Hydra, John and Hashcat are `state_changing`; John/Hashcat are offline-only credential audits.
5. **AI is advisory.** AI may re-prioritise, request re-runs and draft patches; only deterministic replay confirms a finding. HTTP 429 and 5xx are inconclusive.
6. **Evidence integrity.** Evidence is SHA-256 hashed; reports use a redaction pass; stage text reports are output only and never read back.
7. **Secrets.** Keys, tokens and test-user credentials live in `.env`; YAML holds only the *names* of variables (for example `api_key_env`).
8. **Containers.** Scanner is non-root, read-only, `cap_drop: ALL`. Agent tools run in `riftavyr-sandbox:py312` (network `none` by default, 256 MB, 64 pids, read-only `/input`). Mounting the Docker socket for `--agents on` is host-administrator-equivalent.
9. **Burp bridge.** Unauthenticated and loopback-only (port 1338). Never expose it.
10. **File hygiene.** Outputs `0600`/`0700`, atomic writes, symlinks refused, `scripts/check_private_files.py` guards packaging.

Report vulnerabilities in RIFTAVYR itself privately; see [SECURITY.md](https://github.com/ELAVYNOR/RIFTAVYR/blob/main/SECURITY.md).
