# Integrations: AI, QITO, browser, Burp, MCP

When a request fails, find the last component that accepted it.

## AI is optional and advisory

AI stages: Agent Investigation (25), Triage (26), Final Review (28) and Remediation (27). Enable with `--agents on|auto` and a configured `ai:` block. AI can re-rank, request re-runs and draft patches; it cannot mark a finding confirmed.

```yaml
# config/settings.yaml
ai:
  enabled: true
  transport: api                 # api | browser
  api:
    provider: openai             # see providers below
    model: your-model
    base_url: "https://api.example/v1"
    api_key_env: RIFTAVYR_LLM_API_KEY   # name of the variable; the key stays in .env
  browser: {provider: chatgpt, profile: default, headless: false}
```

## QITO

`src/qito/` is the single authority for transport selection and the only path to a model. It validates each request, compresses the prompt (default cost target 16,000 tokens, balanced mode), builds a task package, sends it through the selected transport and returns a normalised result with usage and integrity data. Providers known to `qito/provider_adapter.py`: openai, anthropic, gemini, openrouter, deepseek, groq, mistral, together, fireworks, xai, meta, cohere, perplexity and custom OpenAI-compatible endpoints.

| Boundary | Check |
|---|---|
| Project → AI Agent | Right project identity and conversation ID |
| AI Agent → QITO | Request ID follows the task |
| QITO → API adapter | Provider matches config; named credential is set |
| QITO → browser adapter | Attachment bytes equal the validated JSON package |
| Response → caller | Request ID, correlation ID and provider match; status completed; text non-blank |

Wait for the terminal result of a stream. When a transport reports no token counts keep them missing; zero would imply a measurement.

## AI Agent engine

`src/ai_agent/api.py` manages project registrations, application leases, task execution and cancellation. `riftavyr agent URL --scope FILE` runs the standalone scoped engine. Agent tools run in the `riftavyr-sandbox:py312` container.

## Browser worker

`riftavyr-browser-worker` (`src/browser/`) drives an authenticated web chat session for the QITO `browser` transport. Profile data lives under `~/.riftavyr-browser/<profile>/`; keep it private. Standalone settings use `BROWSER_*` variables. This is unrelated to the Playwright capture stage that crawls your target.

## Burp Suite

`riftavyr-burp-extension/` is a Java 21 Montoya extension that exposes Burp's proxy history, site map and request replay on a loopback HTTP bridge (default port 1338, `RIFTAVYR_BURP_BRIDGE_PORT`). `burp.enabled: auto` in `riftavyr.yaml` uses it when the bridge answers; otherwise RIFTAVYR falls back to native capture. The bridge is unauthenticated; never expose it. Endpoints, limits and build steps: [riftavyr-burp-extension/README.md](https://github.com/ELAVYNOR/RIFTAVYR/blob/main/riftavyr-burp-extension/README.md).

## MCP

`config/mcp_servers.example.json` shows an allow-listed server: `name`, `url`, `target`, `allowed_tools`, `token_env`, `timeout_sec`, `max_result_bytes`. Install the `integrations` extra. Agents with the `mcp_call` capability are limited to the listed tools.

## Evolution

The optional Q-AEE component consumes verified results; see [Evolution](evolution.md).
