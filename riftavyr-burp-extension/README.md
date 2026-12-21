# RIFTAVYR Burp Extension

A Burp Suite extension (Java 21, Montoya API) that exposes Burp's proxy history, site map and request replay to RIFTAVYR through a **loopback-only HTTP bridge**. It is optional: with `burp.enabled: auto` in `riftavyr.yaml`, RIFTAVYR uses the bridge when it answers and otherwise falls back to its native browser/proxy capture.

> The Python package and the dashboard do not load this extension, so a working dashboard says nothing about the bridge.

## Build

Requirements: JDK 21. The Gradle wrapper (Gradle 9.8.0) is included.

```bash
cd riftavyr-burp-extension
./gradlew jar            # Windows: gradlew.bat jar
```

Output: `build/libs/riftavyr-burp-extension.jar`, a fat jar (Jackson bundled). The Montoya API (`montoya-api:2026.7`) is compile-only and provided by Burp; Jackson `2.19.2` is the only runtime dependency.

## Install

1. In Burp: **Extensions → Installed → Add**.
2. Extension type **Java**, select the jar, **Next**.
3. The Output tab should show `RIFTAVYR Burp Extension listening on 127.0.0.1:1338`.
4. Add your authorised target to Burp's **Target scope** (required for replay).

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `RIFTAVYR_BURP_BRIDGE_PORT` | `1338` | Read by the Java process that hosts Burp. Valid range 1024-65535; anything else falls back to 1338. Changing a Python `.env` cannot reconfigure a running Burp. |

The server binds `127.0.0.1` only and rejects any client that is not `127.0.0.1` or `::1`. It uses 4 daemon worker threads.

## HTTP API

All responses are JSON. There is **no authentication**: anyone who can reach the port can read your proxy history and replay in-scope requests.

| Method and path | Purpose |
|---|---|
| `GET /health` | `{"ok": true, "service": "riftavyr-burp-bridge", "version": "1.0.0"}` |
| `GET /history?limit=N&q=text` | Newest proxy-history entries (`limit` 1-100, default 50; scans the latest 5,000; `q` filters by URL substring) |
| `GET /history/{id}` | One entry with `request_raw_b64` and `response_raw_b64` (Base64) |
| `GET /sitemap?prefix=URL` | Up to 10,000 site-map entries, optionally filtered by URL prefix |
| `GET /sitemap/{id}` | One site-map entry with raw request and response |
| `POST /send` | Replay a raw request. Body: `{"host": "...", "port": 443, "tls": true, "raw_b64": "..."}` |

Errors: `400` invalid request, `403` non-loopback client or target outside Burp scope, `404` unknown route or id, `413` body over 1 MiB, `500` bridge failure.

### Replay rules

- The target must be in **Burp's scope**; otherwise `403 replay target is outside Burp scope`.
- The raw request must be 1 byte to 1.5 MB, its path must start with a single `/`, `port` must be 1-65535 and `host` at most 253 characters.
- RIFTAVYR's own scope engine still applies before a request is sent to the bridge.

## Troubleshooting

| Symptom | Check |
|---|---|
| Nothing listening | Burp's Extensions → Errors tab; the port may be in use (set `RIFTAVYR_BURP_BRIDGE_PORT` before starting Burp) |
| RIFTAVYR does not see Burp | `curl http://127.0.0.1:1338/health` on the same host. Inside Docker, loopback is the container, not the host |
| `403` on replay | Add the target to Burp scope |

When filing an issue, include the Burp version, Java version, extension build and a sanitised error. Never attach requests, cookies or session material.

Back to the [integration guide](../docs/integrations.md).
