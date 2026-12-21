# Dashboard and run inspector

`src/frontend/` serves a loopback-only, read-only web UI (default `127.0.0.1:8765`).

## Demo preview

```bash
riftavyr-frontend                              # or: PYTHONPATH=src python3 -m frontend
riftavyr-frontend --port 8766                  # if the port is busy
```

It loads `src/frontend/fixtures/demo_state.json` and `demo_files.json` (synthetic; shipped in source, excluded from the wheel). It never starts or controls scans. Tour: **Stages**, **Findings** (read verification state before severity), **Output Files** (bounded previews), and the QITO / Browser component pages (the demo includes a degraded and an unavailable component on purpose).

## Inspect a finished run

```bash
riftavyr-frontend inspect output/RUN_ID
```

See [Usage](usage.md#reviewing-a-saved-run) for safety checks. A running scan can also publish a monitor URL (`RIFTAVYR_MONITOR`, default on); if no port can be bound the scan continues without it.

## Limits

The monitor lists JSON, Markdown and text files directly under `reports/`, skips hidden files, symlinks and subfolders, marks files over 2 MiB too large and previews up to 64 KiB. An unavailable metric is not zero.

## Troubleshooting

| Symptom | Check |
|---|---|
| `frontend` not found | Run from the project root with `PYTHONPATH=src` |
| Address in use | Use `--port` |
| Fixtures missing | Wheel installs omit demo fixtures; use a source checkout |
