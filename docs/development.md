# Development

Start from a clean checkout: stale wheels, bytecode, browser profiles or old runs can affect tests.

## Setup

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[agent,agents,browser,dev]"      # make install
pytest                                            # plain pytest works
```

Python 3.11+ (CI targets 3.11 to 3.13; images use 3.12). Evolution needs Go 1.23+.

## Make targets

| Target | Action |
|---|---|
| `make install` | Editable install with dev tools |
| `make test` | `compileall` then pytest |
| `make check` | ruff + mypy + yamllint + tests |
| `make check-all` | `check` + version, marker, bandit, broad-except audits |
| `make compile` | Compile `src`, `tests`, `scripts` |
| `make wheel` | Build a wheel without resolving dependencies |
| `make benchmark` | Offline synthetic microbenchmarks |
| `make wordlists` | Build the SecLists directory wordlist |
| `make docker-build`, `up`, `down`, `logs` | Docker workflow |
| `make bootstrap-docker`, `bootstrap-native`, `verify-install`, `update` | One-command setup |
| `make clean`, `clean-tracked` | Remove generated artefacts / untrack them |

## Tests

`pyproject.toml` sets `testpaths = ["tests"]`, `pythonpath = ["src", "."]`, `asyncio_mode = auto` and excludes markers `integration` and `live_network` by default (`slow` also exists). Tests never need an AI key.

```bash
pytest -q tests/frontend/test_contracts.py tests/frontend/test_static_assets.py
node --test tests/frontend/js/*.test.mjs
python tests/test_native_offline_demo.py -v        # installer lifecycle demo, no downloads
```

Report the exact selection, skips, collection errors and failures; a targeted suite does not prove a release.

## Lint, types, security

`ruff` (line length 120, rules E F W I B UP S BLE SIM), `mypy` on `core`, `governance`, `verification` and `hypothesis_ranker`, `bandit`, `pip-audit`, `yamllint`.

## Docs

```bash
python -m mkdocs build --strict      # writes site/
```

Edit `docs/*.md` and `mkdocs.yml`. The README and component notes live outside `docs/`; check their links separately.

## Packaging boundary

`pyproject.toml` (dependencies, scripts, package data), `setup.cfg` + `setup.py` (egg-info goes to `build/egg-info`), `MANIFEST.in` (excludes runtime state, `.env`, keys, `*.state`, HAR/DB files, demo fixtures). `deploy/Dockerfile` and `deploy/sandbox/Dockerfile` consume different file sets. `riftavyr-burp-extension/` has its own Java build; `src/riftavyr_evolution/` has its own Go tests.

## Pull requests

Include affected paths, reproduction with synthetic data, expected and observed behaviour. Add one case with missing data and one with a measured zero for reporting changes. Remove credentials and customer data. See [CONTRIBUTING.md](https://github.com/ELAVYNOR/RIFTAVYR/blob/main/CONTRIBUTING.md), the [ledger](implementation_ledger.md) and [versioning](VERSIONING.md).
