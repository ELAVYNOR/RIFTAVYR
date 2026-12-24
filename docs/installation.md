# Installation

Three supported paths. Pick one.

| | Docker (recommended) | Native, Debian family | Portable native Python |
|---|---|---|---|
| Hosts | Linux with Docker Engine and Compose v2 (`up --wait`) | Kali, Debian, Ubuntu | macOS, Windows, other Linux |
| Scanners | in the image | installed by `install.py` | not provisioned |
| Network isolation | yes | host-dependent | host-dependent |

## Release installer (Docker)

```bash
curl -fsSL https://github.com/ELAVYNOR/RIFTAVYR/releases/latest/download/install.sh | sh
```

It verifies the bundle checksum and installs into `~/.riftavyr` (`RIFTAVYR_HOME` changes this). Set `RIFTAVYR_VERSION=v0.2.0` to install a specific release. Running it again upgrades and keeps `.env`, `riftavyr.yaml`, `config/` and `output/`.

## Python package

```bash
pipx install riftavyr-scanner
pipx upgrade riftavyr-scanner
```

External scanners and Chromium are not included.

## Docker from source

```bash
git clone https://github.com/ELAVYNOR/RIFTAVYR.git && cd RIFTAVYR
sh scripts/bootstrap.sh docker
sh scripts/riftavyr-docker.sh doctor
sh scripts/riftavyr-docker.sh init      # configure an authorised target
```

`scripts/bootstrap.sh` subcommands: `docker`, `native`, `verify`, `update`, `prepare-storage`, `install-release`, `setup-dev`.

Bootstrap prepares private bind-mounted storage, preserves existing config, initialises `.env` without credentials, creates an empty deny-by-default scope on fresh checkouts, builds the image and waits for health. It never grants Docker socket access. `RIFTAVYR_DOCKER_USE_PUBLISHED=1` prefers the published image `ghcr.io/elavynor/riftavyr` (tag from `RIFTAVYR_VERSION`, default `latest`).

Services in `docker-compose.yml`:

| Service | Role |
|---|---|
| `security-analyzer` | The scanner. Non-root, read-only root filesystem, no direct internet route |
| `egress-proxy` | Scope-aware proxy on `127.0.0.1:3128`; connects only to validated IPs |
| `intel-egress-proxy` | Passive-intel proxy on `3129` limited to `config/intel-scope.yaml` domains |
| `agent-sandbox-image` | Builds `riftavyr-sandbox:py312` (profile `sandbox-build`) |
| `juice-shop` | OWASP Juice Shop lab target (profile `lab`) |

Source analysis in Docker (source is mounted at `/source`):

```bash
export RIFTAVYR_CI_SOURCE_PATH=/absolute/path/to/app
export COMPOSE_FILE=docker-compose.yml:deploy/docker-compose.dev.yml:deploy/docker-compose.ci-source.yml
riftavyr up
riftavyr -u https://your-authorised-site.com/ --source /source
```

Optional host egress hardening lives in `deploy/systemd/` (`security-analyzer-egress-guard.service`, `security-analyzer-proxy.service`) and `scripts/host_egress_guard.sh`.

## Native (Kali, Debian, Ubuntu)

```bash
python3 -m venv .venv && source .venv/bin/activate
python install.py            # --dry-run to preview, --yes for non-interactive
```

Requirements: Python 3.11 to 3.13, run from the repository root inside a virtual environment. `install.py` loads the installer package directly from `src/security_analyzer/core/installer/`, so it works before the `riftavyr` command exists. APT steps may ask for administrator approval; unavailable integrations are reported, never marked installed.

| Profile | Installs |
|---|---|
| `core-only` | Base runtime and local assets |
| `browser-enabled` | Core + Playwright/Chromium |
| `python-runtime` | All Python extras + Chromium, no scanners |
| `full-scanner` | Debian-family provisioning of scanner tools + readiness checks |

```bash
python install.py --profile python-runtime --dry-run
python install.py --profile python-runtime --packages-only --yes   # Python packages only
riftavyr doctor --native --profile full-scanner
```

`make bootstrap-native` does the same via `scripts/bootstrap.sh native`.

## macOS and Windows

Only the `python-runtime` profile applies. PDF export needs Pango: Homebrew on macOS (installed for you if present), MSYS2 UCRT64 on x86-64 Windows (`C:\msys64`, or set `RIFTAVYR_MSYS2_ROOT`; `WEASYPRINT_DLL_DIRECTORIES` takes precedence). Windows ARM64 needs preinstalled compatible libraries.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1      # or run .\.venv\Scripts\python.exe install.py
python install.py
```

Linux-only scanners are not available here; stages that need them end `PARTIAL` or `SKIPPED`.

## pip extras

```bash
pip install -e ".[agent,agents,browser,dev]"   # make install
```

Extras: `agents`, `browser`, `ui`, `integrations`, `reporting`, `agent`, `dev` (see `pyproject.toml`). `requirements.txt` is generated; refresh with `python scripts/runtime_requirements.py --write`. `uv.lock` is a maintenance artefact, not an installer input.

## Entry points

| Command | Module |
|---|---|
| `riftavyr`, `attack`, `security-analyzer` | `security_analyzer.cli:main` |
| `riftavyr-audit` | `riftavyr_audit.cli:main` |
| `riftavyr-agent` | `security_analyzer.agent_engine.interface.main:main` |
| `riftavyr-browser-worker` | `browser.worker:main` |
| `riftavyr-frontend` | `frontend.server:main` |

## Verify and update

```bash
riftavyr doctor [--native] [--profile PROFILE] [--fix] [--dry-run]
make verify-install
make update        # scripts/bootstrap.sh update
```

Do not publish stale `build/`, `dist/`, `*.state` (for example `ferox-*.state`) or virtual-environment folders; they are excluded by `MANIFEST.in` and should stay out of Git.

## Uninstall

Docker installer. Copy `output/` somewhere safe first if you want to keep reports.

```bash
cd ~/.riftavyr
docker compose down --volumes
cd ~
rm -f ~/.local/bin/riftavyr      # only if it points into ~/.riftavyr
sudo rm -rf ~/.riftavyr          # some files belong to the container user
```

Images remain until you remove them with `docker image rm`.

Python package: `pipx uninstall riftavyr-scanner`. Source install: delete the cloned folder and its `.venv`.
