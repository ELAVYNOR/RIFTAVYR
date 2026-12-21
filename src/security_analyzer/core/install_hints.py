"""Concrete installation guidance displayed by `riftavyr doctor`."""
from __future__ import annotations

DOCKER_HINT = "Use the RIFTAVYR Docker installation for the complete scanner toolchain; see docs/quickstart.md."

HINTS: dict[str, str] = {
    "docker_engine": "Install Docker Engine: https://docs.docker.com/engine/install/",
    "docker_compose": "Install the Docker Compose v2 plugin: https://docs.docker.com/compose/install/",
    "python": "Use Python 3.11 or newer; Python 3.12 is the recommended baseline.",
    "llm_api_key": "Set RIFTAVYR_LLM_API_KEY or the selected provider key in .env; AI is optional.",
    "network_dns": "Check DNS and outbound connectivity; RIFTAVYR does not require network access for this diagnostic.",
    "amass": "Download the OWASP Amass v4.2.0 release archive matching your architecture, extract the amass binary, and put it on PATH.",
    "assetfinder": "GOBIN=$HOME/go/bin go install github.com/tomnomnom/assetfinder@v0.1.1",
    "bbot": "Create an isolated Python environment and install BBOT there: python3 -m venv ~/.riftavyr/bbot-venv && ~/.riftavyr/bbot-venv/bin/pip install bbot; put its bin directory on PATH.",
    "crtsh": "Install curl and ensure it is on PATH; RIFTAVYR uses curl to query crt.sh.",
    "curl": "Install curl with your system package manager (for example: sudo apt-get install curl).",
    "chromium": "Install the browser extra, then run: python -m playwright install chromium",
    "dig": "Install BIND utilities (for example: sudo apt-get install dnsutils).",
    "ffuf": "go install github.com/ffuf/ffuf/v2@v2.1.0",
    "findomain": "Download the matching Findomain v10.0.1 release for your architecture and put its findomain binary on PATH.",
    "httpx": "GOBIN=$HOME/.local/share/riftavyr/bin go install github.com/projectdiscovery/httpx/cmd/httpx@v1.6.9",
    "httpx-toolkit": "GOBIN=$HOME/.local/share/riftavyr/bin go install github.com/projectdiscovery/httpx/cmd/httpx@v1.6.9",
    "katana": "go install github.com/projectdiscovery/katana/cmd/katana@v1.1.0",
    "nuclei": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.7",
    "nuclei_templates": "Run `nuclei -update-templates` or configure `nuclei.templates_dir`.",
    "playwright": 'Install the browser extra with: pip install -e ".[browser]"',
    "requests": "Install the Python dependency with: python -m pip install requests",
    "subfinder": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.7",
    "testssl.sh": "Install testssl.sh v3.2.5 from its upstream release or use the RIFTAVYR Docker image.",
    "theHarvester": "Install theHarvester in an isolated Python 3.14 environment, then put its theHarvester executable on PATH.",
    "urllib3": "Install the Python dependency with: python -m pip install urllib3",
    "wordlist": "Run `make wordlists` to install the configured RIFTAVYR directory wordlist.",
    "wpscan": "gem install wpscan  (or: sudo apt-get install wpscan)",
    "zap-baseline.py": "docker pull ghcr.io/zaproxy/zaproxy:stable  (or install ZAP and put zap-baseline.py on PATH)",
    "zap-full-scan.py": "Install OWASP ZAP and put zap-full-scan.py on PATH.",
    "john": "sudo apt-get install john  (jumbo build recommended)",
    "msfconsole": "sudo apt-get install metasploit-framework",
    "agents": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent,agents]'.",
    "openai": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "litellm": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "google.auth": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "boto3": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "pydantic": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent,agents]'.",
    "pydantic_settings": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "rich": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "docker": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'; a Docker daemon is a separate requirement for Docker-backed agents.",
    "cvss": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "markdown_it": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "reportlab": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent,reporting]'.",
    "pypdf": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "cryptography": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "jinja2": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "pygments": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "yarl": "Install RIFTAVYR runtime extras: python -m pip install -e '.[agent]'.",
    "mcp": "Install RIFTAVYR runtime extras: python -m pip install -e '.[integrations]'.",
    "weasyprint": "Re-run python install.py --profile python-runtime; check native Pango prerequisites if PDF rendering fails.",
    "textual": "Install RIFTAVYR runtime extras: python -m pip install -e '.[ui]'.",
    "yaml": "Install the Python dependency with: python -m pip install PyYAML",
    "dns": "Re-run python install.py --profile python-runtime in the active environment.",
    "dotenv": "Re-run python install.py --profile python-runtime in the active environment.",
    "keyring": "Re-run python install.py --profile python-runtime in the active environment.",
}


def hint_for(name: str) -> str:
    return HINTS.get(name, DOCKER_HINT)


def hints_for(names: list[str]) -> dict[str, str]:
    return {name: hint_for(name) for name in names}
