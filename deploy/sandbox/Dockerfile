# syntax=docker/dockerfile:1

# ============================================================
# NETWORK-RESILIENCE HELPERS (shared by every stage below)
# qv-retry <tries> <sleep> cmd...   re-run a flaky command
# qv-fetch <url> <file>             curl with retries + stall detection
# qv-clone <url> <dir> [branch]     shallow git clone, retried from clean
# ============================================================
FROM scratch AS net-helpers

COPY --chmod=0755 deploy/build-support/qv-retry /usr/local/bin/qv-retry

COPY --chmod=0755 deploy/build-support/qv-fetch /usr/local/bin/qv-fetch

COPY --chmod=0755 deploy/build-support/qv-clone /usr/local/bin/qv-clone

COPY --chmod=0644 deploy/build-support/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network

#
# Minimal, non-root Python execution image for RIFTAVYR disposable agent
# sessions — now carrying the same scanner binaries the scanner gateway
# (src/security_analyzer/runtime/tool_schemas.py) already knows how to
# call, so `list_scanner_tools` does not report every tool as unavailable.
#
# Build: docker build -f deploy/sandbox/Dockerfile -t riftavyr-sandbox:py312 .

# ------------------------------------------------------------
# Re-download a pinned subset of the scanner binaries (versions
# kept in sync by hand with deploy/Dockerfile — the two files do
# not share build stages). Keep the *_VERSION ARGs below equal to
# the ones in deploy/Dockerfile when bumping.
# ------------------------------------------------------------
FROM python:3.12-slim-bookworm AS tool-source
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
COPY --from=net-helpers /etc/apt/apt.conf.d/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_HTTP_TIMEOUT=300 UV_HTTP_CONNECT_TIMEOUT=60 UV_HTTP_RETRIES=10 UV_LINK_MODE=copy

WORKDIR /build
RUN qv-retry 4 20 apt-get update && qv-retry 4 20 apt-get install -y --no-install-recommends \
    curl unzip tar ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG NUCLEI_VERSION=3.3.7
ARG SUBFINDER_VERSION=2.6.7
ARG KATANA_VERSION=1.1.0
ARG HTTPX_VERSION=1.6.9
ARG FFUF_VERSION=2.1.0
ARG TESTSSL_VERSION=v3.2.5

RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) ARCH="amd64" ;; \
      arm64) ARCH="arm64" ;; \
      *) echo "Unsupported build architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    qv-fetch "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${ARCH}.zip" /tmp/nuclei.zip; \
    unzip -q /tmp/nuclei.zip nuclei -d /usr/local/bin/; \
    qv-fetch "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_${ARCH}.zip" /tmp/subfinder.zip; \
    unzip -q /tmp/subfinder.zip subfinder -d /usr/local/bin/; \
    qv-fetch "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VERSION}/katana_${KATANA_VERSION}_linux_${ARCH}.zip" /tmp/katana.zip; \
    unzip -q /tmp/katana.zip katana -d /usr/local/bin/; \
    qv-fetch "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_${ARCH}.zip" /tmp/httpx.zip; \
    unzip -q /tmp/httpx.zip httpx -d /usr/local/bin/; \
    ln -sf /usr/local/bin/httpx /usr/local/bin/httpx-toolkit; \
    chmod +x /usr/local/bin/nuclei /usr/local/bin/subfinder /usr/local/bin/katana /usr/local/bin/httpx; \
    rm -f /tmp/*.zip

RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) GO_ARCH="amd64" ;; \
      arm64) GO_ARCH="arm64" ;; \
      *) echo "Unsupported build architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    qv-fetch "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${GO_ARCH}.tar.gz" /tmp/ffuf.tar.gz; \
    tar -xzf /tmp/ffuf.tar.gz -C /usr/local/bin ffuf; \
    chmod +x /usr/local/bin/ffuf; \
    rm -f /tmp/*.tar.gz

RUN qv-clone https://github.com/testssl/testssl.sh.git /opt/testssl "${TESTSSL_VERSION}" && \
    rm -rf /opt/testssl/.git && \
    chmod 0755 /opt/testssl/testssl.sh

# naabu needs CGO for raw sockets.
FROM python:3.12-slim-bookworm AS tool-source-extra
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
COPY --from=net-helpers /etc/apt/apt.conf.d/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_HTTP_TIMEOUT=300 UV_HTTP_CONNECT_TIMEOUT=60 UV_HTTP_RETRIES=10 UV_LINK_MODE=copy
ARG TARGETARCH
ARG GAU_VERSION=2.2.4
ARG FEROXBUSTER_VERSION=2.11.0
ARG AMASS_VERSION=4.2.0
ARG FINDOMAIN_VERSION=10.0.1
ARG ASSETFINDER_VERSION=v0.1.1
ARG WAYBACKURLS_VERSION=v0.1.0
RUN qv-retry 4 20 apt-get update && qv-retry 4 20 apt-get install -y --no-install-recommends \
    curl unzip tar ca-certificates git golang-go \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) GO_ARCH="amd64"; RUST_ARCH="x86_64-linux"; FEROX_EXT="tar.gz"; FINDOMAIN_ASSET="findomain-linux.zip" ;; \
      arm64) GO_ARCH="arm64"; RUST_ARCH="aarch64-linux"; FEROX_EXT="zip"; FINDOMAIN_ASSET="findomain-aarch64.zip" ;; \
      *) echo "Unsupported build architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    qv-fetch "https://github.com/lc/gau/releases/download/v${GAU_VERSION}/gau_${GAU_VERSION}_linux_${GO_ARCH}.tar.gz" /tmp/gau.tar.gz; \
    tar -xzf /tmp/gau.tar.gz -C /usr/local/bin gau; \
    qv-fetch "https://github.com/epi052/feroxbuster/releases/download/v${FEROXBUSTER_VERSION}/${RUST_ARCH}-feroxbuster.${FEROX_EXT}" "/tmp/ferox.${FEROX_EXT}"; \
    if [ "${FEROX_EXT}" = "zip" ]; then unzip -q -o /tmp/ferox.zip feroxbuster -d /usr/local/bin/; else tar -xzf /tmp/ferox.tar.gz -C /usr/local/bin feroxbuster; fi; \
    qv-fetch "https://github.com/owasp-amass/amass/releases/download/v${AMASS_VERSION}/amass_Linux_${GO_ARCH}.zip" /tmp/amass.zip; \
    unzip -q -j /tmp/amass.zip "*/amass" -d /usr/local/bin/; \
    qv-fetch "https://github.com/Findomain/Findomain/releases/download/${FINDOMAIN_VERSION}/${FINDOMAIN_ASSET}" /tmp/findomain.zip; \
    unzip -q /tmp/findomain.zip findomain -d /usr/local/bin/; \
    chmod 0755 /usr/local/bin/gau /usr/local/bin/feroxbuster /usr/local/bin/amass /usr/local/bin/findomain; \
    qv-retry 4 20 env GOBIN=/usr/local/bin go install "github.com/tomnomnom/assetfinder@${ASSETFINDER_VERSION}"; \
    qv-retry 4 20 env GOBIN=/usr/local/bin go install "github.com/tomnomnom/waybackurls@${WAYBACKURLS_VERSION}"; \
    qv-clone https://github.com/sullo/nikto.git /opt/nikto 2.5.0; \
    rm -rf /opt/nikto/.git /root/go /root/.cache/go-build /tmp/*.zip /tmp/*.tar.gz

FROM golang:1.24-bookworm AS tool-source-go
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
COPY --from=net-helpers /etc/apt/apt.conf.d/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_HTTP_TIMEOUT=300 UV_HTTP_CONNECT_TIMEOUT=60 UV_HTTP_RETRIES=10 UV_LINK_MODE=copy
RUN qv-retry 4 20 apt-get update && qv-retry 4 20 apt-get install -y --no-install-recommends \
    build-essential libpcap-dev ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
# GOTOOLCHAIN=auto lets go fetch a newer toolchain if a pinned tool requires it
# (the golang image defaults to GOTOOLCHAIN=local).
ENV GOBIN=/out/bin \
    GOTOOLCHAIN=auto
ARG NAABU_VERSION=2.3.7
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    mkdir -p /out/bin && CGO_ENABLED=1 qv-retry 4 20 go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v${NAABU_VERSION}

# arjun / dirsearch / wafw00f / bandit / sqlmap — same isolated venv
# approach the main image uses, kept separate from the sandbox's own
# Python so agent code cannot collide with tool dependencies.
FROM python:3.12-slim-bookworm AS tool-source-venv
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
COPY --from=net-helpers /etc/apt/apt.conf.d/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_HTTP_TIMEOUT=300 UV_HTTP_CONNECT_TIMEOUT=60 UV_HTTP_RETRIES=10 UV_LINK_MODE=copy
RUN qv-retry 4 20 apt-get update && qv-retry 4 20 apt-get install -y --no-install-recommends \
    curl ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && qv-retry 4 20 pip install --no-cache-dir uv
RUN --mount=type=cache,target=/root/.cache/uv \
    uv venv --clear /opt/riftavyr-tools-venv --python 3.12 && \
    qv-retry 5 20 uv pip install --python /opt/riftavyr-tools-venv/bin/python \
      arjun dirsearch "setuptools<81" wafw00f bandit sqlmap bbot \
      requests httpx beautifulsoup4 lxml

# theHarvester (>=5.0) requires Python >= 3.14, so it gets its own venv on a
# uv-managed 3.14 interpreter (same approach as deploy/Dockerfile).
ENV UV_PYTHON_INSTALL_DIR=/opt/uv-python \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_LINK_MODE=copy
RUN --mount=type=cache,target=/root/.cache/uv \
    qv-retry 4 30 uv venv --clear /opt/theharvester-venv --python 3.14 && \
    qv-retry 5 20 uv pip install --python /opt/theharvester-venv/bin/python \
      "git+https://github.com/laramies/theHarvester.git" && \
    test -x /opt/theharvester-venv/bin/theHarvester

# ------------------------------------------------------------
# Final sandbox image: no shell history, no package manager left
# usable, non-root, read-only-friendly — but with the gateway's
# tools actually present.
# ------------------------------------------------------------
FROM python:3.12-slim-bookworm
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
COPY --from=net-helpers /etc/apt/apt.conf.d/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_HTTP_TIMEOUT=300 UV_HTTP_CONNECT_TIMEOUT=60 UV_HTTP_RETRIES=10 UV_LINK_MODE=copy

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/opt/riftavyr-tools-venv/bin:$PATH"

# Runtime-only OS packages the gateway tools need (nmap for host
# scanning, dnsutils/whois for recon, openssl for TLS checks).
RUN qv-retry 4 20 apt-get update && qv-retry 4 20 apt-get install -y --no-install-recommends \
    nmap whatweb dnsutils whois openssl ca-certificates curl \
    dnsrecon tcptraceroute hydra tshark john hashcat perl libnet-ssleay-perl \
    ruby ruby-dev build-essential libcurl4-openssl-dev libxml2-dev libxslt1-dev zlib1g-dev \
    bsdextrautils xxd procps libpcap0.8 \
    && qv-retry 4 20 gem install wpscan --no-document \
    && rm -rf /var/lib/apt/lists/*

COPY --from=tool-source /usr/local/bin/nuclei /usr/local/bin/subfinder \
     /usr/local/bin/katana /usr/local/bin/httpx /usr/local/bin/httpx-toolkit \
     /usr/local/bin/ffuf /usr/local/bin/
COPY --from=tool-source /opt/testssl /opt/testssl
RUN ln -sf /opt/testssl/testssl.sh /usr/local/bin/testssl.sh

COPY --from=tool-source-go /out/bin/naabu /usr/local/bin/naabu

COPY --from=tool-source-extra /usr/local/bin/gau /usr/local/bin/feroxbuster /usr/local/bin/amass \
     /usr/local/bin/findomain /usr/local/bin/assetfinder /usr/local/bin/waybackurls /usr/local/bin/
COPY --from=tool-source-extra /opt/nikto /opt/nikto
RUN printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto && \
    chmod +x /usr/local/bin/nikto

COPY --from=tool-source-venv /opt/uv-python /opt/uv-python
COPY --from=tool-source-venv /opt/riftavyr-tools-venv /opt/riftavyr-tools-venv
COPY --from=tool-source-venv /opt/theharvester-venv /opt/theharvester-venv
RUN for t in arjun dirsearch wafw00f bandit sqlmap bbot; do \
      ln -sf "/opt/riftavyr-tools-venv/bin/${t}" "/usr/local/bin/${t}"; \
    done && \
    ln -sf /opt/theharvester-venv/bin/theHarvester /usr/local/bin/theHarvester

RUN groupadd --gid 10001 riftavyr-sandbox \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin riftavyr-sandbox

# Network helpers are build-time only.
RUN rm -f /usr/local/bin/qv-retry /usr/local/bin/qv-fetch /usr/local/bin/qv-clone \
          /etc/apt/apt.conf.d/80-riftavyr-network

USER 10001:10001
WORKDIR /tmp

# The runtime backend supplies the command explicitly. Still no shell,
# package manager, credentials, or application source — only the
# scanner binaries the gateway in src/security_analyzer/runtime/
# tool_schemas.py already expects to find.
CMD ["python", "-I"]
