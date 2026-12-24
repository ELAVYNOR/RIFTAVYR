# syntax=docker/dockerfile:1

# ============================================================
# NETWORK-RESILIENCE HELPERS (shared by every stage below)
# rv-retry <tries> <sleep> cmd...   re-run a flaky command
# rv-fetch <url> <file>             curl with retries + stall detection
# rv-clone <url> <dir> [branch]     shallow git clone, retried from clean
# ============================================================
FROM scratch AS net-helpers

COPY --chmod=0755 deploy/build-support/rv-retry /usr/local/bin/rv-retry

COPY --chmod=0755 deploy/build-support/rv-fetch /usr/local/bin/rv-fetch

COPY --chmod=0755 deploy/build-support/rv-clone /usr/local/bin/rv-clone

COPY --chmod=0644 deploy/build-support/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network


# ============================================================
# BUILDER STAGE
# ============================================================

FROM python:3.12-slim-bookworm AS builder
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
COPY --from=net-helpers /etc/apt/apt.conf.d/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_HTTP_TIMEOUT=300 UV_HTTP_CONNECT_TIMEOUT=60 UV_HTTP_RETRIES=10 UV_LINK_MODE=copy

WORKDIR /build

# System dependencies required for downloading, building,
# and installing security tools and Playwright.
RUN rv-retry 4 20 apt-get update && rv-retry 4 20 apt-get install -y --no-install-recommends \
    curl \
    unzip \
    tar \
    ca-certificates \
    git \
    golang-go \
    libatomic1 \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH

ARG NUCLEI_VERSION=3.3.7
ARG SUBFINDER_VERSION=2.6.7
ARG KATANA_VERSION=1.1.0
ARG HTTPX_VERSION=1.6.9
ARG FFUF_VERSION=2.1.0
ARG GAU_VERSION=2.2.4
ARG FEROXBUSTER_VERSION=2.11.0
ARG AMASS_VERSION=4.2.0
ARG TESTSSL_VERSION=v3.2.5
ARG NUCLEI_TEMPLATES_REF=main
ARG ASSETFINDER_VERSION=v0.1.1
ARG WAYBACKURLS_VERSION=v0.1.0
ARG FINDOMAIN_VERSION=10.0.1
ARG HURL_VERSION=6.1.1

# ------------------------------------------------------------
# Install ProjectDiscovery tools:
# Nuclei, Subfinder, HTTPX (Katana is built in the tools-go stage:
# its v1.1.0 release publishes no checksums file, so it is built from the
# Go module proxy, which verifies module hashes)
# ------------------------------------------------------------

RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) ARCH="amd64" ;; \
      arm64) ARCH="arm64" ;; \
      *) echo "Unsupported build architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    for spec in "nuclei:${NUCLEI_VERSION}" "subfinder:${SUBFINDER_VERSION}" \
                "httpx:${HTTPX_VERSION}"; do \
      tool="${spec%%:*}"; ver="${spec##*:}"; \
      base="https://github.com/projectdiscovery/${tool}/releases/download/v${ver}"; \
      zipfile="${tool}_${ver}_linux_${ARCH}.zip"; \
      rv-fetch "${base}/${zipfile}" "${zipfile}"; \
      rv-fetch "${base}/${tool}_${ver}_checksums.txt" "${tool}_checksums.txt"; \
      grep " ${zipfile}$" "${tool}_checksums.txt" > "${tool}.sha256"; \
      sha256sum -c "${tool}.sha256"; \
      unzip -q "${zipfile}" "${tool}" -d /usr/local/bin/; \
    done; \
    ln -sf /usr/local/bin/httpx /usr/local/bin/httpx-toolkit; \
    chmod +x /usr/local/bin/nuclei /usr/local/bin/subfinder /usr/local/bin/httpx; \
    rm -f /tmp/*.zip /tmp/*_checksums.txt /tmp/*.sha256

# ------------------------------------------------------------
# Install ffuf, gau, feroxbuster, OWASP Amass
# ------------------------------------------------------------

RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) GO_ARCH="amd64"; RUST_ARCH="x86_64-linux"; FEROX_EXT="tar.gz" ;; \
      arm64) GO_ARCH="arm64"; RUST_ARCH="aarch64-linux"; FEROX_EXT="zip" ;; \
      *) echo "Unsupported build architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    rv-fetch "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${GO_ARCH}.tar.gz" /tmp/ffuf.tar.gz; \
    tar -xzf /tmp/ffuf.tar.gz -C /usr/local/bin ffuf; \
    rv-fetch "https://github.com/lc/gau/releases/download/v${GAU_VERSION}/gau_${GAU_VERSION}_linux_${GO_ARCH}.tar.gz" /tmp/gau.tar.gz; \
    tar -xzf /tmp/gau.tar.gz -C /usr/local/bin gau; \
    rv-fetch "https://github.com/epi052/feroxbuster/releases/download/v${FEROXBUSTER_VERSION}/${RUST_ARCH}-feroxbuster.${FEROX_EXT}" "/tmp/ferox.${FEROX_EXT}"; \
    if [ "${FEROX_EXT}" = "zip" ]; then unzip -q -o /tmp/ferox.zip feroxbuster -d /usr/local/bin/; else tar -xzf /tmp/ferox.tar.gz -C /usr/local/bin feroxbuster; fi; \
    rv-fetch "https://github.com/owasp-amass/amass/releases/download/v${AMASS_VERSION}/amass_Linux_${GO_ARCH}.zip" /tmp/amass.zip; \
    unzip -q -j /tmp/amass.zip "*/amass" -d /usr/local/bin/; \
    chmod +x /usr/local/bin/ffuf /usr/local/bin/gau /usr/local/bin/feroxbuster /usr/local/bin/amass; \
    rm -f /tmp/*.tar.gz /tmp/*.zip

# ------------------------------------------------------------
# Build assetfinder and waybackurls
# ------------------------------------------------------------

RUN set -eux; \
    rv-retry 4 20 env GOBIN=/usr/local/bin go install "github.com/tomnomnom/assetfinder@${ASSETFINDER_VERSION}"; \
    rv-retry 4 20 env GOBIN=/usr/local/bin go install "github.com/tomnomnom/waybackurls@${WAYBACKURLS_VERSION}"; \
    rm -rf /root/go /root/.cache/go-build

# ------------------------------------------------------------
# Install Findomain from the upstream prebuilt release artifact
# ------------------------------------------------------------

RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) FINDOMAIN_ASSET="findomain-linux.zip" ;; \
      arm64) FINDOMAIN_ASSET="findomain-aarch64.zip" ;; \
      *) echo "Unsupported architecture for Findomain: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    rv-fetch "https://github.com/Findomain/Findomain/releases/download/${FINDOMAIN_VERSION}/${FINDOMAIN_ASSET}" /tmp/findomain.zip; \
    unzip -q /tmp/findomain.zip findomain -d /usr/local/bin/; \
    chmod 0755 /usr/local/bin/findomain; \
    /usr/local/bin/findomain --help >/dev/null; \
    rm -f /tmp/findomain.zip

RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) HURL_ARCH="x86_64-unknown-linux-gnu" ;; \
      arm64) HURL_ARCH="aarch64-unknown-linux-gnu" ;; \
      *) echo "Unsupported build architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    rv-fetch "https://github.com/Orange-OpenSource/hurl/releases/download/${HURL_VERSION}/hurl-${HURL_VERSION}-${HURL_ARCH}.tar.gz" /tmp/hurl.tar.gz; \
    tar -xzf /tmp/hurl.tar.gz -C /tmp; \
    install -m 0755 "/tmp/hurl-${HURL_VERSION}-${HURL_ARCH}/bin/hurl" /usr/local/bin/hurl; \
    rm -rf /tmp/hurl*

# ------------------------------------------------------------
# Install pinned testssl.sh release
# ------------------------------------------------------------

RUN set -eux; \
    rv-clone https://github.com/testssl/testssl.sh.git /opt/testssl "${TESTSSL_VERSION}"; \
    test -f /opt/testssl/testssl.sh; \
    rm -rf /opt/testssl/.git; \
    chmod 0755 /opt/testssl/testssl.sh

# ------------------------------------------------------------
# Download Nuclei templates at build time.
# The runtime container has no direct internet access, so templates
# must be baked into the image.
# ------------------------------------------------------------

RUN set -eux; \
    rv-clone https://github.com/projectdiscovery/nuclei-templates.git /opt/nuclei-templates "${NUCLEI_TEMPLATES_REF}"; \
    rm -rf /opt/nuclei-templates/.git /opt/nuclei-templates/.github; \
    test -n "$(find /opt/nuclei-templates -type f \( -name '*.yaml' -o -name '*.yml' \) -print -quit)"

# ------------------------------------------------------------
# Install BBOT in an isolated virtual environment
# ------------------------------------------------------------

RUN --mount=type=cache,target=/root/.cache/pip \
    python -m venv /opt/bbot-venv && \
    rv-retry 4 20 /opt/bbot-venv/bin/pip install --upgrade pip && \
    rv-retry 5 20 /opt/bbot-venv/bin/pip install bbot

# ------------------------------------------------------------
# Build RIFTAVYR application environment
# ------------------------------------------------------------

RUN python -m venv /opt/venv && \
    mkdir -p /opt/ms-playwright

ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md LICENSE MANIFEST.in requirements.txt install.py setup.cfg setup.py ./
COPY scripts/ops.py ./scripts/ops.py
COPY deploy/build-support/install-application.py /tmp/install-application.py
COPY src/ ./src/
COPY riftavyr_audit/ ./riftavyr_audit/
COPY config/ ./config/

ARG INSTALL_BROWSER=true

RUN --mount=type=cache,target=/root/.cache/pip \
    rv-retry 4 20 pip install --upgrade pip && \
    rv-retry 5 20 python /tmp/install-application.py --browser "${INSTALL_BROWSER}" && \
    python -m pip check && \
    if [ "${INSTALL_BROWSER}" = "true" ]; then \
      PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
        rv-retry 5 30 python -m playwright install chromium; \
    fi


# ============================================================
# AI ENGINE TOOLCHAIN (three extra build stages, build-only —
# none of these are the final image).
# ============================================================

# --- Rebuilt scanner tools (current Go toolchain) ----------------------------
# Rebuild these tools with current module dependencies to avoid known critical
# CVEs in the upstream release binaries. Cross-compiling on the build host keeps
# arm64 builds independent of emulation.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS tools-patched
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
ARG TARGETARCH
ENV CGO_ENABLED=0 GOOS=linux GOTOOLCHAIN=auto

# Usage: gobuild <name> <package@version> [module@fixed-version ...]
RUN printf '%s\n' '#!/bin/sh' 'set -eu' 'name=$1; pkg=$2; shift 2' \
      'work=$(mktemp -d); cd "$work"; go mod init build' \
      'rv-retry 4 20 go get "$pkg" "$@"' \
      'GOARCH="$TARGETARCH" go build -trimpath -ldflags="-s -w" -o "/out/bin/$name" "${pkg%@*}"' \
      > /usr/local/bin/gobuild && chmod 0755 /usr/local/bin/gobuild && mkdir -p /out/bin

RUN gobuild assetfinder github.com/tomnomnom/assetfinder@v0.1.1
RUN gobuild waybackurls github.com/tomnomnom/waybackurls@v0.1.0
RUN gobuild ffuf github.com/ffuf/ffuf/v2@v2.1.0
RUN gobuild gau github.com/lc/gau/v2/cmd/gau@v2.2.4
RUN gobuild subfinder github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.7
RUN gobuild httpx github.com/projectdiscovery/httpx/cmd/httpx@v1.6.9
RUN gobuild amass github.com/owasp-amass/amass/v4/cmd/amass@v4.2.0 \
      github.com/jackc/pgx/v5@v5.9.0
RUN gobuild nuclei github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.7 \
      github.com/getkin/kin-openapi@v0.144.0 github.com/go-git/go-git/v5@v5.13.0

# --- Go tools (Go 1.24 toolchain) --------------------------------------------
FROM golang:1.24-bookworm AS tools-go
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
COPY --from=net-helpers /etc/apt/apt.conf.d/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_HTTP_TIMEOUT=300 UV_HTTP_CONNECT_TIMEOUT=60 UV_HTTP_RETRIES=10 UV_LINK_MODE=copy

RUN rv-retry 4 20 apt-get update && rv-retry 4 20 apt-get install -y --no-install-recommends \
    build-essential libpcap-dev ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

# Newest tool releases can require a newer Go than this image ships (naabu needs >= 1.26).
# GOTOOLCHAIN=auto lets `go` download the exact toolchain a module asks for.
ENV GOBIN=/out/bin \
    GOTOOLCHAIN=auto
ARG NAABU_VERSION=2.3.7
ARG VULNX_VERSION=2.0.2
ARG GOSPIDER_VERSION=1.1.6
ARG INTERACTSH_VERSION=1.2.4
ARG GOVULNCHECK_VERSION=1.1.4
ARG KATANA_VERSION=1.1.0

RUN mkdir -p /out/bin && \
    CGO_ENABLED=1 rv-retry 4 20 go install github.com/projectdiscovery/katana/cmd/katana@v${KATANA_VERSION}

RUN CGO_ENABLED=1 rv-retry 4 20 go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v${NAABU_VERSION}

RUN CGO_ENABLED=0 rv-retry 4 20 go install github.com/projectdiscovery/vulnx/v2/cmd/vulnx@v${VULNX_VERSION}

RUN CGO_ENABLED=0 rv-retry 4 20 go install github.com/jaeles-project/gospider@v${GOSPIDER_VERSION}

RUN CGO_ENABLED=0 rv-retry 4 20 go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@v${INTERACTSH_VERSION} && \
    CGO_ENABLED=0 rv-retry 4 20 go install golang.org/x/vuln/cmd/govulncheck@v${GOVULNCHECK_VERSION}

RUN CGO_ENABLED=0 rv-retry 4 20 go install -ldflags "-X github.com/zricethezav/gitleaks/v8/version.Version=8.30.1" \
      github.com/zricethezav/gitleaks/v8@v8.30.1

# RIFTAVYR Evolution loop binary (used by security_analyzer.integrations.riftavyr_evolution).
COPY src/riftavyr_evolution/ /build/riftavyr_evolution/
RUN cd /build/riftavyr_evolution && CGO_ENABLED=0 rv-retry 4 20 go build -o /out/bin/raee-loop ./cmd/raee-loop

# --- Node tools and tree-sitter grammars -------------------------------------
FROM node:22-bookworm-slim AS tools-npm
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
COPY --from=net-helpers /etc/apt/apt.conf.d/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_HTTP_TIMEOUT=300 UV_HTTP_CONNECT_TIMEOUT=60 UV_HTTP_RETRIES=10 UV_LINK_MODE=copy

RUN rv-retry 4 20 apt-get update && rv-retry 4 20 apt-get install -y --no-install-recommends \
    git ca-certificates python3 make g++ \
    && rm -rf /var/lib/apt/lists/*

ENV NPM_CONFIG_PREFIX=/opt/npm-global
ARG RETIRE_VERSION=5.2.7
ARG ESLINT_VERSION=9.39.2
ARG JS_BEAUTIFY_VERSION=1.15.4
ARG JSHINT_VERSION=2.13.6
ARG AST_GREP_VERSION=0.39.5
ARG TREE_SITTER_VERSION=0.25.10
RUN --mount=type=cache,target=/root/.npm \
    mkdir -p /opt/npm-global && \
    npm config set fetch-retries 6 && npm config set fetch-retry-mintimeout 20000 && \
    npm config set fetch-retry-maxtimeout 120000 && npm config set fetch-timeout 300000 && \
    rv-retry 4 30 npm install -g retire@${RETIRE_VERSION} eslint@${ESLINT_VERSION} js-beautify@${JS_BEAUTIFY_VERSION} jshint@${JSHINT_VERSION} \
      @ast-grep/cli@${AST_GREP_VERSION} tree-sitter-cli@${TREE_SITTER_VERSION} agent-browser@0.26.0

RUN set -eux; \
    mkdir -p /opt/tree-sitter-parsers /opt/tree-sitter-config; \
    for repo in tree-sitter-java tree-sitter-javascript tree-sitter-python tree-sitter-go tree-sitter-bash tree-sitter-json tree-sitter-typescript; do \
      rv-clone "https://github.com/tree-sitter/${repo}.git" "/opt/tree-sitter-parsers/${repo}"; \
    done; \
    rv-clone https://github.com/tree-sitter-grammars/tree-sitter-yaml.git /opt/tree-sitter-parsers/tree-sitter-yaml; \
    ln -sfn /opt/tree-sitter-parsers/tree-sitter-typescript/typescript /opt/tree-sitter-parsers/tree-sitter-typescript-typescript; \
    ln -sfn /opt/tree-sitter-parsers/tree-sitter-typescript/tsx /opt/tree-sitter-parsers/tree-sitter-typescript-tsx; \
    printf '{"parser-directories":["/opt/tree-sitter-parsers"]}\n' > /opt/tree-sitter-config/config.json

# --- Python engine and supporting tools --------------------------------------
FROM python:3.12-slim-bookworm AS tools-builder
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
COPY --from=net-helpers /etc/apt/apt.conf.d/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_HTTP_TIMEOUT=300 UV_HTTP_CONNECT_TIMEOUT=60 UV_HTTP_RETRIES=10 UV_LINK_MODE=copy

ARG TARGETARCH
ARG TRIVY_VERSION=0.76.1
ARG TRIVY_SHA256_X86=c7cbe3137fb8a48a17574bede3dd6beb16742d1e9772929940fc90082c39d9c0
ARG TRIVY_SHA256_AARCH64=e174dff2a6dba5e3ae41f8d0537a6324405bd08132497340304c6b20e0f16a1f
ARG TRUFFLEHOG_VERSION=3.99.2
ARG OPENGREP_VERSION=1.31.0
ARG OPENGREP_SHA256_X86=dbbe3c2058dbe600c449a8ba22ea79a1643a6660658400090d0323a8d0d31147
ARG OPENGREP_SHA256_AARCH64=2b713a29a00237f85408b83002fc111db5b94c7fa8d263f0a93184a960655d9d
ARG OPENGREP_RULES_REF=f1d2b562b414783763fd02a6ed2736eaed622efa

ENV UV_PYTHON_INSTALL_DIR=/opt/uv-python \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_LINK_MODE=copy

RUN rv-retry 4 20 apt-get update && rv-retry 4 20 apt-get install -y --no-install-recommends \
    curl ca-certificates git tar unzip openssl \
    && rm -rf /var/lib/apt/lists/* \
    && rv-retry 4 20 pip install --no-cache-dir uv

RUN set -eux; \
    mkdir -p /opt/riftavyr-tools/bin; \
    rv-clone https://github.com/aravind0x7/JS-Snooper.git /opt/riftavyr-tools/JS-Snooper; \
    rv-clone https://github.com/xchopath/jsniper.sh.git /opt/riftavyr-tools/jsniper.sh; \
    rv-clone https://github.com/ticarpi/jwt_tool.git /opt/riftavyr-tools/jwt_tool; \
    chmod +x /opt/riftavyr-tools/JS-Snooper/js_snooper.sh /opt/riftavyr-tools/jsniper.sh/jsniper.sh /opt/riftavyr-tools/jwt_tool/jwt_tool.py

RUN --mount=type=cache,target=/root/.cache/uv \
    uv venv --clear /opt/riftavyr-tools-venv --python 3.12 && \
    rv-retry 5 20 uv pip install --python /opt/riftavyr-tools-venv/bin/python \
      arjun dirsearch "setuptools<81" wafw00f bandit wapiti3 sqlmap \
      checkov semgrep \
      requests httpx beautifulsoup4 lxml pyjwt cryptography && \
    rv-retry 5 20 uv pip install --python /opt/riftavyr-tools-venv/bin/python -r /opt/riftavyr-tools/jwt_tool/requirements.txt && \
    printf '#!/bin/sh\nexec /opt/riftavyr-tools-venv/bin/python /opt/riftavyr-tools/jwt_tool/jwt_tool.py "$@"\n' > /opt/riftavyr-tools/bin/jwt_tool && \
    chmod 0755 /opt/riftavyr-tools/bin/jwt_tool

RUN --mount=type=cache,target=/root/.cache/uv \
    rv-retry 4 30 uv venv --clear /opt/theharvester-venv --python 3.14 && \
    rv-retry 5 20 uv pip install --python /opt/theharvester-venv/bin/python \
      "git+https://github.com/laramies/theHarvester.git" && \
    test -x /opt/theharvester-venv/bin/theHarvester

RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) T_ARCH="64bit";  T_SHA="${TRIVY_SHA256_X86}" ;; \
      arm64) T_ARCH="ARM64";  T_SHA="${TRIVY_SHA256_AARCH64}" ;; \
      *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    rv-fetch "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${T_ARCH}.tar.gz" /tmp/trivy.tgz; \
    echo "${T_SHA}  /tmp/trivy.tgz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tgz -C /tmp trivy; \
    install -m 0755 /tmp/trivy /usr/local/bin/trivy; \
    rm -f /tmp/trivy /tmp/trivy.tgz

RUN set -eux; \
    rv-fetch "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${TARGETARCH}.tar.gz" /tmp/th.tgz; \
    rv-fetch "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_checksums.txt" /tmp/th_checksums.txt; \
    grep " trufflehog_${TRUFFLEHOG_VERSION}_linux_${TARGETARCH}.tar.gz$" /tmp/th_checksums.txt > /tmp/th.sha256; \
    sed -i 's| trufflehog_.*\.tar\.gz| th.tgz|' /tmp/th.sha256; \
    (cd /tmp && sha256sum -c th.sha256); \
    tar -xzf /tmp/th.tgz -C /usr/local/bin trufflehog; \
    chmod 0755 /usr/local/bin/trufflehog; \
    rm -f /tmp/th.tgz

RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) O_ARCH="x86";     O_SHA="${OPENGREP_SHA256_X86}" ;; \
      arm64) O_ARCH="aarch64"; O_SHA="${OPENGREP_SHA256_AARCH64}" ;; \
      *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    rv-fetch "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_manylinux_${O_ARCH}" /tmp/opengrep; \
    echo "${O_SHA}  /tmp/opengrep" | sha256sum -c -; \
    install -m 0755 /tmp/opengrep /usr/local/bin/opengrep; \
    rm -f /tmp/opengrep; \
    mkdir -p /opt/opengrep-rules; \
    rv-fetch "https://codeload.github.com/opengrep/opengrep-rules/tar.gz/${OPENGREP_RULES_REF}" /tmp/og-rules.tgz; \
    tar -xz --strip-components=1 -C /opt/opengrep-rules -f /tmp/og-rules.tgz; \
    rm -f /tmp/og-rules.tgz; \
    cd /opt/opengrep-rules; \
    rm -rf .github scripts stats; \
    find . -maxdepth 1 -type f ! -name LICENSE -delete; \
    find . -mindepth 2 -type f \( ! \( -name '*.yaml' -o -name '*.yml' \) -o -name '*.test.yaml' -o -name '*.test.yml' -o -name '.*' \) -delete; \
    grep -rlZ 'license: proprietary' . | xargs -0 -r rm -f; \
    find . -type d -empty -delete; \
    chmod -R a+rX /opt/opengrep-rules
COPY config/sast/rules/ /tmp/riftavyr-rules/
RUN mkdir -p /opt/opengrep-rules/riftavyr && cp -r /tmp/riftavyr-rules/. /opt/opengrep-rules/riftavyr/ && chmod -R a+rX /opt/opengrep-rules/riftavyr

# --- Java tools: jadx + apktool (mobile analysis) ---------------------------
FROM eclipse-temurin:17-jre-noble AS tools-java
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
COPY --from=net-helpers /etc/apt/apt.conf.d/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_HTTP_TIMEOUT=300 UV_HTTP_CONNECT_TIMEOUT=60 UV_HTTP_RETRIES=10 UV_LINK_MODE=copy
ARG JADX_VERSION=1.5.1
ARG APKTOOL_VERSION=2.11.1
RUN rv-retry 4 20 apt-get update && rv-retry 4 20 apt-get install -y --no-install-recommends curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rv-fetch "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" /tmp/jadx.zip \
    && unzip -q /tmp/jadx.zip -d /opt/jadx \
    && mkdir -p /opt/riftavyr-tools/bin \
    && rv-fetch "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" /opt/apktool.jar \
    && printf '#!/bin/sh\nexec java -jar /opt/apktool.jar "$@"\n' > /opt/riftavyr-tools/bin/apktool \
    && chmod 0755 /opt/riftavyr-tools/bin/apktool /opt/jadx/bin/jadx \
    && rm -f /tmp/jadx.zip

# ============================================================
# RUNTIME STAGE — this is the image that ships. It must be its
# own stage so the final image only contains what is copied in
# below, not the build toolchains (curl, git, go, node-gyp, uv,
# apt build-essential, etc.) used by the stages above.
#
# FIX: this FROM line was missing. Without it, every instruction
# below silently continued inside the `tools-builder` stage, so
# the shipped image was actually a Python-build image with the
# scanner venv copied in — but PATH never pointed at it, so the
# `riftavyr` entrypoint could not be found at container start.
# ============================================================
FROM python:3.12-slim-bookworm AS runtime
COPY --from=net-helpers /usr/local/bin/ /usr/local/bin/
COPY --from=net-helpers /etc/apt/apt.conf.d/80-riftavyr-network /etc/apt/apt.conf.d/80-riftavyr-network
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_HTTP_TIMEOUT=300 UV_HTTP_CONNECT_TIMEOUT=60 UV_HTTP_RETRIES=10 UV_LINK_MODE=copy

RUN rv-retry 4 20 apt-get update && rv-retry 4 20 apt-get install -y --no-install-recommends \
    bash git \
    curl jq ripgrep parallel netcat-openbsd file less libpcap0.8 \
    dnsrecon tcptraceroute hydra tshark john hashcat perl libnet-ssleay-perl \
    ruby ruby-dev build-essential libcurl4-openssl-dev libxml2-dev libxslt1-dev zlib1g-dev \
    libatomic1 \
    libpango-1.0-0 libpangoft2-1.0-0 libcairo2 libgdk-pixbuf-2.0-0 shared-mime-info \
    ca-certificates \
    dnsutils \
    whois \
    nmap \
    whatweb \
    openssl \
    p7zip-full \
    libssl-dev \
    unzip \
    procps \
    xxd \
    bsdextrautils \
    && rv-retry 4 20 gem install wpscan --no-document \
    && rm -rf /var/lib/apt/lists/*

ARG INSTALL_BROWSER=true

# ------------------------------------------------------------
# Create non-root scanner user
# ------------------------------------------------------------

RUN groupadd --gid 1000 scanner && \
    useradd --uid 1000 \
      --gid 1000 \
      --create-home \
      --shell /bin/bash scanner && \
    mkdir -p /app/output /home/scanner/.local/share/riftavyr /app/config && \
    chown -R scanner:scanner /app /home/scanner

# ------------------------------------------------------------
# Copy application and security tools from the builder stage
# ------------------------------------------------------------

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/ms-playwright /opt/ms-playwright
COPY --from=builder /opt/bbot-venv /opt/bbot-venv
COPY --from=builder /opt/testssl /opt/testssl
COPY --from=builder --chown=scanner:scanner /opt/nuclei-templates /opt/nuclei-templates

COPY --from=tools-patched /out/bin/nuclei /usr/local/bin/nuclei
COPY --from=tools-patched /out/bin/subfinder /usr/local/bin/subfinder
COPY --from=tools-patched /out/bin/httpx /usr/local/bin/httpx
COPY --from=tools-patched /out/bin/ffuf /usr/local/bin/ffuf
COPY --from=tools-patched /out/bin/gau /usr/local/bin/gau
COPY --from=builder /usr/local/bin/feroxbuster /usr/local/bin/feroxbuster
COPY --from=tools-patched /out/bin/amass /usr/local/bin/amass
COPY --from=tools-patched /out/bin/assetfinder /usr/local/bin/assetfinder
COPY --from=tools-patched /out/bin/waybackurls /usr/local/bin/waybackurls
COPY --from=builder /usr/local/bin/findomain /usr/local/bin/findomain
COPY --from=builder /usr/local/bin/hurl /usr/local/bin/hurl

COPY --chown=scanner:scanner config/ /app/config/

# ------------------------------------------------------------
# Configure tool aliases and browser dependencies
# ------------------------------------------------------------

RUN ln -sf /usr/local/bin/httpx /usr/local/bin/httpx-toolkit && \
    ln -sf /opt/bbot-venv/bin/bbot /usr/local/bin/bbot && \
    ln -sf /opt/testssl/testssl.sh /usr/local/bin/testssl.sh && \
    if [ "${INSTALL_BROWSER}" = "true" ]; then \
      /opt/venv/bin/python -m playwright install-deps chromium && \
      chown -R scanner:scanner /opt/ms-playwright; \
    fi

# ------------------------------------------------------------
# AI engine and its tools (now a real cross-stage copy, not a
# self-copy, because `tools-builder` and `runtime` are separate
# stages).
# ------------------------------------------------------------

RUN rv-clone https://github.com/sullo/nikto.git /opt/nikto 2.5.0 \
    && printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto \
    && rm -rf /opt/nikto/.git /var/lib/apt/lists/*

COPY --from=tools-builder /opt/uv-python /opt/uv-python
COPY --from=tools-builder /opt/riftavyr-tools-venv /opt/riftavyr-tools-venv
COPY --from=tools-builder /opt/theharvester-venv /opt/theharvester-venv
COPY --from=tools-builder /opt/riftavyr-tools /opt/riftavyr-tools
COPY --from=tools-builder /opt/opengrep-rules /opt/opengrep-rules
# Reserved CA bundle location; custom trust roots must be mounted explicitly.
RUN mkdir -p /opt/riftavyr-certs && chown scanner:scanner /opt/riftavyr-certs
COPY --from=tools-builder /usr/local/bin/trivy /usr/local/bin/trufflehog /usr/local/bin/opengrep /usr/local/bin/
COPY --from=tools-java /opt/java/openjdk /opt/java/openjdk
COPY --from=tools-java /opt/jadx /opt/jadx
COPY --from=tools-java /opt/apktool.jar /opt/apktool.jar
COPY --from=tools-java /opt/riftavyr-tools/bin/apktool /opt/riftavyr-tools/bin/apktool
COPY --from=tools-go /out/bin/ /usr/local/bin/
COPY --from=tools-npm /usr/local/bin/node /usr/local/bin/node
COPY --from=tools-npm /opt/npm-global /opt/npm-global
COPY --from=tools-npm /opt/tree-sitter-parsers /opt/tree-sitter-parsers
COPY --from=tools-npm /opt/tree-sitter-config /opt/tree-sitter-config

RUN set -eux; \
    for t in arjun dirsearch wafw00f bandit wapiti sqlmap checkov semgrep; do \
      ln -sf "/opt/riftavyr-tools-venv/bin/${t}" "/usr/local/bin/${t}"; \
    done; \
    ln -sf /opt/theharvester-venv/bin/theHarvester /usr/local/bin/theHarvester; \
    ln -sf /opt/java/openjdk/bin/java /usr/local/bin/java; \
    ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx; \
    ln -sf /opt/riftavyr-tools/bin/apktool /usr/local/bin/apktool; \
    ln -sf /opt/riftavyr-tools/bin/jwt_tool /usr/local/bin/jwt_tool; \
    ln -sf /opt/riftavyr-tools/JS-Snooper/js_snooper.sh /usr/local/bin/js_snooper; \
    ln -sf /opt/riftavyr-tools/jsniper.sh/jsniper.sh /usr/local/bin/jsniper; \
    CH="$(find /opt/ms-playwright -type f -name chrome ! -path '*headless*' 2>/dev/null | head -n 1)"; \
    if [ -n "${CH}" ]; then ln -sf "${CH}" /usr/local/bin/chromium; fi

# FIX: /opt/venv/bin was missing from PATH. Without it, `riftavyr`
# (installed by `pip install` into /opt/venv) cannot be found by
# ENTRYPOINT ["riftavyr"], and the container fails on every run.
# AGENT_BROWSER_EXECUTABLE_PATH is only dereferenced when a browser tool runs;
# the /usr/local/bin/chromium symlink it points at is created above only when
# INSTALL_BROWSER=true. Release images must be built with INSTALL_BROWSER=true.
ENV RIFTAVYR_IMAGE_BROWSER="${INSTALL_BROWSER}" \
    PATH="/opt/venv/bin:/opt/npm-global/bin:$PATH" \
    PLAYWRIGHT_BROWSERS_PATH="/opt/ms-playwright" \
    TREE_SITTER_DIR="/opt/tree-sitter-config" \
    AGENT_BROWSER_EXECUTABLE_PATH="/usr/local/bin/chromium" \
    AGENT_BROWSER_ARGS="--no-first-run,--no-default-browser-check,--lang=en-US" \
    AGENT_BROWSER_SCREENSHOT_DIR="/tmp/agent-browser-screenshots" \
    AGENT_BROWSER_IDLE_TIMEOUT_MS="180000"

# ------------------------------------------------------------
# Final container configuration
# ------------------------------------------------------------

WORKDIR /app

# Python side of R-AEE; published images and release bundles have no source mount.
COPY src/riftavyr_evolution/ /app/src/riftavyr_evolution/

# Build-time network helpers are not needed at runtime.
RUN rm -f /usr/local/bin/rv-retry /usr/local/bin/rv-fetch /usr/local/bin/rv-clone \
          /etc/apt/apt.conf.d/80-riftavyr-network

RUN mkdir -p /home/scanner && chown scanner:scanner /home/scanner
USER scanner

VOLUME ["/app/output", "/home/scanner/.local/share/riftavyr"]


ENTRYPOINT ["riftavyr"]

CMD ["--help"]

