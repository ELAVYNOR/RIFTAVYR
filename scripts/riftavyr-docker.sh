#!/usr/bin/env sh
# Run RIFTAVYR inside the Docker container from any directory:  riftavyr /u https://site/
set -eu
SCRIPT=$(readlink -f "$0")
ROOT=$(CDPATH= cd -- "$(dirname -- "$SCRIPT")/.." && pwd)
cd "$ROOT"
. "$ROOT/scripts/docker-common.sh"


run_host_scoped_exec() {
    tmp=$(mktemp "$ROOT/scripts/.scoped-exec.XXXXXX")
    trap 'rm -f "$tmp"' EXIT HUP INT TERM
    cat > "$tmp" <<'RIFTAVYR_SCOPED_EXEC'
#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "${EUID}" -eq 0 ]]; then
    echo "[ERROR] Do not run the analyzer as root." >&2
    exit 1
fi
APP_UID="$(id -u)"
if ! nft list chain inet security_analyzer_guard output 2>/dev/null \
    | grep -Fq "meta skuid ${APP_UID}"; then
    echo "[ERROR] No egress firewall rule found for UID ${APP_UID}." >&2
    exit 1
fi
if ! systemctl is-active --quiet security-analyzer-proxy; then
    echo "[ERROR] Scope-aware proxy is not running." >&2
    exit 1
fi
python3 - <<'PYTEST'
import socket
with socket.create_connection(("127.0.0.1", 3128), timeout=3):
    pass
PYTEST
export SECURITY_ANALYZER_PROXY="http://127.0.0.1:3128"
export SECURITY_ANALYZER_EGRESS_ENFORCED="1"
export HTTP_PROXY="${SECURITY_ANALYZER_PROXY}"
export HTTPS_PROXY="${SECURITY_ANALYZER_PROXY}"
export ALL_PROXY="${SECURITY_ANALYZER_PROXY}"
export http_proxy="${HTTP_PROXY}"
export https_proxy="${HTTPS_PROXY}"
export all_proxy="${ALL_PROXY}"
export NO_PROXY="localhost,127.0.0.1,::1"
export no_proxy="${NO_PROXY}"
if [[ "$#" -eq 0 ]]; then
    echo "[ERROR] Supply the security-analyzer command and arguments." >&2
    exit 2
fi
exec "$@"
RIFTAVYR_SCOPED_EXEC
    chmod 700 "$tmp"
    "$tmp" "$@"
    status=$?
    rm -f "$tmp"
    trap - EXIT HUP INT TERM
    return "$status"
}

if [ "${1:-}" = "host-scoped-exec" ]; then
    shift
    run_host_scoped_exec "$@"
    exit $?
fi

if [ "${1:-}" = "init" ]; then
    shift
    exec python3 "$ROOT/scripts/ops.py" riftavyr-init "$@"
fi

case "${1:-}" in
    up) shift
        if [ "$#" -eq 0 ]; then
            docker_prerequisites
            docker_start
        else
            docker compose up -d --wait "$@"
        fi
        exit $?
        ;;
    down) shift; exec docker compose down "$@" ;;
    update) shift; exec sh "$ROOT/scripts/bootstrap.sh" docker-update "$@" ;;
    logs) shift; exec docker compose logs -f "$@" ;;
esac

# Derive the proxy target directly from the explicit CLI URL. No scope.yaml is
# created, read, or required. The proxy limits traffic to this target and its
# subdomains through the target context initialized from the CLI URL.
TARGET=
PREV=
for ARG in "$@"; do
    case "$PREV" in
        -u|--target|/u) TARGET=$ARG ;;
    esac
    case "$ARG" in
        --target=*) TARGET=${ARG#--target=} ;;
        http://*|https://*) if [ -z "$TARGET" ]; then TARGET=$ARG; fi ;;
    esac
    PREV=$ARG
done
if [ -n "$TARGET" ]; then
    export RIFTAVYR_ASSESSMENT_TARGET="$TARGET"
fi

# The Agent SDK runs in a separate, minimal sandbox image. Build it locally when
# absent; it is never pulled from an untrusted registry. Docker daemon access for
# --agents on remains an explicit opt-in via the agent-runtime compose override.
# This check used to exist only in deploy/riftavyr-docker.sh; it is now in the one
# canonical script so the README's symlinked `riftavyr` command always has it.
# Rebuild when absent or when deploy/sandbox/Dockerfile is newer than the
# image (the tag stays riftavyr-sandbox:py312 to match RIFTAVYR_AGENT_IMAGE).
SANDBOX_STALE=true
if docker image inspect riftavyr-sandbox:py312 >/dev/null 2>&1; then
    IMG_EPOCH=$(date -d "$(docker image inspect --format '{{.Created}}' riftavyr-sandbox:py312)" +%s 2>/dev/null || echo 0)
    FILE_EPOCH=$(stat -c %Y "$ROOT/deploy/sandbox/Dockerfile" 2>/dev/null || echo 0)
    if [ "$FILE_EPOCH" -le "$IMG_EPOCH" ]; then SANDBOX_STALE=false; fi
fi
if [ "$SANDBOX_STALE" = true ]; then
    echo "[riftavyr] Building the minimal agent sandbox image..." >&2
    docker compose --profile sandbox-build build agent-sandbox-image >&2
fi

# Reconcile the stack on every URL-based invocation so the egress proxy is
# recreated with the current target, including when the stack was already up.
if [ -n "$TARGET" ] || ! docker compose ps --status running --services 2>/dev/null | grep -qx "security-analyzer"; then
    echo "[riftavyr] Starting or updating containers for the supplied target..." >&2
    docker_start >&2
fi

exec docker compose exec security-analyzer riftavyr "$@"