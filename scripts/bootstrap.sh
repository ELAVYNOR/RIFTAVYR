#!/usr/bin/env sh
# RIFTAVYR bootstrap: one entry point to install, verify and update RIFTAVYR.
#
#   scripts/bootstrap.sh docker    Build/pull the Docker image, prepare storage, start the stack
#   scripts/bootstrap.sh native    Create .venv, install RIFTAVYR, provision tools, run doctor
#   scripts/bootstrap.sh verify    Validate the installation (auto-detects native or Docker)
#   scripts/bootstrap.sh update    Fast-forward the checkout and refresh the install
#   scripts/bootstrap.sh install-release  Install a checksum-verified published bundle
#   scripts/bootstrap.sh setup-dev        Compatibility alias for the Docker installer
#   scripts/bootstrap.sh prepare-storage  Prepare UID 1000-owned bind-mount storage
#
# Environment:
#   RIFTAVYR_PROFILE      core-only | browser-enabled | python-runtime | full-scanner
#   RIFTAVYR_SKIP_TOOLS   set to 1 to skip system scanner-tool provisioning in native mode
#   RIFTAVYR_PYTHON       python interpreter to use for native mode (default: python3)
set -eu

ROOT_DIR=$(CDPATH= cd -- "${0%/*}/.." && pwd)
cd "$ROOT_DIR"
. "$ROOT_DIR/scripts/docker-common.sh"

PROFILE=${RIFTAVYR_PROFILE:-full-scanner}
PYTHON=${RIFTAVYR_PYTHON:-python3}
VENV="$ROOT_DIR/.venv"

say()  { printf '[riftavyr] %s\n' "$*"; }
warn() { printf '[riftavyr] WARNING: %s\n' "$*" >&2; }
die()  { printf '[riftavyr] ERROR: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
    sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

case "$PROFILE" in
    core-only|browser-enabled|python-runtime|full-scanner) ;;
    *) die "RIFTAVYR_PROFILE must be core-only, browser-enabled, python-runtime or full-scanner (got: $PROFILE)" ;;
esac

prepare_docker_storage() {
    # Bind-mounted directories must be owned by the container user (UID 1000).
    if [ "$(id -u)" -eq 0 ] || [ "$(id -u)" -eq 1000 ]; then
        sh scripts/bootstrap.sh prepare-storage
    elif have sudo; then
        say "using sudo to give the container user (UID 1000) ownership of output/ and QR upgradation/"
        sudo sh scripts/bootstrap.sh prepare-storage
    else
        die "run as root or UID 1000, or install sudo, so bind-mounted storage can be prepared"
    fi
}

link_docker_launcher() {
    mkdir -p "$HOME/.local/bin"
    launcher="$HOME/.local/bin/riftavyr"
    if [ -e "$launcher" ] || [ -L "$launcher" ]; then
        if [ "$(readlink "$launcher" 2>/dev/null || :)" != "$ROOT_DIR/scripts/riftavyr-docker.sh" ]; then
            warn "Existing riftavyr command preserved; use sh scripts/riftavyr-docker.sh for Docker."
        fi
    else
        ln -s "$ROOT_DIR/scripts/riftavyr-docker.sh" "$launcher"
    fi
    case ":$PATH:" in
        *":$HOME/.local/bin:"*) ;;
        *) warn "add \$HOME/.local/bin to PATH to use the 'riftavyr' launcher" ;;
    esac
}

cmd_docker() {
    docker_prerequisites
    docker_prepare_config
    prepare_docker_storage
    docker_prepare_image
    docker_start
    link_docker_launcher
    say "Docker services healthy. Next: sh scripts/riftavyr-docker.sh doctor"
}

python_ok() {
    "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null
}

cmd_native() {
    have "$PYTHON" || die "$PYTHON not found. Install Python 3.11 or newer."
    python_ok || die "Python 3.11 or newer is required."
    if [ "$("$PYTHON" -c 'import sys; print(int(sys.prefix != sys.base_prefix))')" = "1" ]; then
        native_python="$PYTHON"
    else
        "$PYTHON" -c 'import venv, ensurepip' 2>/dev/null || die "Python venv/ensurepip is missing."
        if [ ! -x "$VENV/bin/python" ]; then
            say "creating virtual environment in .venv"
            "$PYTHON" -m venv "$VENV"
        fi
        native_python="$VENV/bin/python"
    fi
    if [ "${RIFTAVYR_SKIP_TOOLS:-0}" = "1" ]; then
        warn "RIFTAVYR_SKIP_TOOLS=1 requests Python dependencies only; full installation is not verified."
        "$native_python" "$ROOT_DIR/install.py" --profile python-runtime --packages-only --yes
        return
    fi
    if [ -n "${RIFTAVYR_PROFILE:-}" ]; then
        "$native_python" "$ROOT_DIR/install.py" --profile "$PROFILE" --yes
    else
        "$native_python" "$ROOT_DIR/install.py" --yes
    fi
}

native_installed_python() {
    if have "$PYTHON" && "$PYTHON" -c 'import sys; from importlib.metadata import version; sys.exit(1) if sys.prefix == sys.base_prefix else version("riftavyr-scanner")' 2>/dev/null; then
        printf '%s\n' "$PYTHON"
    elif [ -x "$VENV/bin/riftavyr" ] && [ -x "$VENV/bin/python" ]; then
        printf '%s\n' "$VENV/bin/python"
    else
        return 1
    fi
}

detect_mode() {
    if native_installed_python >/dev/null; then echo native
    elif have docker && docker compose ps -q security-analyzer 2>/dev/null | grep -q .; then echo docker
    else echo none
    fi
}

cmd_verify() {
    case "$(detect_mode)" in
        native)
            native_python=$(native_installed_python)
            native_profile=${RIFTAVYR_PROFILE:-$("$native_python" -c 'from security_analyzer.core.installer.cli_install import default_profile; print(default_profile())')}
            "$native_python" -m security_analyzer.cli doctor --native --profile "$native_profile"
            ;;
        docker) docker compose exec -T security-analyzer riftavyr doctor --profile "$PROFILE" ;;
        *) die "no RIFTAVYR installation found. Run: scripts/bootstrap.sh native   or   scripts/bootstrap.sh docker" ;;
    esac
}

cmd_update() {
    if [ -d .git ] && have git; then
        say "fast-forwarding checkout"
        git pull --ff-only
    else
        warn "not a git checkout; skipping source update"
    fi
    case "$(detect_mode)" in
        native)
            PYTHON=$(native_installed_python)
            cmd_native
            ;;
        docker)
            cmd_docker
            ;;
        *) die "no RIFTAVYR installation found to update" ;;
    esac
    say "update complete"
}


cmd_prepare_storage() {
    SCANNER_UID=1000
    SCANNER_GID=1000
    # Creates every directory docker-compose.yml bind-mounts read-write into the scanner container.
    # If one is missing, Docker creates it root-owned and the non-root scanner cannot write to it.

    for directory in "$ROOT_DIR/output" "$ROOT_DIR/QR upgradation"; do
        [ ! -L "$directory" ] || die "refusing symlinked storage: $directory"
    done

    if [ "$(id -u)" -eq 0 ]; then
        install -d -m 0700 -o "$SCANNER_UID" -g "$SCANNER_GID" \
            "$ROOT_DIR/output" "$ROOT_DIR/QR upgradation"
    else
        if [ "$(id -u)" -ne "$SCANNER_UID" ]; then
            echo "Run with sudo so bind-mounted directories are owned by container UID ${SCANNER_UID}." >&2
            exit 1
        fi
        install -d -m 0700 "$ROOT_DIR/output" "$ROOT_DIR/QR upgradation"
    fi

    printf 'Prepared private Docker storage directories:\n'
    printf '  %s/output (UID:GID %s:%s, mode 0700)\n' "$ROOT_DIR" "$SCANNER_UID" "$SCANNER_GID"
    printf '  %s/QR upgradation (UID:GID %s:%s, mode 0700)\n' "$ROOT_DIR" "$SCANNER_UID" "$SCANNER_GID"
}

[ $# -ge 1 ] || usage 1
case "$1" in
    prepare-storage) cmd_prepare_storage ;;
    setup-dev) cmd_docker ;;
    install-release) shift; exec /bin/sh "$ROOT_DIR/scripts/install.sh" "$@" ;;
    docker|docker-update) cmd_docker ;;
    native) cmd_native ;;
    verify) cmd_verify ;;
    update) cmd_update ;;
    -h|--help|help) usage 0 ;;
    *) usage 1 ;;
esac
