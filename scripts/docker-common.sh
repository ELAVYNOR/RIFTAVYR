#!/usr/bin/env sh
# Shared installation/startup helpers. Source from the repository root.

docker_install_error() {
    printf '[riftavyr] ERROR: %s\n' "$*" >&2
    return 1
}

docker_prerequisites() {
    command -v docker >/dev/null 2>&1 || {
        docker_install_error "Install Docker first: https://docs.docker.com/engine/install/"
        return 1
    }
    docker compose version >/dev/null 2>&1 || {
        docker_install_error "Docker Compose v2 is required."
        return 1
    }
    docker info >/dev/null 2>&1 || {
        docker_install_error "Docker daemon is not reachable."
        return 1
    }
}

docker_prepare_config() (
    umask 077
    for path in .env riftavyr.yaml config config/intel-scope.yaml; do
        if [ -L "$path" ]; then
            docker_install_error "Refusing symlinked configuration: $path"
            exit 1
        fi
    done
    if [ ! -d config ]; then
        mkdir -m 0755 config
    fi
    if [ ! -e .env ]; then
        if [ -f .env.example ] && [ ! -L .env.example ]; then
            (set -C; cat .env.example > .env) || exit 1
        else
            (set -C; : > .env) || exit 1
        fi
    fi
    [ -f .env ] || exit 1
    chmod 600 .env
    if [ ! -e riftavyr.yaml ]; then
        (umask 022; set -C; printf '%s\n' '{}' > riftavyr.yaml) || exit 1
    fi
    [ -f riftavyr.yaml ] && [ -f config/intel-scope.yaml ] || {
        docker_install_error "Required Docker configuration is missing or not a regular file."
        exit 1
    }
    # Proxy containers run as UID 1000 and must read the passive-intel policy.
    if [ ! -r config/intel-scope.yaml ]; then
        docker_install_error "Cannot read config/intel-scope.yaml."
        exit 1
    fi
)

docker_prepare_image() {
    docker compose config --quiet || return 1
    if [ "${RIFTAVYR_DOCKER_USE_PUBLISHED:-0}" = 1 ] || [ ! -f pyproject.toml ]; then
        docker compose pull security-analyzer || {
            [ -f pyproject.toml ] || {
                docker_install_error "Published image unavailable; use a source checkout to build."
                return 1
            }
            docker compose build security-analyzer
        }
    else
        docker compose build security-analyzer
    fi
}

docker_start() {
    wait_seconds=${RIFTAVYR_DOCKER_WAIT_TIMEOUT:-600}
    case "$wait_seconds" in
        ''|0|*[!0-9]*) docker_install_error "Invalid RIFTAVYR_DOCKER_WAIT_TIMEOUT."; return 1 ;;
    esac
    docker compose config --quiet || return 1
    docker compose up -d --no-build --pull never --wait --wait-timeout "$wait_seconds" || {
        docker compose ps >&2 || :
        docker_install_error "Services did not become healthy. Check docker compose logs."
        return 1
    }
}
