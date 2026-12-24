#!/usr/bin/env sh
set -eu
umask 077

VERSION=${RIFTAVYR_VERSION:-DEFAULT_RELEASE_TAG}
case "$VERSION" in
    DEFAULT_RELEASE_TAG|latest) VERSION=latest; BASE=https://github.com/ELAVYNOR/RIFTAVYR/releases/latest/download ;;
    *[!a-zA-Z0-9._-]*|'') echo "Invalid release tag." >&2; exit 1 ;;
    *) BASE="https://github.com/ELAVYNOR/RIFTAVYR/releases/download/$VERSION" ;;
esac
DEST=${RIFTAVYR_HOME:-"$HOME/.riftavyr"}

command -v docker >/dev/null 2>&1 || { echo "Install Docker first." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker Compose v2 required." >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "curl is required." >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "Python 3 is required." >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
curl -fsSL --retry 3 -o "$tmp/riftavyr-bundle.tar.gz" "$BASE/riftavyr-bundle.tar.gz"
curl -fsSL --retry 3 -o "$tmp/riftavyr-bundle.sha256" "$BASE/riftavyr-bundle.sha256"
python3 - "$tmp" "$DEST" <<'PY'
import hashlib
import pathlib
import sys
import tarfile

source, destination = map(pathlib.Path, sys.argv[1:])
archive = source / "riftavyr-bundle.tar.gz"
expected = (source / "riftavyr-bundle.sha256").read_text().split()
with archive.open("rb") as handle:
    actual = hashlib.file_digest(handle, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else None
if actual is None:
    digest = hashlib.sha256()
    with archive.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
if len(expected) != 2 or expected[1].lstrip("*") != archive.name or actual.lower() != expected[0].lower():
    raise SystemExit("Checksum mismatch. Aborting before extraction.")
upgrade = destination.exists() or destination.is_symlink()
if upgrade and (destination.is_symlink() or not (destination / "docker-compose.yml").is_file()
                or not (destination / "scripts/docker-common.sh").is_file()):
    raise SystemExit("Destination exists and is not a RIFTAVYR install; choose another RIFTAVYR_HOME.")
with tarfile.open(archive, "r:gz") as bundle:
    members = bundle.getmembers()
    selected = []
    for member in members:
        name = pathlib.PurePosixPath(member.name)
        if name.is_absolute() or ".." in name.parts or not (member.isfile() or member.isdir()):
            raise SystemExit("Unsafe release archive member.")
        target = destination.joinpath(*name.parts)
        if any(destination.joinpath(*name.parts[:i]).is_symlink() for i in range(1, len(name.parts) + 1)):
            raise SystemExit(f"Refusing to write through a symlink: {target}")
        # Settings the user may have edited are kept; new files are still added.
        kept = str(name) == "riftavyr.yaml" or name.parts[:1] == ("config",)
        if not (kept and target.exists()):
            member.mode &= 0o755
            selected.append(member)
    destination.mkdir(parents=True, exist_ok=upgrade)
    bundle.extractall(destination, members=selected)
PY
cd "$DEST"
# Tags are published by the image-release workflow without the leading v.
case "$VERSION" in v*) RIFTAVYR_VERSION=${VERSION#v} ;; *) RIFTAVYR_VERSION=$VERSION ;; esac
export RIFTAVYR_VERSION
python3 - "$RIFTAVYR_VERSION" <<'PY'
import os
import pathlib
import sys

env = pathlib.Path(".env")
if env.is_symlink():
    raise SystemExit("Refusing symlinked .env")
lines = env.read_text().splitlines() if env.exists() else []
lines = [line for line in lines if not line.startswith("RIFTAVYR_VERSION=")]
lines.append(f"RIFTAVYR_VERSION={sys.argv[1]}")
with os.fdopen(os.open(env, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
    handle.write("\n".join(lines) + "\n")
PY
RIFTAVYR_DOCKER_USE_PUBLISHED=1 sh scripts/bootstrap.sh docker
printf '\n[riftavyr] Installed in %s\n[riftavyr] Next: cd "%s" && sh scripts/riftavyr-docker.sh init\n' "$DEST" "$DEST"
