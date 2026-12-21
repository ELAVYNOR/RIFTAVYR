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
if destination.exists() or destination.is_symlink():
    raise SystemExit("Destination already exists; use the installed updater or choose a new RIFTAVYR_HOME.")
with tarfile.open(archive, "r:gz") as bundle:
    members = bundle.getmembers()
    for member in members:
        name = pathlib.PurePosixPath(member.name)
        if name.is_absolute() or ".." in name.parts or not (member.isfile() or member.isdir()):
            raise SystemExit("Unsafe release archive member.")
    destination.mkdir(parents=True, exist_ok=False)
    for member in members:
        member.mode &= 0o755
    bundle.extractall(destination, members=members)
PY
cd "$DEST"
# Tags are published by the image-release workflow without the leading v.
case "$VERSION" in v*) RIFTAVYR_VERSION=${VERSION#v} ;; *) RIFTAVYR_VERSION=$VERSION ;; esac
export RIFTAVYR_VERSION
(set -C; printf 'RIFTAVYR_VERSION=%s\n' "$RIFTAVYR_VERSION" > .env)
RIFTAVYR_DOCKER_USE_PUBLISHED=1 sh scripts/bootstrap.sh docker
