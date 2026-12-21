# Versioning and release records

The version is declared in `pyproject.toml` (`riftavyr-scanner`) and `src/security_analyzer/__init__.py` (`__version__`); both are `0.2.0` in this snapshot. Docker images use `RIFTAVYR_VERSION` (default `latest`) on `ghcr.io/elavynor/riftavyr`.

## Before identifying a build

1. Compare the manifest and module values.
2. Check the installed distribution in the environment that ran the scan.
3. Record the source revision; a ZIP name or date is not a commit.
4. Keep distribution, worker-protocol and record-schema versions separate.
5. For reproducible comparison keep the artefact digest next to the revision.

## Releasing

Run `make check-all` and `python scripts/release_validation.py`, build clean artefacts (`make wheel`; do not ship local `build/` or `dist/`), update [CHANGELOG.md](https://github.com/ELAVYNOR/RIFTAVYR/blob/main/CHANGELOG.md) with user-visible changes, migrations, limitations and test selection, then tag. Link a release only after its tag and artefacts exist.
