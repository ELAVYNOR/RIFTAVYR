#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
umask 077

BROWSER_DIR="$ROOT/src/browser"
BROWSER_TEST_TARGETS=()
for step in {1..10}; do
    test_file="$ROOT/tests/test_browser_step${step}.py"
    if [[ -f "$test_file" ]]; then
        BROWSER_TEST_TARGETS+=("$test_file")
    else
        BROWSER_TEST_TARGETS=()
        break
    fi
done
if [[ ${#BROWSER_TEST_TARGETS[@]} -eq 0 && -d "$ROOT/tests/browser_suite" ]]; then
    BROWSER_TEST_TARGETS+=("$ROOT/tests/browser_suite")
fi

[[ -d "$BROWSER_DIR" ]] || {
    echo "ERROR: Browser package not found: $BROWSER_DIR" >&2
    exit 1
}

[[ ${#BROWSER_TEST_TARGETS[@]} -gt 0 ]] || {
    echo "ERROR: Browser tests not found under $ROOT/tests" >&2
    exit 1
}

if [[ -x "$ROOT/.venv/bin/python" ]]; then
    PYTHON="$ROOT/.venv/bin/python"
else
    PYTHON="$(command -v python3)"
fi

"$PYTHON" -m pip install -e ".[browser,dev]"
"$PYTHON" -m playwright install chromium

if [[ -L "$ROOT/.env" ]]; then
    exit 1
fi
if [[ ! -e "$ROOT/.env" && -f "$ROOT/.env.example" && ! -L "$ROOT/.env.example" ]]; then
    (set -C; cat "$ROOT/.env.example" > "$ROOT/.env")
fi
if [[ -f "$ROOT/.env" ]]; then
    chmod 600 "$ROOT/.env"
fi

mkdir -p "$ROOT/output/browser-tests"

"$PYTHON" -m pytest "${BROWSER_TEST_TARGETS[@]}" -q \
    --junitxml="$ROOT/output/browser-tests/browser-tests.xml"

"$PYTHON" -m ruff check "$BROWSER_DIR" "${BROWSER_TEST_TARGETS[@]}"
"$PYTHON" -m ruff format --check "$BROWSER_DIR" "${BROWSER_TEST_TARGETS[@]}"
"$PYTHON" -m mypy "$BROWSER_DIR"
"$PYTHON" -m bandit -q -c "$ROOT/pyproject.toml" -r "$BROWSER_DIR"
"$PYTHON" -m pip_audit
