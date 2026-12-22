"""Root-cause diagnosis helpers for the RIFTAVYR audit watcher.

Turns raw error text (tracebacks, tool output, stage summaries) into:
  * a plain-language cause,
  * a concrete fix,
  * the exact source location (file:line in function) when a traceback exists.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

# (regex, cause, fix) - first matching rules win; all matches are reported.
RULES: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"ModuleNotFoundError: No module named '([\w\.]+)'|ImportError: .*?'([\w\.]+)'", re.I),
     "A Python dependency or internal module could not be imported.",
     "Install the missing package (see pyproject.toml extras, e.g. pip install -e \".[browser,agent,reporting]\") "
     "or fix the import path shown in the traceback."),
    (re.compile(r"Executable doesn't exist|playwright install|BrowserType\.launch", re.I),
     "Playwright browser binaries are not installed.",
     "Run: python -m playwright install chromium"),
    (re.compile(r"(?:FileNotFoundError|No such file or directory).*?(nuclei|subfinder|amass|httpx|ffuf|katana|dig|testssl)", re.I),
     "A required external scanner binary is missing from PATH.",
     "Install it (run `riftavyr doctor --profile full-scanner` for the exact command) or use the RIFTAVYR Docker image."),
    # Keep the missing-binary phrase adjacent to the tool name. A broad
    # same-line `.*?` incorrectly matched "Katana status: success ... optional
    # Burp enrichment unavailable" as a missing Katana installation.
    (re.compile(
        r"\b(nuclei|subfinder|amass|ffuf|katana|testssl(?:\.sh)?)\b"
        r"(?:\s+(?:binary|executable))?\s+(?:was\s+|is\s+)?"
        r"(?:not found|not installed|unavailable|missing)\b",
        re.I,
    ),
     "A required external scanner is not installed or not on PATH.",
     "Run `riftavyr doctor --profile full-scanner` and follow the install hint for the missing tool."),
    (re.compile(r"templates?.*(not found|missing|not configured)|nuclei_templates", re.I),
     "Nuclei templates are not installed or not configured.",
     "Run `nuclei -update-templates` or set `nuclei.templates_dir` in config/settings.yaml."),
    (re.compile(r"wordlist.*(not found|missing|not configured|empty)", re.I),
     "The directory-discovery wordlist is missing or empty.",
     "Run `make wordlists` or point settings to an existing wordlist file."),
    (re.compile(r"denied by gateway policy|action-approval guard|egress proxy is required", re.I),
     "The tool gateway denied a scanner run (missing approval or egress proxy), not a network problem.",
     "Read the denial text in the evidence: add the stage/tool to stage_tool_client._PIPELINE_FOLLOWUP_APPROVED, "
     "or make sure the scope egress proxy is started for that stage (main._PROXIED_FOLLOWUP_STAGES)."),
    (re.compile(r"timed? ?out|TimeoutError|ReadTimeout|ConnectTimeout|deadline exceeded", re.I),
     "An operation exceeded its time limit (slow target, network block, or limit set too low).",
     "Check the target responds (curl -I <url>), then raise the matching timeout / limits.max_runtime in config/settings.yaml."),
    (re.compile(r"Connection refused|ConnectionError|NameResolutionError|Name or service not known|"
                r"Temporary failure in name resolution|Network is unreachable|Max retries exceeded", re.I),
     "The target (or a required service) could not be reached over the network.",
     "Confirm the URL is correct and reachable from this machine, DNS resolves, and no firewall/proxy blocks it."),
    (re.compile(r"SSLError|CERTIFICATE_VERIFY_FAILED|certificate verify failed", re.I),
     "TLS certificate validation failed.",
     "Check the target certificate chain / system CA bundle. Do not disable verification globally."),
    (re.compile(r"\b(401|403)\b|Unauthorized|Forbidden|authentication (failed|required)", re.I),
     "The target rejected the request (missing/invalid credentials or blocked by a WAF).",
     "Supply valid --auth-profiles credentials or confirm the scanner IP is allowed by the target."),
    (re.compile(r"\b429\b|rate.?limit", re.I),
     "The target rate-limited the scanner.",
     "Lower request rates in config/settings.yaml (rate limits) and retry."),
    (re.compile(r"out[- ]of[- ]scope|ScopeViolation|scope.*(denied|blocked|violation)", re.I),
     "The scope engine blocked a request outside the authorized scope.",
     "Add the host to allowed_domains in your scope file only if you are authorized to test it."),
    (re.compile(r"API[_ ]?KEY|api key.*(missing|not set|invalid)|LLM_API_KEY|OPENAI_API_KEY|RIFTAVYR_LLM", re.I),
     "An AI/API credential is missing or invalid.",
     "Set the key in riftavyr.yaml / the environment, or run with --agents off."),
    (re.compile(r"docker.*(not running|daemon|permission denied|not found)|Cannot connect to the Docker daemon", re.I),
     "Docker is not available to the pipeline.",
     "Start the Docker daemon and make sure your user can run `docker ps`."),
    (re.compile(r"state-changing HTTP request requires explicit approval|blocked while assessment\.mode=active|request authorization policy", re.I),
     "The HTTP client blocked a request under RIFTAVYR's assessment/request-authorization policy; this is not a filesystem permission error.",
     "Keep assessment.mode unchanged. Review the endpoint and the stage's request intent; policy-blocked endpoints should be recorded as skipped rather than bypassing the HTTP authorization gate."),
    (re.compile(r"PermissionError|Permission denied", re.I),
     "The process lacks permission to read/write a file or run a command.",
     "Fix file ownership/permissions on the path shown, or run from a writable output directory."),
    (re.compile(r"JSONDecodeError|Expecting value|invalid JSON", re.I),
     "A file or tool produced malformed JSON.",
     "Open the file named in the evidence; it was truncated or written by a crashed process. Re-run the step."),
    (re.compile(r"KeyError|AttributeError|TypeError|ValueError|IndexError|NameError|AssertionError", re.I),
     "A code bug raised an exception inside the stage.",
     "Open the source location below and fix the failing line (the exception type and message are in the evidence)."),
    (re.compile(r"not configured|not enabled|disabled in (config|settings)", re.I),
     "The capability is switched off or not configured.",
     "Enable/configure it in riftavyr.yaml or config/settings.yaml, then retry the step."),
    (re.compile(r"no (targets?|input|endpoints?|hosts?|urls?) (were |was )?(found|provided|available|tested)|"
                r"missing (required )?input|upstream .*(empty|missing)", re.I),
     "The stage received no input to work on (an earlier stage produced nothing usable).",
     "Inspect the upstream stage's artifact; fix that stage so it produces data before this one can do real work."),
]

# Wording that admits incomplete work even when the status says SUCCESS.
_NEGATION = re.compile(r"\b(0|zero|no|none|without)\s+(errors?|failed|failures?|missing|timeouts?|skipped|warnings?|retries|blocked)\b", re.I)
SIGNALS: list[tuple[str, re.Pattern[str]]] = [
    ("timeout", re.compile(r"timed? ?out|timeout", re.I)),
    ("skipped", re.compile(r"\bskipp(ed|ing)\b", re.I)),
    ("not configured", re.compile(r"not configured|not enabled|disabled", re.I)),
    ("unavailable / not installed", re.compile(r"unavailable|not installed|not found|missing|could not find", re.I)),
    ("no input", re.compile(r"no (input|targets?|endpoints?|hosts?)|nothing to (test|scan|probe)", re.I)),
    ("degraded / fallback", re.compile(r"degraded|fallback|fall back|downgraded|best[- ]effort", re.I)),
    ("failure admitted", re.compile(r"\bfail(ed|ure|ing)?\b|unable to|could not|cannot|refused|denied|exception|traceback", re.I)),
    ("partial", re.compile(r"\bpartial(ly)?\b|incomplete|truncated", re.I)),
]


def text_signals(text: str) -> list[tuple[str, str]]:
    """Return [(label, snippet)] for wording that admits incomplete work."""
    cleaned = _NEGATION.sub(" ", text or "")
    found: list[tuple[str, str]] = []
    for label, pattern in SIGNALS:
        match = pattern.search(cleaned)
        if match:
            start = max(0, match.start() - 60)
            snippet = cleaned[start: match.end() + 80].replace("\n", " ").strip()
            found.append((label, snippet))
    return found


def diagnose(text: str) -> list[dict[str, str]]:
    """Match raw error text against known failure patterns."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for pattern, cause, fix in RULES:
        if pattern.search(text or "") and cause not in seen:
            seen.add(cause)
            out.append({"cause": cause, "fix": fix})
    return out


_FRAME = re.compile(r'File "([^"]+)", line (\d+), in ([^\n]+)')


def traceback_location(text: str, project_root: Path | None = None) -> dict[str, Any] | None:
    """Return the innermost traceback frame that lives inside the project."""
    frames = _FRAME.findall(text or "")
    if not frames:
        return None
    root_path = project_root.resolve() if project_root else None
    root = str(root_path) if root_path else ""
    chosen = None
    for file, line, func in frames:
        if "site-packages" in file or "/lib/python" in file:
            continue
        if root_path is not None:
            try:
                Path(file).resolve().relative_to(root_path)
            except ValueError:
                continue
            chosen = (file, line, func)  # keep the last (innermost) project frame
        elif not root or file.startswith(root) or "security_analyzer" in file or "riftavyr_audit" in file:
            chosen = (file, line, func)  # keep the last (innermost) project frame
    if chosen is None:
        if root_path is not None:
            return None
        chosen = frames[-1]
    file, line, func = chosen
    try:
        shown = str(Path(file).resolve().relative_to(root_path)) if root_path else file
    except ValueError:
        shown = file
    return {"file": shown, "line": int(line), "function": func.strip()}


def last_exception_line(text: str) -> str:
    """Final 'ExceptionType: message' line of a traceback, if any."""
    for line in reversed((text or "").strip().splitlines()):
        if re.match(r"^[A-Za-z_][\w\.]*(Error|Exception|Exit|Interrupt|Warning)\b.*", line.strip()):
            return line.strip()
    return ""
