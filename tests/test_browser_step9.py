"""Browser regression tests: consolidated step 9."""

import ast
import logging
import os
import re
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit
import pytest
from cryptography.fernet import Fernet
import browser as package
from browser.browser_manager.navigation_policy import NavigationPolicy
from browser.browser_manager.process_manager import LAUNCH_ARGS
from browser.contracts.errors import BrowserContextError
from browser.contracts.errors import DuplicateRequest
from browser.contracts.errors import SecretStoreError
from browser.contracts.requests import BrowserMessage
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ExecutionStatus
from browser.conversation_manager.conversation_store import ConversationStore
from browser.request_handler.idempotency import claim
from browser.security.audit import AuditLog
from browser.security.audit import main
from browser.security.audit import scan_for_secrets
from browser.security.field_cipher import FieldCipher
from browser.security.permissions import harden_tree
from browser.security.permissions import is_owner_only
from browser.security.profile_isolation import assert_isolated
from browser.security.redaction import install_redaction
from browser.storage.database import Database
from browser.storage.retention import RetentionManager
from browser.security.redaction import redact
from browser.security.redaction import redact_exception
from browser.security.redaction import redact_mapping
import stat
from browser.security.permissions import ensure_owner_only
from keyring.errors import NoKeyringError
from pydantic import SecretStr
from browser.security.secret_manager import EncryptedFileBackend
from browser.security.secret_manager import KeyringBackend
from browser.security.secret_manager import SecretManager
from browser.security.secret_manager import TokenSet
from test_browser_step3 import MemoryBackend
from test_browser_step1 import isolated_secret_store, settings



# ---- Hardening ----

ROOT = Path(package.__file__).parent
SKIP = {"tests", ".venv", "runtime_data", "__pycache__"}
ALLOWED_HOSTS = {
    "127.0.0.1",
    "api.openai.com",
    "auth.openai.com",
    "auth0.openai.com",
    "chatgpt.com",
    "chat.openai.com",
    "developers.openai.com",
    "blog.google",
    "accounts.google.com",
    "appleid.apple.com",
    "login.microsoftonline.com",
    "github.com",
}
KEY = Fernet.generate_key().decode()


def sources() -> list[Path]:
    return [p for p in ROOT.rglob("*.py") if not SKIP & set(p.relative_to(ROOT).parts)]


def test_navigation_is_default_deny() -> None:
    policy = NavigationPolicy(["https://example.com"])
    assert policy.allows("https://example.com/path") and policy.allows("about:blank")
    for url in (
        "http://example.com",
        "https://example.com.evil.test",
        "https://user@example.com",
        "https://example.com:8443",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ):
        assert not policy.allows(url)
    assert not NavigationPolicy().allows("https://example.com")


def test_no_debug_port_or_command_execution() -> None:
    assert not any("remote-debugging" in arg for arg in LAUNCH_ARGS)
    for path in sources():
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec"}, path.name
            if isinstance(node, ast.Import):
                assert "subprocess" not in {a.name for a in node.names}, path.name


def test_only_documented_hosts_are_referenced() -> None:
    for path in sources():
        for url in re.findall(r"https?://[^\s\"'{}]+", path.read_text()):
            host = urlsplit(url).hostname
            assert host is None or host in ALLOWED_HOSTS, f"{path.name}: {host}"


def test_tracebacks_are_redacted(caplog: pytest.LogCaptureFixture) -> None:
    install_redaction()
    secret = "gsk_" + "a" * 30
    try:
        raise RuntimeError(f"failed with {secret}")
    except RuntimeError:
        logging.getLogger("t").exception("boom")
    assert secret not in caplog.text and "[REDACTED]" in caplog.text


@pytest.mark.skipif(os.name != "posix", reason="posix permissions")
async def test_data_and_backup_permissions(tmp_path: Path) -> None:
    database = Database(tmp_path / "data" / "browser.db")
    await database.initialize()
    await database.backup(tmp_path / "data" / "backup.db")
    loose = tmp_path / "data" / "loose.txt"
    loose.write_text("x")
    loose.chmod(0o644)
    harden_tree(tmp_path / "data")
    assert all(is_owner_only(p) for p in (tmp_path / "data").rglob("*"))


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_profile_isolation(tmp_path: Path) -> None:
    root = tmp_path / "profiles"
    (root / "one" / "default").mkdir(parents=True)
    assert_isolated(root, root / "one" / "default")
    (root / "two").symlink_to(root / "one", target_is_directory=True)
    for bad in (root / "two" / "default", tmp_path / "elsewhere", root / "one"):
        with pytest.raises(BrowserContextError):
            assert_isolated(root, bad)


def test_audit_log_and_report_scan(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "logs" / "audit.jsonl")
    log.record("connect", provider="x", access_token="value")
    assert "value" not in log.path.read_text() and is_owner_only(log.path)
    assert main([str(tmp_path)]) == 0
    report = tmp_path / "report.xml"
    report.write_text("sk-" + "b" * 30)
    assert scan_for_secrets([tmp_path]) == (report,) and main([str(tmp_path)]) == 1
    assert main([str(tmp_path / "missing")]) == 2


async def test_conversations_are_encrypted_and_deletable(tmp_path: Path) -> None:
    database = Database(tmp_path / "browser.db")
    await database.initialize()
    store = ConversationStore(database, FieldCipher(lambda: KEY))
    request = BrowserRequest(
        provider="p",
        conversation_id="c",
        messages=(BrowserMessage(role="user", content="private words"),),
    )
    response = BrowserResponse(
        request_id=request.request_id,
        correlation_id=request.correlation_id,
        provider="p",
        text="private answer",
        status=ExecutionStatus.COMPLETED,
    )

    def save(db: sqlite3.Connection) -> None:
        claim(db, request, seal=store.seal)
        db.execute(
            "UPDATE requests SET status = 'completed', response = ?",
            (store.seal(response.model_dump_json()),),
        )
        store.append(db, request, response)

    await database.run(save)
    assert b"private" not in database.path.read_bytes()
    record = await store.get("c", "p", "default")
    assert record is not None and record.messages[0].message.content == "private words"
    assert (
        await database.run(lambda db: claim(db, request, reveal=store.reveal, seal=store.seal))
        == response
    )
    retention = RetentionManager(database)
    assert await retention.purge_expired(30) == 0
    assert await retention.delete_conversation("c")
    assert await store.get("c", "p", "default") is None
    with pytest.raises(DuplicateRequest):
        await database.run(lambda db: claim(db, request, reveal=store.reveal, seal=store.seal))


async def test_no_key_means_no_plaintext(tmp_path: Path) -> None:
    def unavailable() -> str:
        raise SecretStoreError("none")

    store = ConversationStore(Database(tmp_path / "x.db"), FieldCipher(unavailable))
    assert not store.writable and store.seal("text") is None


# ---- Redaction ----

OPENAI = "sk-" + "a1" * 15
JWT = "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12


def test_redacts_common_secret_shapes() -> None:
    text = f"key={OPENAI} Authorization: Bearer abcdefgh12345 token=zzz1 jwt {JWT} ya29.{'x' * 20}"
    cleaned = redact(text)
    for leaked in (OPENAI, "abcdefgh12345", "zzz1", JWT, "ya29."):
        assert leaked not in cleaned


def test_redacts_exceptions_and_mappings() -> None:
    assert OPENAI not in redact_exception(RuntimeError(f"failed with {OPENAI}"))
    cleaned = redact_mapping({"access_token": "v", "nested": {"password": "p"}, "ok": "fine"})
    assert cleaned == {
        "access_token": "[REDACTED]",
        "nested": {"password": "[REDACTED]"},
        "ok": "fine",
    }


def test_logging_is_redacted(caplog) -> None:
    original = logging.getLogRecordFactory()
    try:
        install_redaction()
        with caplog.at_level(logging.DEBUG):
            logging.getLogger("browser.test").info("sending %s", f"api_key={OPENAI}")
        assert OPENAI not in caplog.text
    finally:
        logging.setLogRecordFactory(original)


# ---- Secret Scan ----

ROOT = Path(package.__file__).parent
SECRET_SCAN_SKIP = {".venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "runtime_data"}
SECRET_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}"),
    re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
FORBIDDEN_CODE = [
    "oauth_creds",
    ".gemini/",
    "storage_state(",
    "context.cookies",
    "document.cookie",
]


def _files(*, include_tests: bool):
    for path in ROOT.rglob("*"):
        parts = set(path.relative_to(ROOT).parts)
        if not path.is_file() or parts & SECRET_SCAN_SKIP or path.suffix in {".pyc", ".enc"}:
            continue
        if not include_tests and "tests" in parts:
            continue
        yield path


def test_no_secrets_in_tree() -> None:
    for path in _files(include_tests=True):
        text = path.read_text(errors="ignore")
        for pattern in SECRET_PATTERNS:
            assert not pattern.search(text), f"{path.name} matches {pattern.pattern}"


def test_env_example_has_only_placeholders() -> None:
    for line in (ROOT / ".env.example").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            name, _, value = line.partition("=")
            if name.endswith(("KEY", "ID", "URL", "URI", "SCOPES")) or "SECRET" in name:
                assert value == "", name


def test_gitignore_protects_secrets_and_runtime() -> None:
    lines = (ROOT / ".gitignore").read_text().splitlines()
    assert ".env" in lines and ".env.*" in lines and "!.env.example" in lines
    assert "runtime_data/**" in lines


def test_no_credential_extraction_or_cli_reuse_code() -> None:
    for path in _files(include_tests=False):
        if path.suffix != ".py":
            continue
        text = path.read_text()
        for marker in FORBIDDEN_CODE:
            assert marker not in text, f"{path.name} contains {marker}"


def test_owner_only_permissions(tmp_path: Path) -> None:
    file = tmp_path / ".env"
    file.write_text("X=1")
    os.chmod(file, 0o644)
    if os.name == "posix":
        assert not is_owner_only(file)
    ensure_owner_only(file)
    assert is_owner_only(file)
    if os.name == "posix":
        assert stat.S_IMODE(file.stat().st_mode) == 0o600


def test_browser_context_never_exports_authentication_state() -> None:
    source = (ROOT / "browser_manager" / "context_manager.py").read_text()
    for marker in ("storage_state(", "context.cookies", "document.cookie"):
        assert marker not in source
    assert "storage-state.json" not in source


def test_secret_scanner_detects_github_tokens_and_credential_assignments(
    tmp_path: Path,
) -> None:
    github_token = "gh" + "p_" + "A" * 30
    fine_grained_token = "github" + "_pat_" + "B" * 20
    credential_assignment = "client_secret=" + "C" * 12
    matches = (
        tmp_path / "github-token.txt",
        tmp_path / "fine-grained-token.txt",
        tmp_path / "credential.txt",
    )
    for path, value in zip(
        matches,
        (github_token, fine_grained_token, credential_assignment),
        strict=True,
    ):
        path.write_text(value, encoding="utf-8")

    assert set(scan_for_secrets(matches)) == set(matches)


# ---- Secret Manager ----

TOKENS = TokenSet(SecretStr("fake-access"), SecretStr("fake-refresh"), None, ("a",))


def key() -> SecretStr:
    return SecretStr(Fernet.generate_key().decode())


def test_encrypted_roundtrip_not_plaintext_and_private(tmp_path: Path) -> None:
    path = tmp_path / "state" / "secrets.enc"
    manager = SecretManager(None, EncryptedFileBackend(path, key()))
    manager.save_tokens("chatgpt", TOKENS)
    assert b"fake-access" not in path.read_bytes()
    loaded = manager.load_tokens("chatgpt")
    assert loaded is not None and loaded.access_token.get_secret_value() == "fake-access"
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    manager.delete_tokens("chatgpt")
    assert manager.load_tokens("chatgpt") is None


def test_decrypt_failure_and_invalid_key(tmp_path: Path) -> None:
    path = tmp_path / "s.enc"
    SecretManager(None, EncryptedFileBackend(path, key())).save_tokens("x", TOKENS)
    with pytest.raises(SecretStoreError, match="decrypted"):
        SecretManager(None, EncryptedFileBackend(path, key())).load_tokens("x")
    with pytest.raises(SecretStoreError, match="invalid"):
        EncryptedFileBackend(path, SecretStr("not-a-key"))


def test_keyring_unavailable_falls_back_or_errors(tmp_path: Path, monkeypatch) -> None:
    def boom(*a, **k):
        raise NoKeyringError("none")

    monkeypatch.setattr("keyring.get_password", boom)
    monkeypatch.setattr("keyring.set_password", boom)
    with pytest.raises(SecretStoreError, match="BROWSER_SECRET_STORE_KEY"):
        SecretManager(KeyringBackend(), None).save_tokens("x", TOKENS)
    manager = SecretManager(KeyringBackend(), EncryptedFileBackend(tmp_path / "s.enc", key()))
    manager.save_tokens("x", TOKENS)
    assert manager.load_tokens("x") is not None


def test_providers_are_isolated() -> None:
    manager = SecretManager(MemoryBackend())
    manager.save_tokens("chatgpt", TOKENS)
    assert manager.load_tokens("gemini") is None
    manager.delete_tokens("gemini")
    assert manager.load_tokens("chatgpt") is not None


def test_token_repr_hides_secrets() -> None:
    assert "fake-access" not in repr(TOKENS) and "fake-refresh" not in repr(TOKENS)


def test_encrypted_store_corruption_and_atomic_write(tmp_path: Path) -> None:
    path = tmp_path / "s.enc"
    store_key = key()
    manager = SecretManager(None, EncryptedFileBackend(path, store_key))
    manager.save_tokens("x", TOKENS)
    manager.save_tokens("y", TOKENS)
    assert not list(tmp_path.glob("*.tmp"))
    path.write_bytes(path.read_bytes()[:-5] + b"xxxxx")
    with pytest.raises(SecretStoreError, match="decrypted"):
        SecretManager(None, EncryptedFileBackend(path, store_key)).load_tokens("x")


def test_missing_key_and_no_backend_fail_explicitly() -> None:
    with pytest.raises(SecretStoreError, match="No secret store"):
        SecretManager(None, None).load_tokens("x")
    with pytest.raises(SecretStoreError, match="No secret store"):
        SecretManager(None, None).save_tokens("x", TOKENS)


def test_delete_removes_ciphertext_entry(tmp_path: Path) -> None:
    path = tmp_path / "s.enc"
    backend = EncryptedFileBackend(path, key())
    manager = SecretManager(None, backend)
    manager.save_tokens("x", TOKENS)
    manager.delete_tokens("x")
    assert backend.get("riftavyr-browser", "x:oauth_tokens") is None
