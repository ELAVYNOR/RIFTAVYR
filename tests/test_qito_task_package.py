from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from qito.task_package import (
    TaskPackageStore,
    build_task_package,
    deserialize_json,
    serialize_json,
    serialize_txt,
    validate_task_package,
)


def _package():
    return build_task_package(
        request_id="req-123",
        conversation_id="conv-456",
        instruction="Analyze the supplied task.",
        messages=[{"role": "system", "content": "Be precise."},
                  {"role": "user", "content": "Inspect this project."}],
        transport="browser",
        provider="chatgpt",
        model=None,
        context=[{"kind": "project", "value": "riftavyr"}],
        metadata={"application": "riftavyr"},
    )


def test_json_round_trip_and_content_hash():
    package = _package()
    encoded = serialize_json(package)
    restored = deserialize_json(encoded)
    assert restored == package
    assert package.content_hash == hashlib.sha256(
        json.dumps(package.to_dict(include_hash=False), ensure_ascii=False,
                   sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def test_txt_serializer_emits_task_envelope():
    payload = serialize_txt(_package()).decode()
    assert payload.startswith("RIFTAVYR-QITO-TASK/1\n")
    assert "[INSTRUCTION]" in payload
    assert "[MESSAGES]" in payload
    assert "Inspect this project." in payload


def test_json_deserializer_rejects_tampering():
    raw = json.loads(serialize_json(_package()))
    raw["task"]["instruction"] = "tampered"
    with pytest.raises(ValueError, match="hash mismatch"):
        deserialize_json(json.dumps(raw))


def test_validator_rejects_invalid_role():
    package = _package()
    bad = package.__class__(**{**{field: getattr(package, field) for field in package.__dataclass_fields__},
                               "messages": ({"role": "system-root", "content": "x"},)})
    with pytest.raises(ValueError, match="unsupported role"):
        validate_task_package(bad, require_hash=False)


def test_store_writes_private_files_and_cleans_up(tmp_path: Path):
    parent = tmp_path / "store-parent"
    parent.mkdir()
    package = _package()
    with TaskPackageStore(parent) as store:
        path = store.write(package, format="json")
        assert path.is_file()
        assert path.parent == store.root
        assert path.stat().st_mode & 0o777 == 0o600
        assert store.root.stat().st_mode & 0o777 == 0o700
        assert deserialize_json(path.read_bytes()) == package
    assert not store.root.exists()
    assert parent.exists()


def test_store_refuses_delete_outside_root(tmp_path: Path):
    outside = tmp_path / "outside.json"
    outside.write_text("{}")
    with TaskPackageStore(tmp_path / "packages") as store:
        with pytest.raises(ValueError, match="outside"):
            store.delete(outside)
