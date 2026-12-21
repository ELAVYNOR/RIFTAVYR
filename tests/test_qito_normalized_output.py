import hashlib

import pytest

from qito.task_package.output import normalize_output


def test_normalize_output_calculates_sha256_and_preserves_usage():
    result = normalize_output(
        text="verified result", request_id="req-1", conversation_id="conv-1",
        correlation_id="corr-1", provider="chatgpt", model=None, transport="browser",
        input_tokens=None, output_tokens=12, cost_usd=None, finish_reason="stop",
        provider_metadata={"provider_conversation_id": "remote-1"},
    )
    assert result.content_hash == hashlib.sha256(b"verified result").hexdigest()
    assert result.input_tokens is None
    assert result.output_tokens == 12
    assert result.provider_metadata["provider_conversation_id"] == "remote-1"
    payload = result.to_dict()
    assert payload["request_id"] == "req-1"
    assert payload["response"] == {"text": "verified result", "format": "text"}
    assert payload["metadata"]["content_hash"] == result.content_hash


@pytest.mark.parametrize("field,value", [
    ("request_id", ""), ("conversation_id", ""), ("correlation_id", ""),
    ("provider", ""), ("transport", ""), ("text", "  "),
])
def test_normalize_output_rejects_missing_required_values(field, value):
    values = dict(
        text="valid", request_id="req", conversation_id="conv", correlation_id="corr",
        provider="provider", model=None, transport="api",
    )
    values[field] = value
    with pytest.raises(ValueError):
        normalize_output(**values)


def test_normalize_output_rejects_negative_usage():
    with pytest.raises(ValueError, match="input_tokens"):
        normalize_output(
            text="valid", request_id="req", conversation_id="conv", correlation_id="corr",
            provider="provider", model=None, transport="api", input_tokens=-1,
        )
