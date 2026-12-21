_FINISH = {
    "stop": "stop",
    "end_turn": "stop",
    "stop_sequence": "stop",
    "length": "length",
    "max_tokens": "length",
    "content_filter": "content_filter",
    "refusal": "content_filter",
}
INCOMPLETE = frozenset({"length", "content_filter"})


def normalize_finish_reason(reason: str | None) -> str | None:
    if reason is None:
        return None
    return _FINISH.get(reason.lower(), reason.lower())
