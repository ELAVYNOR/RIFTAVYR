from browser.contracts.requests import BrowserMessage


def build_context(
    history: tuple[BrowserMessage, ...], new: tuple[BrowserMessage, ...]
) -> tuple[BrowserMessage, ...]:
    """History plus new turns. A new system message replaces stored ones."""
    if any(m.role == "system" for m in new):
        history = tuple(m for m in history if m.role != "system")
    return history + new
