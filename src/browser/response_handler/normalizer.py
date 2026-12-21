from browser.contracts.responses import BrowserResponse
from browser.response_handler.completion import normalize_finish_reason
from browser.security.redaction import redact_mapping


def normalize(response: BrowserResponse) -> BrowserResponse:
    """Usage stays None when the provider did not report it."""
    return response.model_copy(
        update={
            "provider": response.provider.strip().lower(),
            "finish_reason": normalize_finish_reason(response.finish_reason),
            "metadata": redact_mapping(response.metadata),
        }
    )
