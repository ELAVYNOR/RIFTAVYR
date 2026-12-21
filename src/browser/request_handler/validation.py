from browser.contracts.errors import InvalidRequest
from browser.contracts.requests import BrowserRequest


def validate_request(request: BrowserRequest) -> BrowserRequest:
    """Returns the request with a normalized provider ID."""
    if not request.request_id.strip() or not request.correlation_id.strip():
        raise InvalidRequest("request_id and correlation_id are required")
    provider = request.provider.strip().lower()
    if not provider:
        raise InvalidRequest("provider is required")
    account_id = request.account_id.strip()
    if not account_id:
        raise InvalidRequest("account_id is required")
    if any(not m.content.strip() for m in request.messages):
        raise InvalidRequest("Messages cannot be blank")
    if request.messages[-1].role != "user":
        raise InvalidRequest("The last message must be from the user")
    return request.model_copy(update={"provider": provider, "account_id": account_id})
