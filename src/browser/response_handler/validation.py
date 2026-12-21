from browser.contracts.errors import ResponseIncomplete, ResponseInvalid
from browser.contracts.requests import BrowserRequest
from browser.contracts.responses import BrowserResponse
from browser.contracts.states import ExecutionStatus
from browser.response_handler.completion import INCOMPLETE


def validate_response(request: BrowserRequest, response: object) -> BrowserResponse:
    if not isinstance(response, BrowserResponse):
        raise ResponseInvalid("Adapter returned an unsupported response type")
    expected = (request.request_id, request.correlation_id, request.provider)
    if (response.request_id, response.correlation_id, response.provider) != expected:
        raise ResponseInvalid("Response does not match the request")
    if not response.text.strip():
        raise ResponseIncomplete("Provider returned empty text")
    if response.status is not ExecutionStatus.COMPLETED or response.finish_reason in INCOMPLETE:
        raise ResponseIncomplete(f"Response is incomplete (reason={response.finish_reason})")
    return response
