from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from playwright.async_api import Locator, Page

from browser.browser_methods.input_delivery import BrowserSubmissionReceipt
from browser.contracts.errors import ResponseIncomplete

MESSAGE_SELECTOR = "[data-message-author-role]"
ASSISTANT_SELECTOR = '[data-message-author-role="assistant"]'

# Read the actual user prompt separately from attachment chips when present.
USER_TEXT_JS = """node => {
    const content = node.querySelector('.whitespace-pre-wrap');
    return (content || node).innerText || '';
}"""

MESSAGE_SNAPSHOT_JS = """nodes => nodes.map(node => ({
    role: node.getAttribute('data-message-author-role') || '',
    text: node.getAttribute('data-message-author-role') === 'user'
        ? (""" + USER_TEXT_JS + """)(node) : node.innerText || '',
    messageId: node.getAttribute('data-message-id') || node.id || ''
}))"""


@dataclass(frozen=True, slots=True)
class CapturedOutput:
    text: str
    sha256: str
    character_count: int
    captured_at: datetime
    assistant_message_index: int


class OutputCapture:
    @staticmethod
    def normalize(value: str) -> str:
        return " ".join(value.split())

    async def extract(
        self,
        page: Page,
        prompt: str,
        receipt: BrowserSubmissionReceipt,
    ) -> CapturedOutput:
        snapshot: list[dict[str, str]] = await page.locator(MESSAGE_SELECTOR).evaluate_all(
            MESSAGE_SNAPSHOT_JS
        )

        user_positions = [
            index for index, item in enumerate(snapshot) if item.get("role") == "user"
        ]
        user_ordinal = receipt.user_message_count_before
        if receipt.provider_user_message_id:
            matching_positions = [
                index
                for index in user_positions
                if snapshot[index].get("messageId") == receipt.provider_user_message_id
            ]
            if len(matching_positions) != 1:
                raise ResponseIncomplete(
                    "The provider user-message identifier is missing or ambiguous"
                )
            user_position = matching_positions[0]
        else:
            if user_ordinal < 0 or user_ordinal >= len(user_positions):
                raise ResponseIncomplete(
                    "The user message associated with this submission is missing"
                )
            user_position = user_positions[user_ordinal]
        submitted_text = snapshot[user_position].get("text", "")
        if self.normalize(submitted_text) != self.normalize(prompt):
            raise ResponseIncomplete("The selected user message does not match the submitted task")

        matched_user_ordinal = user_positions.index(user_position)
        next_user_position = (
            user_positions[matched_user_ordinal + 1]
            if matched_user_ordinal + 1 < len(user_positions)
            else len(snapshot)
        )
        assistant_positions = [
            index
            for index, item in enumerate(snapshot)
            if user_position < index < next_user_position and item.get("role") == "assistant"
        ]
        if not assistant_positions:
            raise ResponseIncomplete(
                "No assistant response is associated with the submitted user message"
            )

        target_position = assistant_positions[-1]
        assistant_index = sum(
            1 for item in snapshot[:target_position] if item.get("role") == "assistant"
        )
        assistants = page.locator(ASSISTANT_SELECTOR)
        if await assistants.count() <= assistant_index:
            raise ResponseIncomplete("Correlated assistant response is no longer available")

        assistant: Locator = assistants.nth(assistant_index)
        text = (await assistant.inner_text()).strip()
        if not text:
            raise ResponseIncomplete("ChatGPT returned an empty assistant response")

        confirmed_text = (await assistant.inner_text()).strip()
        if confirmed_text != text:
            raise ResponseIncomplete("Assistant response changed while it was being captured")

        return CapturedOutput(
            text=text,
            sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            character_count=len(text),
            captured_at=datetime.now(UTC),
            assistant_message_index=assistant_index,
        )

    @staticmethod
    def metadata(output: CapturedOutput) -> dict[str, Any]:
        return {
            "response_completed": True,
            "completion_verified": True,
            "response_sha256": output.sha256,
            "response_character_count": output.character_count,
            "response_captured_at": output.captured_at.isoformat(),
            "assistant_message_index": output.assistant_message_index,
        }
