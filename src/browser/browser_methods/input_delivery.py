from __future__ import annotations

import hashlib
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import FilePayload, Locator, Page

from browser.contracts.errors import (
    AttachmentInvalid,
    AttachmentNotConfirmed,
    ComposerNotFound,
    SubmissionNotConfirmed,
)


@dataclass(frozen=True, slots=True)
class BrowserSubmissionReceipt:
    request_id: str
    correlation_id: str
    account_id: str
    prompt_sha256: str
    attachment_names: tuple[str, ...]
    submitted_at: datetime
    user_message_count_before: int
    submitted: bool
    provider_user_message_id: str | None = None


class InputDelivery:
    ATTACH_BUTTON_NAMES = ("Attach files", "Attach", "Upload files", "Upload")
    UPLOAD_PROGRESS_SELECTORS = (
        '[role="progressbar"]',
        '[data-testid*="upload-progress" i]',
        '[data-testid*="file-upload-progress" i]',
        '[aria-label*="Uploading" i]',
    )

    @staticmethod
    def resolve_files(paths: tuple[str, ...]) -> tuple[Path, ...]:
        resolved: list[Path] = []
        for raw in paths:
            path = Path(raw).expanduser().resolve()
            if not path.exists():
                raise AttachmentInvalid(f"Attachment does not exist: {path}")
            if not path.is_file():
                raise AttachmentInvalid(f"Attachment is not a regular file: {path}")
            if not path.stat().st_size:
                raise AttachmentInvalid(f"Attachment is empty: {path}")
            resolved.append(path)
        return tuple(resolved)

    async def deliver(
        self,
        *,
        page: Page,
        composer: Locator | None,
        send_button: Locator | None,
        prompt: str,
        attachment_paths: tuple[str, ...],
        request_id: str,
        correlation_id: str,
        account_id: str,
        user_message_count_before: int,
        is_textarea: Callable[[Locator], Awaitable[bool]],
        normalize_text: Callable[[str], str],
        confirm_submission: Callable[[Page, int, str], Awaitable[None]],
        attachment_sha256: str | None = None,
    ) -> BrowserSubmissionReceipt:
        if composer is None:
            raise ComposerNotFound("ChatGPT message composer was not found")

        files = self.resolve_files(attachment_paths)
        if files:
            payloads: list[FilePayload] | None = None
            if attachment_sha256 is not None:
                if len(files) != 1:
                    raise AttachmentInvalid("Task digest requires exactly one JSON attachment")
                try:
                    content = files[0].read_bytes()
                except OSError as exc:
                    raise AttachmentInvalid("JSON task could not be read") from exc
                if hashlib.sha256(content).hexdigest() != attachment_sha256:
                    raise AttachmentInvalid("JSON attachment changed before upload")
                payloads = [{"name": files[0].name, "mimeType": "application/json", "buffer": content}]
            await self._attach_files(page, files, payloads=payloads)

        try:
            await composer.fill(prompt)
            entered = (
                await composer.input_value()
                if await is_textarea(composer)
                else await composer.inner_text()
            )
        except PlaywrightError as exc:
            raise ComposerNotFound("ChatGPT composer is not editable") from exc

        if normalize_text(entered) != normalize_text(prompt):
            raise SubmissionNotConfirmed("ChatGPT composer did not retain the complete prompt")

        try:
            if send_button is None:
                await composer.press("Enter")
            else:
                if not await send_button.is_enabled():
                    raise SubmissionNotConfirmed("ChatGPT Send control is disabled")
                await send_button.click()
        except SubmissionNotConfirmed:
            raise
        except PlaywrightError as exc:
            raise SubmissionNotConfirmed("ChatGPT Send action could not be activated") from exc

        await confirm_submission(page, user_message_count_before, prompt)
        if files:
            await self._confirm_submitted_attachments(page, user_message_count_before, files)
        try:
            submitted_user = page.locator('[data-message-author-role="user"]').nth(
                user_message_count_before
            )
            provider_user_message_id = await submitted_user.get_attribute(
                "data-message-id"
            ) or await submitted_user.get_attribute("id")
        except PlaywrightError:
            provider_user_message_id = None
        return BrowserSubmissionReceipt(
            request_id=request_id,
            correlation_id=correlation_id,
            account_id=account_id,
            prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            attachment_names=tuple(path.name for path in files),
            submitted_at=datetime.now(UTC),
            user_message_count_before=user_message_count_before,
            submitted=True,
            provider_user_message_id=provider_user_message_id,
        )

    async def _attach_files(self, page: Page, files: tuple[Path, ...],
                            *, payloads: list[FilePayload] | None = None) -> None:
        names = tuple(path.name for path in files)
        upload = payloads if payloads is not None else [str(path) for path in files]
        file_inputs = page.locator('input[type="file"]')
        try:
            if await file_inputs.count():
                await file_inputs.last.set_input_files(upload)
            else:
                await self._open_file_chooser(page, files, payloads=payloads)
        except PlaywrightError as exc:
            raise AttachmentNotConfirmed(
                "ChatGPT did not accept the requested file attachments"
            ) from exc

        try:
            await page.wait_for_function(
                """({names, progressSelectors}) => {
                    const visible = element => {
                        const style = getComputedStyle(element);
                        const rect = element.getBoundingClientRect();
                        return style.visibility !== 'hidden' && style.display !== 'none' &&
                            rect.width > 0 && rect.height > 0;
                    };
                    // Ignore previously submitted messages and non-visible nodes.
                    const nodes = [...document.querySelectorAll(
                        '[title], [aria-label], [data-filename], [data-testid], span'
                    )].filter(node => visible(node) && !node.closest('[data-message-author-role], article, [data-testid^="conversation-turn-"]'));
                    const represented = name => nodes.some(node =>
                        [node.getAttribute('title'), node.getAttribute('aria-label'),
                         node.getAttribute('data-filename'), node.innerText]
                        .some(value => value && value.trim() === name)
                    );
                    const uploading = progressSelectors.some(selector =>
                        [...document.querySelectorAll(selector)].some(visible)
                    );
                    return names.every(represented) && !uploading;
                }""",
                arg={
                    "names": list(names),
                    "progressSelectors": list(self.UPLOAD_PROGRESS_SELECTORS),
                },
                timeout=0,
            )
        except PlaywrightError as exc:
            raise AttachmentNotConfirmed(
                "ChatGPT did not confirm that every attachment finished uploading"
            ) from exc

    async def _confirm_submitted_attachments(
        self, page: Page, user_ordinal: int, files: tuple[Path, ...]
    ) -> None:
        try:
            await page.wait_for_function(
                """({ordinal, names}) => {
                    const user = document.querySelectorAll('[data-message-author-role="user"]')[ordinal];
                    if (!user) return false;
                    const turn = user.closest('[data-testid^="conversation-turn-"], article') || user;
                    const nodes = [turn, ...turn.querySelectorAll('[title], [aria-label], [data-filename], [data-testid], span')];
                    return names.every(name => nodes.some(node =>
                        [node.getAttribute('title'), node.getAttribute('aria-label'),
                         node.getAttribute('data-filename'), node.innerText]
                        .some(value => value && value.trim() === name)
                    ));
                }""",
                arg={"ordinal": user_ordinal, "names": [path.name for path in files]},
                timeout=0,
            )
        except PlaywrightError as exc:
            raise AttachmentNotConfirmed("Submitted message did not contain the requested attachment") from exc

    async def _open_file_chooser(self, page: Page, files: tuple[Path, ...],
                                 *, payloads: list[FilePayload] | None = None) -> None:
        upload = payloads if payloads is not None else [str(path) for path in files]
        for name in self.ATTACH_BUTTON_NAMES:
            button = page.get_by_role("button", name=re.compile(re.escape(name), re.I)).last
            try:
                if await button.count() and await button.is_visible():
                    async with page.expect_file_chooser() as chooser_info:
                        await button.click()
                    chooser = await chooser_info.value
                    await chooser.set_files(upload)
                    return
            except PlaywrightError:
                continue
        raise AttachmentNotConfirmed("ChatGPT attachment control was not found")
