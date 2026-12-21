"""PDF export of the canonical self-contained RIFTAVYR HTML report.

The PDF deliberately has no independent finding/report layout. HtmlRenderer is
the single source of presentation structure; WeasyPrint converts that HTML.
"""
from __future__ import annotations

import os
import platform
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from security_analyzer.core.installer.reporting_runtime import prepare_pdf_import
from security_analyzer.reporting.html_renderer import HtmlRenderer


def _prepare_weasyprint_dlls() -> None:
    prepare_pdf_import(environment=os.environ, os_name=os.name, architecture=platform.machine())


def _safe_url(url: str) -> str:
    """Drop URL credentials and redact every query value before it reaches a PDF."""
    parsed = urlsplit(str(url or ""))
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = host + (f":{parsed.port}" if parsed.port else "")
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    query = urlencode([(key, "[REDACTED]") for key, _ in pairs])
    return urlunsplit((parsed.scheme, netloc, parsed.path, query, ""))


class PdfRenderer:
    """Convert the canonical HTML report to PDF without a second report template."""

    def render(
        self,
        report: dict[str, Any],
        destination: str | Path,
        *,
        html_content: str | None = None,
    ) -> str:
        try:
            _prepare_weasyprint_dlls()
            from weasyprint import HTML
        except (ImportError, OSError) as exc:
            raise RuntimeError(
                "PDF export requires WeasyPrint and its host libraries; "
                "rerun the native installer for the reporting runtime and make Pango available to WeasyPrint."
            ) from exc

        output = Path(destination)
        output.parent.mkdir(parents=True, exist_ok=True)
        content = html_content if html_content is not None else HtmlRenderer().render(report)
        HTML(string=content, base_url=output.parent.resolve().as_uri()).write_pdf(str(output))

        if not output.is_file() or output.stat().st_size < 5:
            raise RuntimeError("PDF renderer returned without creating a valid PDF")
        with output.open("rb") as stream:
            if stream.read(5) != b"%PDF-":
                raise RuntimeError("PDF output does not have a valid PDF signature")
        return str(output)

