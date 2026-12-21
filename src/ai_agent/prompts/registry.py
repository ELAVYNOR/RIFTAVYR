"""Versioned prompt templates. A changed template must bump its version."""
from __future__ import annotations

import string
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from jinja2 import Environment, FileSystemLoader, StrictUndefined, UndefinedError, meta

from ai_agent.core.errors import ContractValidationError, RegistryError

__all__ = ["PromptTemplate", "JinjaPromptTemplate", "TextPromptTemplate", "PromptRegistry", "template_dir"]

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def template_dir() -> Path:
    """Central location of the Jinja prompt templates (system_prompt.jinja, scope.jinja)."""
    return TEMPLATES_DIR


@dataclass(frozen=True, slots=True)
class PromptTemplate:
    prompt_id: str
    version: str
    template: str
    output_schema: Mapping[str, Any] | None = None

    def variables(self) -> frozenset[str]:
        return frozenset(n for _, n, _, _ in string.Formatter().parse(self.template) if n)

    def render(self, **values: object) -> str:
        missing = self.variables() - set(values)
        if missing:
            raise ContractValidationError(f"prompt {self.prompt_id}@{self.version} missing variables: {', '.join(sorted(missing))}")
        return self.template.format(**values)


@dataclass(frozen=True, slots=True)
class JinjaPromptTemplate(PromptTemplate):
    """File-backed Jinja template; strict about undefined variables."""

    def _env(self) -> Environment:
        return Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), undefined=StrictUndefined,
                           autoescape=False)  # noqa: S701 - prompts, not HTML

    def variables(self) -> frozenset[str]:
        return frozenset(meta.find_undeclared_variables(self._env().parse(self.template)))

    def render(self, **values: object) -> str:
        try:
            return self._env().from_string(self.template).render(**values)
        except UndefinedError as exc:
            raise ContractValidationError(f"prompt {self.prompt_id}@{self.version}: {exc}") from exc


@dataclass(frozen=True, slots=True)
class TextPromptTemplate(PromptTemplate):
    """Literal prompt text; braces are content, not placeholders."""

    def variables(self) -> frozenset[str]:
        return frozenset()

    def render(self, **values: object) -> str:
        return self.template


def _version_key(version: str) -> tuple[tuple[int, object], ...]:
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in version.replace("-", ".").split("."))


class PromptRegistry:
    def __init__(self) -> None:
        self._items: dict[str, dict[str, PromptTemplate]] = {}

    def register(self, prompt: PromptTemplate) -> None:
        if not prompt.prompt_id.strip() or not prompt.version.strip():
            raise RegistryError("prompt id and version are required")
        versions = self._items.setdefault(prompt.prompt_id, {})
        existing = versions.get(prompt.version)
        if existing is not None and (existing.template != prompt.template or existing.output_schema != prompt.output_schema):
            raise RegistryError(f"prompt {prompt.prompt_id!r} changed without a version bump")
        versions[prompt.version] = prompt

    def load_templates(self, directory: str | Path | None = None, version: str = "1") -> int:
        base = Path(directory) if directory else TEMPLATES_DIR
        if not base.is_dir():
            raise RegistryError(f"prompt template directory is missing: {base}")
        count = 0
        for path in sorted(base.glob("*.jinja")):
            self.register(JinjaPromptTemplate(path.stem, version, path.read_text(encoding="utf-8")))
            count += 1
        return count

    def load_library(self) -> int:
        """Register the Jinja templates and every centrally owned prompt text."""
        from ai_agent.prompts.texts import TEXT_PROMPTS

        count = self.load_templates()
        for prompt_id, text in TEXT_PROMPTS.items():
            self.register(TextPromptTemplate(prompt_id, "1", text))
        from ai_agent.prompts.projects import register_project_prompts

        project_count = register_project_prompts(self)
        return count + len(TEXT_PROMPTS) + project_count

    def require(self, prompt_id: str, version: str | None = None) -> PromptTemplate:
        prompt = self.get(prompt_id, version)
        if prompt is None:
            raise RegistryError(f"prompt {prompt_id!r} version {version or 'latest'} is not registered")
        return prompt

    def get(self, prompt_id: str, version: str | None = None) -> PromptTemplate | None:
        versions = self._items.get(prompt_id, {})
        if version is not None:
            return versions.get(version)
        return versions[max(versions, key=_version_key)] if versions else None

    def output_schema(self, prompt_id: str, version: str | None = None) -> Mapping[str, Any] | None:
        """Return the schema registered with a prompt, if that prompt has one."""
        prompt = self.get(prompt_id, version)
        return prompt.output_schema if prompt is not None else None

    def ids(self) -> list[str]:
        return sorted(self._items)
