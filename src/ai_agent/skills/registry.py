"""Skill registry."""
from __future__ import annotations

from pathlib import Path

from ai_agent.contracts.tools import SkillSpec
from ai_agent.core.registry import Registry

__all__ = ["SkillRegistry"]


class SkillRegistry(Registry[SkillSpec]):
    def __init__(self) -> None:
        super().__init__("skill")
        self.problems: dict[str, str] = {}

    def add(self, spec: SkillSpec, *, replace: bool = False) -> SkillSpec:
        return self.register(spec.skill_id, spec, replace=replace)

    def load_directory(self, root: str | Path, *, max_bytes: int = 262144) -> int:
        count = 0
        base = Path(root)
        for path in sorted(base.rglob("*.md")):
            if path.is_symlink() or not path.is_file() or path.stat().st_size > max_bytes:
                continue
            self.add(SkillSpec(skill_id=path.relative_to(base).with_suffix("").as_posix(),
                               instructions=path.read_text(encoding="utf-8")), replace=True)
            count += 1
        return count

    def load_library(self) -> int:
        """Register every skill the engine loader can discover (packaged, env and registered dirs)."""
        from ai_agent.engine.agent_engine import skills as lib

        count = 0
        described = {f"{c}/{i['name']}": i["description"] for c, items in lib.get_available_skills().items() for i in items}
        seen: set[str] = set()
        self.problems = {}
        for root in lib.skill_search_dirs():  # highest precedence first
            for path in sorted(root.glob("*/*.md")):
                sid = f"{path.parent.name}/{path.stem}"
                if sid in seen or path.stem.lower() == "readme":
                    continue
                seen.add(sid)
                files = lib._candidate_skill_files(sid)
                if len(files) != 1:
                    self.problems[sid] = f"resolves to {len(files)} files"
                    continue
                try:
                    meta, body = lib._parse_skill_content(files[0].read_text(encoding="utf-8"), files[0])
                except (OSError, ValueError) as exc:
                    self.problems[sid] = f"unreadable: {type(exc).__name__}"
                    continue
                if not body.strip():
                    self.problems[sid] = "empty skill"
                    continue
                desc = described.get(sid) or " ".join(meta.get("description", "").split())
                tags = (path.parent.name,) + (("jinja",) if meta.get("template") == "jinja" else ())
                self.add(SkillSpec(skill_id=sid, instructions=body, description=desc, tags=tags), replace=True)
                count += 1
        return count

    def register_project_directory(self, path: str | Path) -> int:
        """Add a project's skills (<root>/<category>/<name>.md) without touching core code."""
        from ai_agent.engine.agent_engine import skills as lib

        if not Path(path).is_dir():
            raise FileNotFoundError(f"skill directory does not exist: {path}")
        lib.register_skill_dir(path)
        return self.load_library()

    def render(self, skill_id: str, *, supports_images: bool = True, coverage_tools: bool = True) -> str | None:
        from ai_agent.engine.agent_engine import skills as lib

        got = lib.load_skills([skill_id], supports_images=supports_images, coverage_tools=coverage_tools)
        return next(iter(got.values()), None)
