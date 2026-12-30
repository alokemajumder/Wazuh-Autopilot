"""Agent Skills (agentskills.io SKILL.md format) loaded through Strands' AgentSkills plugin.

Built-in skills ship as files under app/skills/; custom skills and edits live in the DB.
"""

import dataclasses
import logging
import re
from functools import lru_cache
from pathlib import Path

import yaml
from sqlalchemy.orm import Session
from strands import tool
from strands.vended_plugins.skills import Skill

from .config import get_config
from .models import SkillOverride

log = logging.getLogger(__name__)


@lru_cache
def builtin_skills() -> dict[str, Skill]:
    skills = {}
    try:
        for s in Skill.from_directory(get_config().skills_dir):
            skills[s.name] = s
    except Exception:
        log.exception("failed to load built-in skills")
    return skills


def _render(row: SkillOverride) -> str:
    front = {"name": row.id, "description": row.description,
             "metadata": {"category": row.category, "display_name": row.name, "standards": row.standards or []}}
    if row.tools:
        front["allowed-tools"] = " ".join(row.tools)
    return f"---\n{yaml.safe_dump(front, sort_keys=False)}---\n{row.body_md}"


def all_skills(db: Session) -> dict[str, Skill]:
    skills = dict(builtin_skills())
    for row in db.query(SkillOverride).all():
        try:
            skills[row.id] = Skill.from_content(_render(row))
        except Exception:
            log.exception("invalid custom skill %s", row.id)
    return skills


def for_prompt(skills: list[Skill]) -> list[Skill]:
    """The skills as the AgentSkills plugin should see them: without their filesystem path.

    With a path the plugin adds each skill's absolute SKILL.md location to the system prompt and lists files the
    agents have no tool to open. Reference files are read through read_skill_reference instead."""
    return [dataclasses.replace(s, path=None) for s in skills]


REFERENCE_MAX_CHARS = 12000
_HEADING = re.compile(r"^(#{1,4})\s+(.+?)\s*$")


def _sections(text: str) -> list[tuple[int, str, int, int]]:
    """(level, title, first line, last line + 1) for every markdown heading outside code fences. A section runs
    to the next heading of the same or a higher level, so it includes its sub-sections."""
    lines, heads, fenced = text.splitlines(), [], False
    for i, line in enumerate(lines):
        if line.lstrip().startswith("```"):
            fenced = not fenced
        m = None if fenced else _HEADING.match(line)
        if m:
            heads.append((len(m.group(1)), m.group(2), i))
    out = []
    for n, (level, title, start) in enumerate(heads):
        end = next((h[2] for h in heads[n + 1:] if h[0] <= level), len(lines))
        out.append((level, title, start, end))
    return out


def _reference_files(skill: Skill) -> dict[str, Path]:
    root = Path(skill.path) / "references" if skill.path else None
    if not root or not root.is_dir():
        return {}
    return {f.name: f for f in sorted(root.glob("*.md"))}


def reference_tool(skills: list[Skill]):
    """A read_skill_reference tool over the reference files of these skills, or None when they have none.

    References are long (an IR playbook is 60-100 KB), so the tool never returns one whole: it lists the
    sections, then returns one section at a time, capped at REFERENCE_MAX_CHARS."""
    refs = {s.name: files for s in skills if (files := _reference_files(s))}
    if not refs:
        return None

    @tool
    def read_skill_reference(skill_name: str, section: str = "", file: str = "") -> str:
        """Read the long-form reference a skill points to, such as an IR playbook's full procedure in
        references/playbook.md. Call it without a section to list the sections, then with a section title to
        read that section. Read only the sections you need.

        Args:
            skill_name: The skill whose reference to read, e.g. "ir-playbook-ransomware".
            section: Title of the section to read, as listed. Empty lists the sections.
            file: Reference file name when the skill has more than one. Empty reads the first.
        """
        files = refs.get(skill_name)
        if not files:
            return f"Skill '{skill_name}' has no reference files. Skills with references: {', '.join(sorted(refs))}"
        path = files.get(file or next(iter(files)))
        if path is None:
            return f"No reference file '{file}' in {skill_name}. Files: {', '.join(files)}"
        text = path.read_text(encoding="utf-8", errors="replace")
        sections = _sections(text)
        want = section.strip().lstrip("#").strip().lower()
        if not want:
            outline = [f"{'  ' * (level - 1)}- {title}" for level, title, _, _ in sections if level <= 3]
            return (f"{skill_name}/references/{path.name}: {len(text):,} characters. Sections:\n"
                    + "\n".join(outline)[:REFERENCE_MAX_CHARS]
                    + "\n\nCall read_skill_reference again with one of these titles as `section`.")
        match = (next((s for s in sections if s[1].lower() == want), None)
                 or next((s for s in sections if want in s[1].lower()), None))
        if match is None:
            return f"No section matching '{section}' in {path.name}. Call without a section to list them."
        level, title, start, end = match
        body = "\n".join(text.splitlines()[start:end])
        if len(body) > REFERENCE_MAX_CHARS:
            subs = [t for lv, t, st, _ in sections if start < st < end and lv == level + 1]
            body = (body[:REFERENCE_MAX_CHARS] + f"\n\n[Cut at {REFERENCE_MAX_CHARS:,} of {len(body):,} characters."
                    + (f" Read a sub-section instead: {'; '.join(subs)}]" if subs else "]"))
        return body

    return read_skill_reference


def skill_meta(skill: Skill, builtin_ids: set[str], used_by: list[str], updated_at=None) -> dict:
    md = skill.metadata or {}
    from .standards import standard_ref
    return {
        "id": skill.name, "name": md.get("display_name") or skill.name.replace("-", " ").title(),
        "description": skill.description, "category": md.get("category", "general"),
        "standards": [standard_ref(s) for s in md.get("standards") or []],
        "tools": skill.allowed_tools or [], "used_by": used_by, "builtin": skill.name in builtin_ids,
        "updated_at": updated_at.isoformat() if updated_at else None, "version": str(md.get("version", "1.0")),
    }
