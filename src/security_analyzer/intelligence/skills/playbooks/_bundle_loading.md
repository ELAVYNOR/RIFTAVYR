# Compact skill loading order (Step 2.4)

For every hypothesis class, `SkillLoader` now loads in this order:
1. The class's short playbook (`playbooks/<category>.md`, <= 2 KB) — always.
2. The full skill file for that class (`vulnerabilities/<category>.md`) — only
   if the playbook's own `needs_detail: true` frontmatter flag is set, or the
   specialist explicitly requests it mid-task.
3. The matching technology skill (`technology/<stack>.md`) — always, if the
   stack is known from `inventory/api_intelligence.json`.

This is the loading-order half of Step 2.4; the per-class bundle mapping
itself lives in `intelligence/skill_loader.py` (`_CLASS_SKILL_BUNDLES`).
