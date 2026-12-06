# Agent compatibility

Each row is a format checked against the listed page on 6 Dec 2026. A format that was not checked is not shipped.

| Agent | File in this repository | Verification | Document |
| --- | --- | --- | --- |
| Any agent that reads Agent Skills | `skills/btq-pqc-migrate/SKILL.md` | Verified. `name` matches the parent directory. Frontmatter has `name` and `description`. | https://agentskills.io/specification |
| skills CLI | same `SKILL.md` | Verified that `npx skills add` discovers `skills/<name>/SKILL.md`, and that a local directory is a valid source. The public command is `npx skills add btq-open-source-tools/btq-pqc-migrate`. | https://github.com/vercel-labs/skills/blob/main/docs/commands.md |
| Claude Code | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, and the skill directory | Verified. Manifest `name` is kebab-case. Skills live under `skills/<name>/SKILL.md`. The marketplace file is `.claude-plugin/marketplace.json`, and a relative plugin source of `.` is the repository root. Install with `claude plugin install btq-pqc-migrate --marketplace btq-open-source-tools/btq-pqc-migrate`. | https://code.claude.com/docs/en/plugins/install |
| Codex, Cursor, Amp, Jules, and other readers of the file | `AGENTS.md` | Verified. The file is plain Markdown with no required fields. The agents.md page names Codex, Amp, Jules, Cursor, and Factory among the tools that use it. | https://agents.md/ |
| Cursor project rules | `.cursor/rules/btq-pqc-migrate.mdc` | Verified. Project rules are `.mdc` files under `.cursor/rules` with `description`, `globs`, and `alwaysApply`. `alwaysApply: true` includes the rule in every chat. The same page says the Terminal UI does not read `.mdc` files. That surface reads `AGENTS.md`, which is also generated. | https://cursor.com/docs/context/rules |
| GitHub Copilot and VS Code agents | `.github/copilot-instructions.md` and `.github/instructions/btq-pqc-migrate.instructions.md` | Verified. Repo instructions are Markdown. A scoped file may set `name`, `description`, and `applyTo`. | https://code.visualstudio.com/docs/agents/reference/custom-instructions-reference |
| Gemini CLI | `GEMINI.md` | Verified. `GEMINI.md` is the default context file and is Markdown. | https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/gemini-md.md |
| Windsurf | `.windsurf/rules/btq-pqc-migrate.md` | Verified. Workspace rules are one Markdown file per rule under `.windsurf/rules`, with a `trigger` of `always_on`, `model_decision`, `glob`, or `manual`. This file uses `always_on`. The documented limit is 12,000 characters per file. | https://docs.windsurf.com/windsurf/cascade/memories |
| Cline | `.clinerules/btq-pqc-migrate.md` | Verified. Workspace rules are Markdown files in `.clinerules/` or `.cline/rules/`. Cline also reads `AGENTS.md`. | https://docs.cline.bot/customization/cline-rules |
| Local CLI | `python -m btq_pqc_migrate` | Implemented in this repository. No agent is required. | |
| Local MCP | `python -m btq_pqc_migrate mcp` | Verified the stdio framing: one JSON-RPC message per line on stdin and stdout, and logging only on stderr. The process does not listen on a port. | https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio |

## Not verified

Roo. No official Roo document was read for its rules filename, so no Roo file is generated. Cline's own page says Cline also reads `.windsurfrules` and `AGENTS.md`. That is not a claim about Roo.
