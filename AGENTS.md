# AGENTS.md: Development & Collaboration Directives

## 1. Primary Operating Rules
* **Lead Engineer:** Tanmay (2nd-year B.Tech CSE, MAIT).
* **Execution Engine:** Antigravity (Advanced Agentic Assistant, Google DeepMind).
* **Deep-Thinking Architect:** Claude (via Claude Code CLI `claude -p` or web dispatches).
* **Hardware Constraints:** 2 CPU cores, ~4 GB RAM, HDD. Run ONE heavy process at a time. Always wrap potentially hanging commands in `timeout`.
* **Token Reduction:** Follow Decision Ladder. Use `ast-grep`, `rg`, `jq`, `tokei`. Strip output with `rtk`.
* **Zero Secret Leakage:** Never print or inline API keys or tokens. Read from environment variables only.

## 2. Shared Source of Truth
* All high-level decisions, architecture choices, competitive analyses, and project status MUST be maintained in `PROJECT_CONTEXT.md`.
* After any major architectural discussion with Claude, update `PROJECT_CONTEXT.md` under Section 6 (Changelog) and relevant component sections.

## 3. Invoking Claude for Deep Thinking
* To get Claude's deep-thinking review on an architecture proposal:
  - Run `bash scripts/ask_claude.sh "<detailed architecture question>"`
  - Output is saved to `docs/architecture_deliberations/`.
