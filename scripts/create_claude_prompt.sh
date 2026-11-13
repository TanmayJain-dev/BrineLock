#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
DISPATCH_DIR="$REPO_DIR/docs/architecture_deliberations/claude_dispatches"
mkdir -p "$DISPATCH_DIR"

DISPATCH_FILE="$DISPATCH_DIR/ready_for_claude_web.md"

cat << 'EOF' > "$DISPATCH_FILE"
You are acting as the Principal Distributed Systems, Cryptography & AI Security Architect for Agent-Sentinel, working in partnership with Tanmay (Lead Engineer) and Antigravity (Google DeepMind systems agent).

CONTEXT & REPOSITORY:
- Project: Agent-Sentinel (A deterministic, capability-based security & virtual dry-run middleware for autonomous AI agents)
- Repository: https://github.com/TanmayJain-dev/agent-sentinel (Private stealth repo)
- Target Integrations: LangGraph, AutoGen, CrewAI, Hermes Agent, Claude Code
- Hardware Constraints: 2 CPU cores, ~4GB RAM (100% deterministic security enforcement OUTSIDE the LLM; no heavy background microVMs)

Please review the following deliberation request and deliver a deep-thinking, rigorous architectural response addressing formal threat models, data structures, trade-offs, and failure modes:

EOF

if [ $# -gt 0 ]; then
    echo "$*" >> "$DISPATCH_FILE"
else
    cat "$REPO_DIR/docs/architecture_deliberations/001_initial_synthesis_and_wedge.md" >> "$DISPATCH_FILE"
fi

echo "" >> "$DISPATCH_FILE"
echo "---" >> "$DISPATCH_FILE"
echo "*Please deliver your analysis with concrete interface definitions, formal edge cases, and actionable recommendations.*" >> "$DISPATCH_FILE"

echo "================================================================="
echo "✅ FREE-TIER CLAUDE WEB PROMPT GENERATED:"
echo "File: $DISPATCH_FILE"
echo "================================================================="
echo "You can copy the contents of this file and paste directly into claude.ai!"
