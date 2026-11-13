#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
OUTPUT_DIR="$REPO_DIR/docs/architecture_deliberations"
DISPATCH_DIR="$OUTPUT_DIR/claude_dispatches"

mkdir -p "$OUTPUT_DIR" "$DISPATCH_DIR"

if [ $# -eq 0 ]; then
    echo "Usage: $0 "<Question or architectural topic for Claude>""
    exit 1
fi

PROMPT="$*"
DELIBERATION_FILE="$OUTPUT_DIR/${TIMESTAMP}_deliberation.md"
DISPATCH_FILE="$DISPATCH_DIR/latest_claude_dispatch.md"

cat << EOF > "$DISPATCH_FILE"
# ARCHITECTURAL DISPATCH TO CLAUDE
**Timestamp:** $(date)
**Project:** Agent-Sentinel
**Context File:** `PROJECT_CONTEXT.md`

## Architectural Prompt:
$PROMPT

---
*Instructions for Claude: Review `PROJECT_CONTEXT.md` and `CLAUDE.md`. Deliver a deep-thinking, rigorous architectural breakdown addressing edge cases, formal threat models, data structures, and trade-offs. Avoid generic fluff.*
EOF

echo "=== Dispatch prompt prepared at: $DISPATCH_FILE ==="

# Check if claude CLI is available
if command -v claude >/dev/null 2>&1; then
    echo "Invoking Claude Code CLI non-interactively..."
    
    # Run claude -p with timeout
    set +e
    CLAUDE_OUTPUT=$(timeout 180 claude -p "$(cat "$DISPATCH_FILE")" 2>&1)
    EXIT_CODE=$?
    set -e

    if [ $EXIT_CODE -eq 0 ] && [[ "$CLAUDE_OUTPUT" != *"Not logged in"* ]]; then
        cat << EOF > "$DELIBERATION_FILE"
# Architecture Deliberation: $(date)

## Prompt Dispatched
$PROMPT

## Claude's Deep-Thinking Response
$CLAUDE_OUTPUT

## Next Action for Antigravity:
1. Review recommendations.
2. Update `PROJECT_CONTEXT.md` with verified interfaces and decisions.
EOF
        echo "=== Claude deliberation saved to: $DELIBERATION_FILE ==="
        cat "$DELIBERATION_FILE"
        exit 0
    else
        echo "[Notice] Claude CLI requires authentication (Output: $CLAUDE_OUTPUT)."
        echo "To use CLI directly: run 'claude login' in your terminal or 'export ANTHROPIC_API_KEY=...'."
        echo "For now, you can copy the prepared prompt directly from:"
        echo "  $DISPATCH_FILE"
        echo "and paste Claude's response into:"
        echo "  $DELIBERATION_FILE"
    fi
else
    echo "Claude CLI not found. You can copy the prepared dispatch from: $DISPATCH_FILE"
fi
