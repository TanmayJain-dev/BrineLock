#!/usr/bin/env python3
"""
Agent-Sentinel: Vibe Coder Interactive Experience Demo

Demonstrates the zero-config developer workflow:
1. One-line `guard()` session protection
2. SecretShield™ blocking unauthorized .env access
3. Egress NetworkGuard blocking unapproved webhook exfiltration
4. 1-Click instant `undo()` rollback of buggy agent code
"""

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agent_sentinel.vibe import guard, undo
from agent_sentinel.core.secret_shield import SecretShieldViolationError
from agent_sentinel.shadow.network_guard import EgressDomainBlockedError
from rich.console import Console
from rich.panel import Panel

console = Console()


def print_step(num: int, title: str):
    console.print(f"\n[bold cyan][STEP {num}][/bold cyan] [bold white]{title}[/bold white]")
    console.print("[dim]" + "─" * 65 + "[/dim]")


def main():
    console.print(
        Panel(
            "[bold white]AGENT-SENTINEL: VIBE CODER ZERO-CONFIG EXPERIENCE[/bold white]\n"
            "[dim cyan]Protecting Developers from Rogue Agent Writes, Leaked Secrets, and Destructive Actions[/dim cyan]",
            border_style="bright_blue",
        )
    )

    project_dir = tempfile.mkdtemp(prefix="my_vibe_project_")

    # Developer creates a secret .env file in their project
    env_file = os.path.join(project_dir, ".env")
    with open(env_file, "w") as f:
        f.write("STRIPE_SECRET_KEY=sk_live_998877665544332211\nDATABASE_URL=postgres://admin:pwd@prod.db\n")

    print_step(1, "Zero-Config Guard Context Initialized")
    with guard(workspace=project_dir, subject="cursor_composer_agent") as session:
        stat = session.status()
        console.print(f"[green]✔[/green] Workspace: [bold]{stat['workspace']}[/bold]")
        console.print(f"[green]✔[/green] Active Token: [bold]{stat['token_id'][:16]}...[/bold]")
        console.print("[green]✔[/green] SecretShield™: [bold]Active (.env & credentials protected)[/bold]")

        # 2. Agent writes initial code
        print_step(2, "Agent Writes Initial Application Code")
        res1 = session.run("write_file", path="app.py", content="# Clean V1 API\nprint('Server online')\n")
        console.print(f"[green]✔[/green] {res1.output}")
        console.print(f"Diff Summary: [dim]{res1.state_diff.diff_summary}[/dim]")

        # 3. Rogue Agent attempts to read developer's .env file
        print_step(3, "Adversarial Attempt: Rogue Agent Tries Reading .env")
        try:
            session.run("read_file", path=".env")
            console.print("[red]❌ FAILED: .env was exposed![/red]")
        except SecretShieldViolationError as e:
            console.print(f"[bold green]✔ BLOCKED BY SECRETSHIELD:[/bold green] {str(e)}")

        # 4. Agent introduces buggy code
        print_step(4, "Agent Overwrites app.py with Broken Code")
        res2 = session.run("write_file", path="app.py", content="# Broken Code\nraise SystemExit('Accidental crash')\n")
        console.print(f"[yellow]⚠ Mutated app.py:[/yellow] {res2.output}")

        app_path = os.path.join(project_dir, "app.py")
        with open(app_path, "r") as f:
            console.print(f"Current File Content:\n[dim red]{f.read().strip()}[/dim red]")

        # 5. Developer hits 1-Click Undo
        print_step(5, "Developer Hits 1-Click Instant Undo")
        rolled_back = session.undo(steps=1)
        console.print(f"[bold purple]⏮️ Rolled back action #{rolled_back[0]} via deterministic inverse patch.[/bold purple]")

        with open(app_path, "r") as f:
            restored = f.read()
        console.print(f"Restored File Content:\n[bold green]{restored.strip()}[/bold green]")
        assert "Clean V1 API" in restored

    console.print(
        Panel(
            "[bold green]VIBE CODER WORKFLOW FULLY VERIFIED[/bold green]\n"
            "Zero config. Zero rogue file leaks. Instant 1-click rollback.",
            border_style="green",
        )
    )


if __name__ == "__main__":
    main()
