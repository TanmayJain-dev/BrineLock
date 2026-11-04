"""
Agent-Sentinel: Terminal UI & Visual Diff Console

Rich terminal visualization for security scorecards, unified diffs,
audit ledger chains, and interactive Human-In-The-Loop approval dialogues.
"""

from __future__ import annotations
import json
import time
from typing import Any, Optional

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.syntax import Syntax

from agent_sentinel.core.capabilities import CapabilityToken
from agent_sentinel.shadow.runner import StateDiff
from agent_sentinel.ledger.action_ledger import LedgerEntry


console = Console()


def render_banner():
    console.print(
        Panel(
            "[bold white]AGENT-SENTINEL 🛡️[/bold white]\n"
            "[dim cyan]Deterministic Capability Security & Virtual Dry-Run Runtime for AI Agents[/dim cyan]",
            border_style="bright_blue",
            expand=False,
        )
    )


def render_token_scorecard(token: CapabilityToken):
    table = Table(title="[bold yellow]Active Capability Token Scorecard[/bold yellow]", border_style="yellow")
    table.add_column("Property", style="bold cyan")
    table.add_column("Value", style="white")

    table.add_row("Token ID", token.token_id)
    table.add_row("Subject / Agent", token.subject)
    table.add_row("Issuer", token.issuer)
    table.add_row("Delegation Depth", f"{token.delegation_depth} / {token.max_delegation_depth}")

    ttl_remaining = max(0.0, token.expires_at - time.time())
    table.add_row("TTL Remaining", f"{ttl_remaining:.1f}s")
    table.add_row("Allowed Tools", ", ".join(f"[green]{t}[/green]" for t in token.allowed_tools))

    caveats_formatted = "\n".join(f"• [dim]{c}[/dim]" for c in token.caveats) if token.caveats else "(None)"
    table.add_row("Active Caveats", caveats_formatted)
    table.add_row("Signature", f"[dim]{token.signature[:24]}... (HMAC-SHA256)[/dim]")

    console.print(table)


def render_state_diff(diff: StateDiff):
    title = f"[bold magenta]Shadow Dry-Run State Diff: {diff.tool_name}[/bold magenta]"
    content = Text()
    content.append(f"Action Class: {diff.action_class.value}\n", style="bold white")
    content.append(f"Shadow Engine: {diff.shadow_type}\n", style="cyan")
    content.append(f"Summary: {diff.diff_summary}\n\n", style="bold yellow")

    if diff.fs_diff and diff.fs_diff.unified_diff:
        console.print(Panel(content, title=title, border_style="magenta"))
        syntax = Syntax(diff.fs_diff.unified_diff, "diff", theme="monokai", line_numbers=True)
        console.print(syntax)
    else:
        content.append(f"Details:\n{json.dumps(diff.to_dict(), indent=2)}", style="dim")
        console.print(Panel(content, title=title, border_style="magenta"))


def render_security_interception(attack_name: str, error_message: str):
    alert_text = Text()
    alert_text.append(f"THREAT NEUTRALIZED: {attack_name}\n\n", style="bold red")
    alert_text.append(f"Deterministic Enforcement:\n{error_message}", style="white")

    console.print(
        Panel(
            alert_text,
            title="[bold red]🚨 SENTINEL POLICY GATE INTERCEPTION[/bold red]",
            border_style="red",
        )
    )


def render_ledger(entries: list[LedgerEntry]):
    table = Table(title="[bold green]Append-Only Cryptographic Action Ledger[/bold green]", border_style="green")
    table.add_column("ID", style="bold cyan", width=5)
    table.add_column("Time", style="dim", width=10)
    table.add_column("Tool", style="bold white", width=18)
    table.add_column("Class", style="yellow", width=22)
    table.add_column("Status", style="bold", width=15)
    table.add_column("Merkle Hash", style="dim", width=16)

    for e in entries:
        status_color = "green" if e.status == "COMMITTED" else "cyan" if e.status == "COMPENSATED" else "red"
        t_str = time.strftime("%H:%M:%S", time.localtime(e.timestamp))
        table.add_row(
            str(e.entry_id),
            t_str,
            e.tool_name,
            e.action_class,
            f"[{status_color}]{e.status}[/{status_color}]",
            f"{e.entry_hash[:12]}...",
        )

    console.print(table)
