"""
BrineLock: Command-Line Interface (CLI)

Provides command-line utilities for token management, ledger audits,
benchmarks, real-time web dashboard, and MCP server execution.
"""

from __future__ import annotations
import argparse
import json
import sys
import os

from brinelock.core.capabilities import CapabilityAuthority, Caveat
from brinelock.core.asymmetric_tokens import AsymmetricCapabilityAuthority
from brinelock.vibe import get_default_session, undo as vibe_undo
from brinelock.ui.tui import render_banner, render_token_scorecard, console
from brinelock_bench.run_benchmarks import SentinelBenchmarkSuite


def cmd_token_mint(args):
    tools = [t.strip() for t in args.tools.split(",") if t.strip()]
    caveats = args.caveats if args.caveats else []

    if args.asymmetric:
        auth = AsymmetricCapabilityAuthority()
        token = auth.mint_root_token(
            subject=args.subject,
            allowed_tools=tools,
            ttl_seconds=args.ttl,
            caveats=caveats,
        )
        console.print(f"[bold green]✔ Minted Asymmetric Ed25519 Token:[/bold green] {token.token_id}")
    else:
        auth = CapabilityAuthority()
        token = auth.mint_root_token(
            subject=args.subject,
            allowed_tools=tools,
            ttl_seconds=args.ttl,
            caveats=[Caveat(c) for c in caveats],
        )
        console.print(f"[bold green]✔ Minted HMAC-SHA256 Token:[/bold green] {token.token_id}")

    if args.output:
        with open(args.output, "w") as f:
            f.write(json.dumps(token.to_dict(), indent=2))
        console.print(f"[dim]Saved token to {args.output}[/dim]")
    else:
        console.print(json.dumps(token.to_dict(), indent=2))




def cmd_doctor(args):
    from brinelock.cli.doctor import BrineLockDoctor
    doctor = BrineLockDoctor()
    report = doctor.scan_directory(args.path)
    if args.sarif:
        print(json.dumps(report.to_sarif(), indent=2))
    elif args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.format_pretty())
    sys.exit(0 if report.passed else 1)


def cmd_bench(args):
    suite = SentinelBenchmarkSuite()
    success = suite.run_all()
    sys.exit(0 if success else 1)


def cmd_mcp(args):
    console.print("[dim]Starting BrineLock MCP Stdio Server...[/dim]")
    from brinelock.gateway.gateway import SentinelGateway
    from brinelock.mcp.server import SentinelMcpServer
    gateway = SentinelGateway()
    server = SentinelMcpServer(gateway=gateway)
    for line in sys.stdin:
        if line.strip():
            resp = server.handle_request(line)
            sys.stdout.write(resp + "\n")
            sys.stdout.flush()


def cmd_dashboard(args):
    try:
        import uvicorn
        from brinelock.web.app import create_app
        app = create_app()
        # Automatically read cloud dynamic PORT environment variable (Render, Railway, Fly.io, Heroku)
        port = int(os.environ.get("PORT", args.port))
        host = os.environ.get("HOST", args.host)
        console.print(f"[bold green]✔ Launching BrineLock Live Console on http://{host}:{port}[/bold green]")
        uvicorn.run(app, host=host, port=port, log_level="warning")
    except ImportError as e:
        console.print(f"[bold red]❌ Dashboard requires fastapi and uvicorn: {e}[/bold red]")
        console.print("[dim]Install via: pip install fastapi uvicorn[/dim]")


def cmd_undo(args):
    rolled = vibe_undo(steps=args.steps)
    if rolled:
        console.print(f"[bold green]✔ Rolled back {len(rolled)} action(s): {rolled}[/bold green]")
    else:
        console.print("[yellow]No committed actions to roll back.[/yellow]")


def cmd_status(args):
    session = get_default_session()
    stat = session.status()
    console.print(json.dumps(stat, indent=2))


def main():
    parser = argparse.ArgumentParser(
        prog="brinelock",
        description="BrineLock CLI: Deterministic Security & Rollback Gateway for AI Agents",
    )
    subparsers = parser.add_subparsers(dest="command")

    # token-mint
    mint_p = subparsers.add_parser("token-mint", help="Mint a new capability token")
    mint_p.add_argument("--subject", default="agent-worker-1", help="Agent or task subject")
    mint_p.add_argument("--tools", default="read_file,write_file", help="Comma-separated allowed tools")
    mint_p.add_argument("--ttl", type=float, default=3600.0, help="TTL in seconds")
    mint_p.add_argument("--caveat", action="append", dest="caveats", help="Caveat string constraint")
    mint_p.add_argument("--asymmetric", action="store_true", help="Use Ed25519 asymmetric token")
    mint_p.add_argument("-o", "--output", help="Output file path for token JSON")

    # bench
    subparsers.add_parser("bench", help="Run BrineLock-Bench adversarial attack benchmark suite")

    # mcp
    subparsers.add_parser("mcp", help="Run Model Context Protocol (MCP) JSON-RPC stdio server")

    # dashboard
    dash_p = subparsers.add_parser("dashboard", help="Start the live real-time web dashboard console")
    dash_p.add_argument("--host", default="127.0.0.1", help="Host interface (defaults to 127.0.0.1; set HOST=0.0.0.0 or --host 0.0.0.0 for cloud)")
    dash_p.add_argument("--port", type=int, default=8000, help="Port to listen on")

    # undo
    undo_p = subparsers.add_parser("undo", help="Undo/Rollback the last committed agent action")
    undo_p.add_argument("--steps", type=int, default=1, help="Number of actions to rollback")

    # status
    subparsers.add_parser("status", help="Show active security session status")


    doc_p = subparsers.add_parser("doctor", help="Audit local MCP configs, .env files, and lockfiles for vulnerabilities")
    doc_p.add_argument("path", nargs="?", default=".", help="Project directory to audit (default: .)")
    doc_p.add_argument("--json", action="store_true", help="Output machine-readable JSON report")
    doc_p.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 report for GitHub Security")
    doc_p.set_defaults(func=cmd_doctor)

    args = parser.parse_args()

    if args.command == "token-mint":
        cmd_token_mint(args)
    elif args.command == "bench":
        cmd_bench(args)
    elif args.command == "mcp":
        cmd_mcp(args)
    elif args.command == "dashboard":
        cmd_dashboard(args)
    elif args.command == "undo":
        cmd_undo(args)
    elif args.command == "status":
        cmd_status(args)
    elif args.command == "doctor":
        cmd_doctor(args)
    else:
        render_banner()
        parser.print_help()


if __name__ == "__main__":
    main()
