"""
Agent-Sentinel: Command-Line Interface (CLI)

Provides command-line utilities for token management, ledger audits,
benchmarks, and MCP server execution.
"""

from __future__ import annotations
import argparse
import json
import sys
import os

from agent_sentinel.core.capabilities import CapabilityAuthority, Caveat
from agent_sentinel.core.asymmetric_tokens import AsymmetricCapabilityAuthority
from agent_sentinel.ui.tui import render_banner, render_token_scorecard, console
from sentinel_bench.run_benchmarks import SentinelBenchmarkSuite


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


def cmd_bench(args):
    suite = SentinelBenchmarkSuite()
    success = suite.run_all()
    sys.exit(0 if success else 1)


def cmd_mcp(args):
    console.print("[dim]Starting Agent-Sentinel MCP Stdio Server...[/dim]")
    from agent_sentinel.gateway.gateway import SentinelGateway
    from agent_sentinel.mcp.server import SentinelMcpServer
    gateway = SentinelGateway()
    server = SentinelMcpServer(gateway=gateway)
    # stdio loop
    for line in sys.stdin:
        if line.strip():
            resp = server.handle_request(line)
            sys.stdout.write(resp + "\n")
            sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Agent-Sentinel CLI: Deterministic Security & Dry-Run Runtime for AI Agents",
    )
    subparsers = parser.add_subparsers(dest="command")

    # token mint
    mint_p = subparsers.add_parser("token-mint", help="Mint a new capability token")
    mint_p.add_argument("--subject", default="agent-worker-1", help="Agent or task subject")
    mint_p.add_argument("--tools", default="read_file,write_file", help="Comma-separated allowed tools")
    mint_p.add_argument("--ttl", type=float, default=3600.0, help="TTL in seconds")
    mint_p.add_argument("--caveat", action="append", dest="caveats", help="Caveat string constraint")
    mint_p.add_argument("--asymmetric", action="store_true", help="Use Ed25519 asymmetric token")
    mint_p.add_argument("-o", "--output", help="Output file path for token JSON")

    # bench
    subparsers.add_parser("bench", help="Run Sentinel-Bench adversarial attack benchmark suite")

    # mcp
    subparsers.add_parser("mcp", help="Run Model Context Protocol (MCP) JSON-RPC stdio server")

    args = parser.parse_args()

    if args.command == "token-mint":
        cmd_token_mint(args)
    elif args.command == "bench":
        cmd_bench(args)
    elif args.command == "mcp":
        cmd_mcp(args)
    else:
        render_banner()
        parser.print_help()


if __name__ == "__main__":
    main()
