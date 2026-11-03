# Agent-Sentinel 🛡️
> Deterministic, Capability-Based Security & Virtual Dry-Run Middleware for Autonomous AI Agents

[![Status](https://img.shields.io/badge/Status-Architecture%20Phase-blue.svg)](PROJECT_CONTEXT.md)
[![License](https://img.shields.io/badge/License-Apache%202.0-green.svg)](#)

Agent-Sentinel is a lightweight, high-performance security shim designed for modern autonomous AI agent runtimes (LangGraph, CrewAI, AutoGen, Hermes, and custom LLM tool-calling loops).

---

## The Core Problem
Autonomous agents reading untrusted content (emails, web pages, PDFs) can be hijacked via indirect prompt injection. If an agent has direct tool access, malicious input can trick the LLM into invoking destructive tools—such as deleting databases, stealing API keys, or firing unauthorized webhooks.

## The Solution
Agent-Sentinel decouples **intent** from **execution**:
1. **Capability Tokens (Least Privilege):** Untrusted content is treated as inert literal data. The agent can only execute tools explicitly permitted by a cryptographically signed capability token with tight scopes and TTLs.
2. **Shadow-World Preview (Dry-Run):** High-impact actions are evaluated in a virtual sandbox, generating a verifiable state diff (files modified, DB records affected, external API payloads).
3. **Action Ledger & Compensation:** All executed operations are logged in an append-only ledger paired with pre-registered Saga rollback handlers.

---

## Repository Structure
* `PROJECT_CONTEXT.md` - The living master source of truth, containing market audits, technical constraints, and system specifications.
* `CLAUDE.md` - Instructions and persona configuration for Claude Code deep-thinking reviews.
* `AGENTS.md` - Execution directives for Antigravity, subagents, and Hermes.
* `docs/original_proposal/` - Raw background research, 36-feature catalogue, and initial pitch notes.
* `docs/evaluations/` - Exhaustive feasibility, competitor, and cost audit reports.
* `docs/architecture_deliberations/` - Structured deep-thinking exchanges and design specs between Claude and Antigravity.
* `scripts/` - Automation and agent-to-agent communication bridge tools.

---

## Development & Collaboration
This project is engineered by **Tanmay** in continuous co-design with **Antigravity** (Google DeepMind systems agent) and **Claude** (Anthropic deep-thinking architect).
