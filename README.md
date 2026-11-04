# Agent-Sentinel 🛡️
> Deterministic Capability Security, State Diffs & Instant Rollback for Autonomous AI Agents

[![Status](https://img.shields.io/badge/Status-Production%20Ready-green.svg)](PROJECT_CONTEXT.md)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](#)
[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12-brightgreen.svg)](#)
[![Benchmarks](https://img.shields.io/badge/Sentinel--Bench-100%25%20Passed-success.svg)](#)

Agent-Sentinel is the zero-config security shim and virtual dry-run middleware for modern autonomous agent runtimes (**LangGraph, CrewAI, AutoGen, Hermes, Claude Code, Cursor Composer, and custom LLM tool loops**).

---

## The Vibe Coder Dilemma
Autonomous agents with direct tool access can accidentally:
- Execute `rm -rf` or overwrite weeks of working code without clean backups.
- Ingest indirect prompt injections from untrusted websites/PDFs that drop database tables.
- Leak sensitive `.env` files, Stripe keys, or AWS credentials to third-party endpoints.

**Agent-Sentinel guarantees:**
1. **Zero-Leak SecretShield™:** Automatic detection and hard isolation of `.env`, SSH keys, and credentials.
2. **Deterministic Capability Tokens (O-Caps):** Tools can only run if authorized by cryptographically signed HMAC or Ed25519 tokens enforced outside the model.
3. **Shadow-World Dry-Runs:** Copy-on-Write overlays and SQLite savepoints preview exact state diffs before touching disk.
4. **1-Click Instant Undo:** Every mutation is committed to an append-only hash-chained ledger paired with automated Saga inverse transactions.

---

## ⚡ Quickstart (Zero-Config Vibe Mode)

Install via pip:
```bash
pip install agent-sentinel
```

### 1. Protecting an Agent Session
```python
from agent_sentinel import guard, undo

with guard(workspace="./my_project") as session:
    # 1. Agent executes safe file write
    session.run("write_file", path="app.py", content="print('Hello World')")

    # 2. Rogue prompt injection tries to read your .env -> BLOCKED!
    # session.run("read_file", path=".env")  # Raises SecretShieldViolationError

    # 3. Agent made a mistake? Instant 1-click rollback!
    session.undo(steps=1)
```

### 2. Wrapping Custom Tools with `@protect`
```python
from agent_sentinel import protect

@protect
def deploy_feature(path: str, code: str):
    with open(path, "w") as f:
        f.write(code)
```

---

## 🖥️ Live Real-Time Web Console

Launch the built-in dark-mode developer dashboard with live activity feeds, visual diff previews, and 1-click approvals:
```bash
python3 -m agent_sentinel dashboard --port 8000
```
Open `http://localhost:8000` in your browser.

---

## 🔌 Framework Integrations

### LangGraph StateGraph Node
```python
from agent_sentinel.adapters.langgraph import LangGraphSentinelNode

# Drop directly into your LangGraph pipeline
node = LangGraphSentinelNode(gateway=sentinel_gateway)
state = node(current_state)

if state["hitl_interrupted"]:
    print("Class C action paused for human review:", state["hitl_payload"]["prompt"])
```

### Model Context Protocol (MCP) Server
Run Sentinel as an MCP gateway for **Claude Code** or **Cursor**:
```bash
python3 -m agent_sentinel mcp
```

---

## 🧪 Adversarial Attack Benchmarks (Sentinel-Bench)
Run the 10-scenario prompt injection and privilege escalation test harness:
```bash
python3 -m agent_sentinel bench
```
All 10 exploits are deterministically neutralized in $< 2\text{ms}$ total latency.

---

## 📂 Repository Structure
* `PROJECT_CONTEXT.md` - Living master source of truth, containing specifications, benchmarks, and threat models.
* `agent_sentinel/` - Core capability kernel, SecretShield, virtual dry-run sandboxes, ledger, and web console.
* `sentinel_bench/` - Adversarial prompt injection & capability bypass test harness (10 attack scenarios).
* `docs/evaluations/` - Exhaustive feasibility, competitor, and cost audit reports.
* `docs/architecture_deliberations/` - Design specs between Claude and Antigravity.
* `scripts/` - Automation and agent-to-agent communication bridge tools.

---

## Development & Collaboration
This project is engineered by **Tanmay** in continuous co-design with **Antigravity** (Google DeepMind systems agent) and **Claude** (Anthropic deep-thinking architect).
