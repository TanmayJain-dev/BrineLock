# BrineLock 🛡️
> Cryptographic Capability Envelope & Deterministic Rollback Gateway for Autonomous AI Agents

[![Status](https://img.shields.io/badge/Status-Release%20v1.5.0-green.svg)](PROJECT_CONTEXT.md)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](#)
[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-brightgreen.svg)](#)
[![Tests](https://img.shields.io/badge/Tests-98%2F98%20Passing-success.svg)](#)
[![Benchmarks](https://img.shields.io/badge/BrineLock--Bench-100%25%20Neutralized-success.svg)](#)

BrineLock is the zero-config security shim, virtual dry-run middleware, and cloud control plane for modern autonomous agent runtimes (**Cursor Composer, Claude Code, Windsurf, LangGraph, CrewAI, AutoGen, Hermes, and custom LLM tool loops**).

---

## ⚡ The Vibe Coder Dilemma
Autonomous agents with direct tool access can accidentally:
- Execute `rm -rf` or overwrite days of working code without clean backups.
- Ingest indirect prompt injections from untrusted websites/PDFs that drop database tables.
- Leak sensitive `.env` files, Stripe keys, or AWS credentials to third-party webhooks.

**BrineLock guarantees:**
1. **Zero-Leak SecretShield™:** Automatic detection and hard isolation of `.env`, SSH keys, and credentials.
2. **Deterministic Capability Tokens (O-Caps):** Tools run only if authorized by cryptographically signed HMAC or Ed25519 tokens enforced outside the model.
3. **Shadow-World Dry-Runs:** Copy-on-Write overlays and SQLite savepoints preview exact state diffs before touching disk.
4. **1-Click Instant Undo:** Every mutation is committed to an append-only Sparse Merkle Tree (SMT) ledger paired with automated Saga inverse transactions.
5. **Multi-Tenant Google OAuth & Remote Execution:** One-click Google sign-in to issue scoped API keys and execute tools securely via the cloud gateway.

---

## 🌐 The Commercial Web Platform

BrineLock includes a full-stack web platform out of the box:

```bash
# Launch the complete marketing landing page & customer dashboard
python3 -m brinelock dashboard --port 8000
```

* **Public Marketing Site (`http://localhost:8000/`):** High-converting landing page with Google Sign-In and drop-in SDK samples.
* **Customer Cloud Dashboard (`http://localhost:8000/dashboard`):** Real-time activity feed, live Class C approval inbox with side-by-side diff review, 1-click time machine undo button, and Google OAuth API key issuance.

---

## 🚀 Quickstart: Protecting Your Agents

### 1. Model Context Protocol (MCP) for Cursor & Claude Code
Add to your `.cursor/mcp.json` or `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "brinelock": {
      "command": "python3",
      "args": ["-m", "brinelock", "mcp"]
    }
  }
}
```

### 2. Python Vibe Mode (1-Line Protection)
```python
from brinelock import guard, undo

with guard(workspace="./my_project") as session:
    # 1. Safe file write (previews diffs automatically)
    session.run("write_file", path="app.py", content="print('Online')")

    # 2. Rogue .env read attempt? Blocked by SecretShield™!
    # session.run("read_file", path=".env")

    # 3. Agent made a mistake? Instant 1-click rollback:
    session.undo(steps=1)
```

### 3. Remote Cloud Gateway Client
```python
from brinelock import RemoteBrineLockClient

client = RemoteBrineLockClient(
    api_key="brinelock_live_...",
    base_url="https://brinelock.vercel.app"
)
res = client.execute("write_file", path="app.py", content="print('Deployed online')")
print(res["diff_summary"])
```

### 4. LangGraph StateGraph Node
```python
from brinelock.adapters.langgraph import LangGraphSentinelNode
from brinelock import BrineLockGateway

gateway = BrineLockGateway()
node = LangGraphSentinelNode(gateway=gateway)
state = node(current_state)

if state["hitl_interrupted"]:
    print("Class C action halted for clearance:", state["hitl_payload"]["prompt"])
```

---

## 🧪 Testing & Verification

```bash
# Run all 364 unit and security regression tests across crypto, state machines, shadow sandboxes, and web APIs
python3 -m unittest discover tests

# Run the 10-exploit adversarial attack benchmark
python3 -m brinelock bench

# Run the simulated developer workflow demo
python3 examples/vibe_coder_demo.py
```

---

## 💼 Startup & Commercial Blueprint
For full business model analysis, pricing economics, and grant pitch playbooks for **gradCapital ($1k–$5k Feather Grant)**, **Microsoft Imagine Cup ($100k)**, and **MeitY TIDE 2.0 (₹4L–₹7L)**, see:
* [`STARTUP_BLUEPRINT.md`](STARTUP_BLUEPRINT.md)
