# STARTUP BLUEPRINT: Agent-Sentinel 🛡️
> The Commercial Playbook, Product Architecture, and Go-To-Market Strategy  
> **Founder & Lead Engineer:** Tanmay (MAIT CSE)  
> **Status:** Production-Ready Commercial Release (v1.2.0)  

---

## 1. Executive Summary

### 1.1 The One-Liner
**"Agent-Sentinel is the safety fuse and 1-click undo button for autonomous AI agents."**

### 1.2 The Problem
As millions of developers adopt "vibe coding" (Cursor Composer, Claude Code, Windsurf, Aider) and build autonomous multi-agent pipelines (LangGraph, CrewAI), agents are granted direct execution tools: terminals, filesystems, databases, and external APIs.

When an autonomous agent ingests untrusted text (emails, web pages, PDFs, issues), **indirect prompt injection** can hijack its reasoning loop. Even without malicious attacks, agents frequently hallucinate and make catastrophic mistakes:
1. Overwriting days of clean code or running destructive commands (`rm -rf`).
2. Leaking `.env` credentials, live Stripe keys, or AWS tokens to external webhooks.
3. Dropping database tables or executing unrecoverable financial mutations.

### 1.3 The Solution
Agent-Sentinel decouples **intent from execution**:
* **Deterministic Policy Gate:** Security enforcement runs *outside* the LLM using cryptographically signed capability tokens (O-Caps).
* **SecretShield™ Credential Firewall:** Autonomous agents are physically forbidden from reading, writing, or exfiltrating `.env` files and live API keys.
* **Zero-Latency Shadow Sandboxes:** Copy-on-Write overlays and SQLite savepoints preview exact state diffs with sub-millisecond overhead.
* **1-Click Time Machine:** Every operation commits to an append-only Sparse Merkle Tree (SMT) ledger paired with automated Saga inverse transactions, allowing developers to type `sentinel undo` or click "Undo" on the web dashboard to restore files instantly.

---

## 2. Product Architecture & Customer Surfaces

The commercial product consists of three coordinated layers:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              AGENT-SENTINEL PLATFORM                                   │
├──────────────────────────┬─────────────────────────────┬───────────────────────────────┤
│ Surface                  │ Target Audience             │ Key Features                  │
├──────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ 1. Public Marketing Site │ Prospective Customers,      │ • Interactive Attack Simulator│
│    (`GET /`)             │ Investors, Hackathon Judges │ • 60-Second Onboarding Tabs   │
│                          │                             │ • Stripe Checkout Integration │
├──────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ 2. Cloud Control Plane   │ Registered Users,           │ • Real-time Activity Feed     │
│    (`GET /dashboard`)    │ Team Leads, Security Ops    │ • Class C Approval Inbox      │
│                          │                             │ • 1-Click Rollback Controls   │
│                          │                             │ • API Key & Scopes Manager    │
├──────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ 3. Runtime Engines       │ Vibe Coders, Developers,    │ • Model Context Protocol (MCP)│
│    (Local & Cloud)       │ Python/Node Engineers       │ • LangGraph StateGraph Node   │
│                          │                             │ • Vibe Coder API (`guard()`)  │
└──────────────────────────┴─────────────────────────────┴───────────────────────────────┘
```

---

## 3. How Customers Use the Product

### Journey A: The Vibe Coder (Cursor / Claude Code via MCP)
1. **Sign Up:** Developer visits your landing page (`https://agent-sentinel.dev`) and clicks *"Sign in with GitHub"*.
2. **Copy Config:** From their dashboard, they copy a 4-line MCP configuration:
   ```json
   {
     "mcpServers": {
       "sentinel": {
         "command": "python3",
         "args": ["-m", "agent_sentinel", "mcp"]
       }
     }
   }
   ```
3. **Protection in Action:**
   * Cursor Composer or Claude Code executes tool calls through Sentinel.
   * If the agent attempts to read `.env` or run destructive bash commands, Sentinel blocks it immediately.
   * If an agent writes buggy code, the developer clicks **"Undo Last Action"** in the web console or types `sentinel undo`.

### Journey B: The Agentic Engineer (LangGraph / CrewAI SDK)
1. **Install SDK:** `pip install agent-sentinel`
2. **One-Line Integration:**
   ```python
   from agent_sentinel import guard, undo

   with guard(workspace="./my_project") as session:
       # All agent tool executions are sandboxed and monitored
       session.run("write_file", path="app.py", content="...")
   ```
3. **LangGraph Pipeline:** Drops `LangGraphSentinelNode` into their StateGraph. Risky Class C actions cleanly interrupt the graph until a human approves them.

---

## 4. Monetization & Business Model

Agent-Sentinel follows the proven **Open-Core Freemium Model** (pioneered by Supabase, Vercel, and Tailscale):

| Plan | Price | Target | Core Value Prop |
| :--- | :--- | :--- | :--- |
| **Developer Free** | **$0** / forever | Solo vibe coders, students | Local Python SDK, local MCP server, SecretShield™ `.env` protection, 1-click local undo, 1,000 cloud-synced events/month. |
| **Pro Vibe Coder** | **$19** / month | Independent full-stack devs | Unlimited cloud sync, **Remote Mobile Push Approvals (Telegram/Slack)**, 30-Day Cloud Time Machine, Hosted MCP Gateway. |
| **Team & Startups**| **$99** / month | AI startups (5 seats) | Centralized team capability tokens, shared Slack approval channels, WORM export for SOC2 Type II compliance audits. |
| **Enterprise**     | Custom ($500+/mo) | Regulated companies | Dedicated VPC proxy, custom domain allowlists, SSO/SAML integration, SLA guarantees. |

---

## 5. Non-Dilutive Funding & Grant Pitch Playbooks

Because we eliminated the bloated "36-feature trust layer" and built a razor-sharp developer tool with 74 passing tests and an interactive web console, this project is uniquely positioned for student startup grants.

### 5.1 gradCapital ($1,000 – $5,000 Feather Grant)
* **What They Look For:** Ambitious Indian undergraduate founders building real technical prototypes with clear developer empathy.
* **The Pitch Narrative:**
  > *"Every developer is vibe coding with Cursor and Claude Code, but agents currently have unchecked write permissions. One bad prompt can delete an entire codebase or leak `.env` API keys. We built Agent-Sentinel: a capability security shim and 1-click undo button for AI agents. We already have 74 passing tests, an interactive web console, and a drop-in MCP gateway."*
* **Demonstration:** Show the live simulator on the landing page neutralizing an injection attack in 0.13ms.

### 5.2 Microsoft Imagine Cup ($100,000 Grand Prize)
* **Track:** AI Agent Security & Reliability.
* **Key Differentiator:** Deterministic enforcement outside the LLM with zero microVM overhead (user-space CoW and SQLite savepoints).

### 5.3 MeitY TIDE 2.0 (FITT IIT Delhi / IIIT Delhi) (₹4 Lakh – ₹7 Lakh)
* **Category:** Deep-Tech Software Infrastructure & Cybersecurity.
* **Focus:** Cryptographic Sparse Merkle Tree (SMT) audit proofs and mathematical least-privilege capability attenuation.

---

## 6. Launch & Go-To-Market Roadmap

* **Day 1–3: Package & Test Locally:** Run the full test suite (`python3 -m unittest discover tests`) and test the web console (`python3 -m agent_sentinel dashboard`).
* **Day 4–7: Deploy to Public Web:** Deploy the FastAPI app to Fly.io, Railway, or Render with custom domain (`dryfuse.dev` or `agent-sentinel.dev`).
* **Week 2: Developer Launch:**
  * Post on Hacker News: *"Show HN: Agent-Sentinel – A capability security shim and 1-click undo button for Cursor and Claude Code"*.
  * Post live video demo on Twitter/X and Reddit (`r/Cursor`, `r/LocalLLaMA`).
* **Week 3: Open Grant Applications:** Submit to gradCapital Feather Grant and Microsoft Imagine Cup.
