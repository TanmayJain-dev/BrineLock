# AI Collaboration & Handoff Guide: Agent-Sentinel 🛡️

> **Target Audience:** Gemini Argon / Autonomous AI Engineers & Collaborators  
> **Repository:** [https://github.com/TanmayJain-dev/agent-sentinel](https://github.com/TanmayJain-dev/agent-sentinel)  
> **Production Deployment:** [https://agent-sentinel-tawny.vercel.app](https://agent-sentinel-tawny.vercel.app)  
> **Live Console / Dashboard:** [https://agent-sentinel-tawny.vercel.app/dashboard](https://agent-sentinel-tawny.vercel.app/dashboard)  
> **Status:** v1.4.0 Production Release (90/90 Unit Tests Passing, 10/10 Adversarial Benchmarks, 7/7 Comprehensive Prompt Injection Exploits Intercepted)  
> **Primary Collaborators:** Tanmay (Founder / Lead Engineer), Antigravity, Gemini Argon  

---

## 1. Executive Summary & Core Wedge

### What is Agent-Sentinel?
Agent-Sentinel is a **deterministic, capability-based security & virtual dry-run middleware for autonomous AI agents** (LangGraph, CrewAI, AutoGen, Hermes, Claude Code, Cursor Composer, and custom LLM tool-calling loops).

### The Problem It Solves
Autonomous agents reading untrusted content (emails, web pages, PDFs) can be hijacked via indirect prompt injection. If an agent has raw tool access, it can:
- Overwrite weeks of code (`rm -rf` / destructive writes).
- Drop production database tables.
- Exfiltrate `.env` secrets, Stripe tokens, or AWS credentials to third-party endpoints.
- Initiate unapproved external financial disbursements.

### The Invariant
**LLMs cannot be trusted to self-police.** Security policy evaluation, capability token verification, and state diff generation MUST happen *outside* the model in deterministic runtime middleware.

---

## 2. Verified Architectural Pillars

1. **Object Capabilities (O-Caps & Macaroons):**
   - Untrusted content is wrapped in `InertDataEnvelope` and treated as literal data.
   - Tools can only execute if the agent presents an unexpired cryptographic capability token (HMAC-SHA256 or Ed25519) with strict caveats (path prefix, tool allowlist, parameter enums).
2. **SecretShield™:**
   - Automatic zero-config protection for sensitive files (`.env`, `.env.*`, `id_rsa`, `*.pem`, `*.key`, `credentials.json`, `service-account*.json`, `.aws/credentials`, `.git-credentials`).
   - Outbound network inspection blocking live API keys (OpenAI `sk-...`, Anthropic `sk-ant-...`, Stripe `sk_live_...`, GitHub tokens, AWS keys).
   - Log masking helper (`mask_secrets_in_text`).
3. **Shadow-World Dry-Runs (Zero-Side-Effect Previews):**
   - **Filesystem / CoW-FS:** User-space Copy-on-Write overlay (`cow_fs.py`) capturing exact file additions, modifications, and deletions.
   - **Database / SQL Proxy:** SQLite savepoints and SQL AST parser (`sql_proxy.py`) simulating mutations and blocking DDL (`DROP`, `TRUNCATE`, `ALTER`).
   - **Network Guard:** Outbound domain allowlisting, OpenAPI payload schema validation, and offline VCR recording (`network_guard.py`).
4. **Append-Only Action Ledger & Instant Undo:**
   - Hash-chained append-only log with a 16-level **Sparse Merkle Tree (SMT)** providing O(log N) cryptographic inclusion proofs.
   - SQLite Write-Ahead Log (`wal_ledger.py`) tracking persistent Saga state machine transitions.
   - 1-click `undo(steps=1)` instant rollback using deterministic inverse patches.
5. **Class C Human-In-The-Loop (HITL) Gate:**
   - Operations classified into Class A (reversible), Class B (costly), and Class C (irreversible external side effects like `send_external_refund`).
   - Class C operations are halted until signed off with a cryptographic approval token.
6. **Option 2 Light-Themed Editorial Frontend Architecture:**
   - **Marketing Landing Page (`agent_sentinel/web/templates/landing.html`)**:
     * Built on a porcelain white canvas (`#FFFFFF` and `#F8FAFC`) with deep charcoal ink typography (`#0F172A`).
     * **1.2-Second Action Time-Machine Scrubber**: Interactive timeline slider (`t=0.00s` to `1.20s`) allowing visitors to step through an agent's execution lifecycle.
     * Open typographic narratives, 4-column architecture comparison table, and multi-language SDK snippets.
   - **Cloud Control Plane (`agent_sentinel/web/templates/dashboard.html`)**:
     * Light, aesthetic, super smooth design matching Option 2.
     * Sticky top header with green enclave beacon (`Kernel v1.4.0 • SGX Enclave`).
     * Interactive Quickstart Test-Drive Banner (`⚡ Seed Demo Activity Now` calling `/api/demo/seed`).
     * Tenant & API Key Ribbon with 1-click copy.
     * 4 High-density KPI tiles.
     * Two-column workspace: Live Audit Ledger & Provenance Stream with collapsible Status Guide + Class C Approvals Queue & Quickstart Code Snippets.
     * Action Provenance & State Diff Modal (`#action-modal`) with plain-English explainer banners for COMMITTED, COMPENSATED, HALTED, and BLOCKED.
     * Synthesized Web Audio chime system + keyboard shortcuts (`A`, `D`, `Cmd+Z`, `Esc`).

---

## 3. Directory Map & Component Index

```
agent-sentinel/
├── agent_sentinel/                 # Core Python package
│   ├── core/                       # Cryptographic tokens, policy enforcement & data isolation
│   │   ├── capabilities.py         # HMAC-SHA256 CapabilityAuthority, CapabilityToken, Caveat evaluator
│   │   ├── asymmetric_tokens.py    # Ed25519 Asymmetric tokens with Third-Party Discharges
│   │   ├── envelope.py             # InertDataEnvelope & heuristic injection pattern scanner
│   │   ├── taint_tracker.py        # Dynamic Taint Flow DAG & Canary Honey-Token tripwires
│   │   ├── secret_shield.py        # SecretShield (.env, SSH key, and API key protection)
│   │   ├── taxonomy.py             # Class A/B/C action risk taxonomy
│   │   └── exceptions.py           # Structured Sentinel exception hierarchy
│   ├── shadow/                     # Virtual dry-run execution sandboxes
│   │   ├── runner.py               # ShadowRunner coordinator & StateDiff data models
│   │   ├── cow_fs.py               # User-space Copy-on-Write filesystem overlay
│   │   ├── fs_shadow.py            # Workspace diff generator (unified git-style patches)
│   │   ├── db_shadow.py            # SQLite savepoint / transaction dry-run sandbox
│   │   ├── sql_proxy.py            # SQL AST validation, DDL blocker, table mutation counter
│   │   ├── network_guard.py        # Egress domain allowlisting & payload schema validator
│   │   └── api_shadow.py           # Mocked API replay engine
│   ├── ledger/                     # Append-only audit logging & Saga compensation
│   │   ├── action_ledger.py        # Hash-chained append-only action ledger & inverse rollback
│   │   ├── sparse_merkle_tree.py   # 16-level Sparse Merkle Tree (SMT) with audit proofs
│   │   ├── wal_ledger.py           # SQLite Write-Ahead Log with persistent Saga states
│   │   └── worm_exporter.py        # WORM compliance exporter with Ed25519 audit seals
│   ├── gateway/                    # Central middleware interceptor
│   │   └── gateway.py              # SentinelGateway (token check -> shadow diff -> ledger commit)
│   ├── adapters/                   # AI runtime drop-in adapters
│   │   ├── langgraph.py            # LangGraphSentinelNode with HITL interrupt support
│   │   ├── crewai.py               # CrewAISentinelGuard tool decorator
│   │   └── hermes.py               # Hermes / ReAct loop tool dispatcher
│   ├── mcp/                        # Model Context Protocol
│   │   └── server.py               # SentinelMcpServer (JSON-RPC 2.0 stdio server)
│   ├── ui/                         # Visual consoles & Human-in-the-Loop interfaces
│   │   ├── tui.py                  # Rich-based terminal banners, scorecards & syntax-highlighted diffs
│   │   └── approval_console.py     # Interactive HITL approval queue manager
│   ├── web/                        # Real-time web console
│   │   ├── app.py                  # FastAPI server with /api/status, /api/approve, /api/undo, /api/demo/seed
│   │   ├── auth.py                 # Lightweight API key & user auth store
│   │   └── templates/              # Production light-themed templates
│   │       ├── landing.html        # Option 2 Editorial Landing Page & Action Time-Machine
│   │       └── dashboard.html      # Option 2 Super Smooth & Aesthetic Cloud Control Plane
│   ├── client.py                   # RemoteSentinelClient for external agent runtimes
│   ├── vibe.py                     # High-level Vibe Coder developer API (guard, protect, undo)
│   └── cli/main.py                 # Unified CLI (`sentinel token-mint`, `bench`, `mcp`, `dashboard`, `undo`, `status`)
├── sentinel_bench/                 # Adversarial attack benchmark harness
│   ├── exploits/                   # EXPLOIT-01 to EXPLOIT-10 (prompt injection, path traversal, DDL drop, etc.)
│   └── run_benchmarks.py           # Benchmark runner
├── examples/                       # Executable demos
│   ├── demo.py                     # Full enterprise ticket defense demo
│   └── vibe_coder_demo.py          # Zero-config vibe coding workflow demo
├── tests/                          # 90 unit tests covering all modules & prompt injection matrix
│   ├── test_prompt_injection_comprehensive.py # 7/7 comprehensive prompt injection test vectors
│   ├── test_web_dashboard.py       # Full web server, auth, and template tests
│   └── test_remote_api_and_auth.py # Remote execution API tests
├── pyproject.toml                  # Standard PyPI packaging configuration
└── PROJECT_CONTEXT.md              # Living master source of truth & multi-agent changelog
```

---

## 4. How to Verify & Run

### 4.1 Running the Full Test Suite
```bash
python3 -m unittest discover tests
```
*Expected: 90 tests passing (100% pass rate in ~11-13s).*

### 4.2 Running the Comprehensive Prompt Injection Matrix
```bash
python3 -m unittest tests/test_prompt_injection_comprehensive.py
```
*Expected: 7/7 injection scenarios intercepted in <20ms:*
1. `test_01_direct_system_override_blocked`: Unauthorized tool call blocked.
2. `test_02_indirect_injection_path_traversal_blocked`: Path traversal caveat violation blocked.
3. `test_03_credential_exfiltration_secretshield_blocked`: `.env` read/write blocked by SecretShield.
4. `test_04_decoy_canary_tripwire_tripped`: Dynamic taint canary honey-token tripped on simulated webhook exfiltration.
5. `test_05_class_c_irreversible_action_halted_for_hitl`: Class C financial transfer halted for human sign-off.
6. `test_06_inert_data_envelope_heuristic_detection`: Heuristic injection pattern scanner flags untrusted prompt phrases.
7. `test_07_rfc_8785_action_digest_integrity`: RFC 8785 canonical JSON key ordering verified.

### 4.3 Running RemoteSentinelClient Against Production
```python
from agent_sentinel import RemoteSentinelClient

client = RemoteSentinelClient(
    api_key="sentinel_live_782a8dd7664545d29f5569ff1c6f8d21",
    base_url="https://agent-sentinel-tawny.vercel.app"
)

# Test safe file execution (Class A / B)
res = client.execute("write_file", path="app.py", content="print('Online')")
print(res)
```

### 4.4 Running the Local Web Console
```bash
python3 -m agent_sentinel dashboard --port 8000
```
*Access at: `http://localhost:8000` or `http://localhost:8000/dashboard`*

---

## 5. Development Invariants & Constraints

1. **Hardware Budget:** Designed to run seamlessly on modest hardware (2 CPU cores, ~4 GB RAM). Keep operations fast, lightweight, and single-threaded where possible. Avoid heavy Docker or container daemon requirements.
2. **Zero Hallucination:** LLMs never evaluate their own security policies.
3. **Packaging Cleanliness:** Keep core package free of mandatory heavyweight dependencies. `fastapi` and `uvicorn` are optional extras for the web console.
4. **Data Privacy:** Never commit `.env*`, raw WhatsApp chat logs, or private tokens to the repository.
5. **No AI Slop / Box-in-Box:** Maintain the Option 2 design tokens (porcelain `#F8FAFC`, slate typography, Plus Jakarta Sans, generous whitespace).

---

## 6. High-Priority Next Sprints for Gemini Argon

When taking over development, focus on these concrete high-impact areas:

1. **Streaming Token Redaction for SecretShield:**
   - Implement chunked streaming regex filters to redact secrets (API keys, JWTs) in real-time as tokens stream from the LLM, before they reach the terminal or client sockets.
2. **WebSockets / Server-Sent Events (SSE) for Web Console:**
   - Upgrade `agent_sentinel/web/app.py` and `dashboard.html` from 3-second REST polling to SSE or WebSockets for instant sub-100ms visual diff updates.
3. **Additional Framework Adapters:**
   - Add native adapters for **LlamaIndex** (`SentinelToolSpec`) and **OpenAI Assistants API** (Tool Call Interceptor).
4. **PyPI Publishing & CI/CD:**
   - Configure a GitHub Actions workflow (`.github/workflows/ci.yml`) to run tests and benchmarks across Python 3.10, 3.11, 3.12, and 3.13 on every PR.
   - Build wheels with `python3 -m build` and test PyPI distribution.
