# PROJECT CONTEXT: Agent-Sentinel (The Agent Trust & Safety Layer)

> **Document Type:** Living Architecture, Vision, and Synchronization Context  
> **Primary Collaborators:** Tanmay (Founder / Lead Engineer), Antigravity (Implementation & Systems Engine), Claude (Deep-Thinking & Architectural Stress-Tester)  
> **Status:** Working Prototype Phase (Core Security Kernel Verified & Tested)  
> **Repository:** [https://github.com/TanmayJain-dev/agent-sentinel](https://github.com/TanmayJain-dev/agent-sentinel) (Private)  
> **Local Path:** `/home/tanmay/.gemini/antigravity-cli/scratch/agent-sentinel`  

---

## 1. Genesis & The Problem Statement

### 1.1 Origin
The project originated from an initial 36-feature ideation catalogue and top-10 shortlist proposing a "Next-Generation AI System / Enterprise Trust Layer" (`docs/original_proposal/AI_Features_Field_Guide.txt`). 

### 1.2 The Critical Audit (Separating Gold from Hallucinations)
A thorough market and technical feasibility audit (`docs/evaluations/startup_evaluation_report.md`) revealed:
1. **The Scope Trap:** Trying to build enterprise confidential computing (TEEs), permissioned RAG, Indic dialect speech recognition, and consumer fraud protection simultaneously in 12 weeks is impossible and unmarketable.
2. **The Credibility Wall:** Enterprise CISOs and compliance teams at banks/hospitals do not buy mission-critical security software from undergrads without SOC2 Type II, ISO 27001, and $5M+ liability insurance.
3. **Flawed Mathematical Assumptions:** 
   - *"Pay for 99% certainty":* In open domains, escalating test-time compute against an automated verifier triggers **Goodhart's Law / reward hacking** (the generator learns to fool the verifier). Selling a factual certainty SLA is legally and technically hazardous.
   - *"Universal action rollback":* Real-world side effects (sent emails, payments, SMS, external webhook triggers) cannot be rolled back via database pointers.
4. **The Real Competitive Moats:**
   - Permissioned RAG is dominated by **Glean** ($4.6B valuation, 100+ native Okta/Google/Jira connectors).
   - Claim verification is dominated by **Patronus AI** ($17M, Lynx model) and **Cleanlab TLM** ($30M).
   - Workflows are dominated by **Temporal.io** ($100M+).
   - Autonomous memory/agents are pioneered by **Hermes Agent** (Nous Research).

---

## 2. The Defensible Wedge: `Agent-Sentinel`

Instead of an unwieldy enterprise conglomerate, the startup focuses on **one sharp, urgent, high-value developer wedge**:

> **"A Deterministic, Capability-Based Security & Virtual Dry-Run Middleware for Autonomous AI Agents."**

### 2.1 The Core Value Proposition
Developers building agents with **LangGraph, AutoGen, CrewAI, Hermes, and Claude Code** are terrified of prompt injection and rogue tool calls (e.g., an agent reading an untrusted PDF or email and accidentally deleting a database table, exfiltrating tokens, or firing unauthorized API mutations).

### 2.2 The Two Anchors (Catalogue #13 + #27/#7)
1. **Anchor 1: Capability-Based Least Privilege (#13):**
   - Untrusted content (emails, web pages, PDFs) is cryptographically isolated as literal data and can *never* trigger or synthesize tool calls.
   - Every agent task executes under a scoped, cryptographically verifiable **Capability Token** (Object Capability / Macaroon pattern) enforced *outside* the LLM.
2. **Anchor 2: Virtual Shadow-World Preview & Compensating Ledger (#27 + #7):**
   - High-impact tool actions (database writes, file modifications, external API mutations) run in a sandboxed, virtual dry-run environment first.
   - The system generates an exact **State Diff** (e.g., files modified, SQL rows affected, API payload preview).
   - Actions require explicit programmatic policy clearance or human confirmation before touching production.
   - Executed mutations are recorded in an append-only **Action Ledger** paired with pre-registered compensating inverse actions (Saga pattern).

---

## 3. System Architecture & Verified Components

```
                     ┌────────────────────────────────────────┐
                     │    User / Application Request          │
                     └───────────────────┬────────────────────┘
                                         ▼
                     ┌────────────────────────────────────────┐
                     │       Capability Token Issuer          │
                     │  (HMAC Macaroon, TTL, allowed tools)   │
                     └───────────────────┬────────────────────┘
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                       AGENT REASONING BOUNDARY                              │
│                                                                             │
│   ┌──────────────────────┐               ┌──────────────────────────────┐   │
│   │  Base Agent Engine   │               │   Inert Data Envelope        │   │
│   │ (LangGraph / Hermes) │ ◄──────────── │ (Nonce, checksum, passive)   │   │
│   └──────────┬───────────┘               └──────────────────────────────┘   │
└──────────────┼──────────────────────────────────────────────────────────────┘
               │ Proposed Tool Call (tool_name, arguments)
               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                  DETERMINISTIC SENTINEL SECURITY SHIM                       │
│                                                                             │
│   ┌─────────────────────────────────────────────────────────────────────┐   │
│   │ 1. Policy Gate (HMAC Signature & Caveat Verifier outside LLM)       │   │
│   │    - Denied -> Immediate UnauthorizedTool / CaveatViolation error  │   │
│   │    - Allowed -> Forward to Shadow Runner                            │   │
│   └──────────────────────────────────┬──────────────────────────────────┘   │
│                                      ▼                                      │
│   ┌─────────────────────────────────────────────────────────────────────┐   │
│   │ 2. Shadow-World Virtual Sandboxes                                   │   │
│   │    - Filesystem: Unified text diffs + byte deltas                   │   │
│   │    - Database: SQLite SAVEPOINT preview + inverse SQL               │   │
│   │    - API: Header redaction + JSON body preview                      │   │
│   └──────────────────────────────────┬──────────────────────────────────┘   │
│                                      ▼                                      │
│   ┌─────────────────────────────────────────────────────────────────────┐   │
│   │ 3. Action Taxonomy Gate & Human-In-The-Loop Clearance               │   │
│   │    - Class A (Reversible): Auto-execute with rollback patch         │   │
│   │    - Class B (Compensatable): Auto-execute with registered Saga     │   │
│   │    - Class C (Irreversible): Halt for signed HITL approval token    │   │
│   └──────────────────────────────────┬──────────────────────────────────┘   │
│                                      ▼                                      │
│   ┌─────────────────────────────────────────────────────────────────────┐   │
│   │ 4. Append-Only Action Ledger & Merkle Verification                  │   │
│   │    - Hash-chained immutable log + 1-click deterministic rollback    │   │
│   └─────────────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       ▼ Real System Execution
                             Target SaaS / DB / Files
```

### Verified Implementation Modules (`agent_sentinel/`):
- `core/capabilities.py`: Macaroon-style capability authority, tokens, and caveat evaluation.
- `core/asymmetric_tokens.py`: Ed25519 & asymmetric signature verification for cross-boundary third-party caveats.
- `core/taint_tracker.py`: Information-flow taint propagation and canary honey-token exfiltration tripwires.
- `core/envelope.py`: Structural data envelope and heuristic injection telemetry.
- `core/taxonomy.py`: Three-tier action risk taxonomy registry.
- `shadow/`: Zero-latency virtual sandboxes (Filesystem, CoW-FS, SQLite savepoints, SQL proxy, Network Guard egress, and API previews).
- `ledger/action_ledger.py` & `ledger/wal_ledger.py`: Write-Ahead-Log ledger with Saga compensation hooks.
- `ledger/sparse_merkle_tree.py`: Cryptographic inclusion proof verification for audit records.
- `ledger/worm_exporter.py`: WORM (Write Once Read Many) Ed25519-sealed compliance export for SOC2/ISO audit trails.
- `gateway/gateway.py`: Deterministic middleware interceptor.
- `adapters/`: Adapters for LangGraph (`LangGraphSentinelNode`), CrewAI (`CrewAISentinelGuard`), and Hermes/ReAct agent loops.
- `mcp/server.py`: Model Context Protocol server exposing Sentinel policy tools.
- `ui/tui.py` & `ui/approval_console.py`: Interactive approval console and Rich TUI for colorized state diffs, scorecards, and human-in-the-loop clearances.
- `cli/main.py`: Command-line interface (`sentinel token-mint`, `sentinel bench`, `sentinel mcp`, `sentinel dashboard`, `sentinel undo`, `sentinel status`).
- `core/secret_shield.py`: Automatic credential, private key, and `.env` file protection and live secret masking.
- `vibe.py`: Zero-config Vibe Coder API (`guard`, `protect`, `undo`, `VibeSession`).
- `web/`: FastAPI-powered live web console (`app.py`, `templates/index.html`) for real-time monitoring and 1-click rollbacks.
- `sentinel_bench/`: 10-scenario adversarial attack benchmark suite (EXPLOIT-01 to EXPLOIT-10).

---

## 4. Dual-Agent Collaboration Protocol (Claude + Antigravity)

| Role | Agent | Primary Responsibilities |
| :--- | :--- | :--- |
| **Deep-Thinking Architect** | **Claude (Claude 3.7 / 3.5 Sonnet)** | High-level architectural trade-offs, formal security threat modeling, cryptographic token schemas, adversarial edge-case analysis, and PRD refinement. |
| **Systems & Implementation Lead** | **Antigravity (Google DeepMind)** | Codebase management, rapid prototyping, local environment integration, test execution, benchmark automation, and continuous context updates. |

---

## 5. Cost, Runway & Grant Roadmap

### 5.1 Development Budget
* **MVP Phase (Weeks 1–4):** ₹0 to ₹3,000 ($40). Built on local machines using free-tier APIs and open-source tooling.
* **Beta Phase (Months 2–3):** ₹15,000 to ₹30,000 for cloud testing and initial developer outreach.

### 5.2 Target Hackathons & Grants (Non-Dilutive Funding)
1. **Devfolio / ETHIndia Hackathons:** Win ₹50k to ₹2L in AI agent & security tracks.
2. **Microsoft Imagine Cup:** Compete in the student AI startup category ($100,000 grand prize).
3. **gradCapital:** Apply for the **$1,000 – $5,000 Feather Grant** (equity-free experiment money for Indian undergrads) once the demo works.
4. **MeitY TIDE 2.0 (FITT IIT Delhi / IIIT Delhi):** Apply for the **₹4 Lakh to ₹7 Lakh** software startup grant.
5. **Antler India Fellowship:** $10k–$20k equity-free grant + institutional pre-seed path.

---

## 6. Living Changelog & Milestones

* **2026-11-03:**
  - Project repository initialized at `/home/tanmay/.gemini/antigravity-cli/scratch/agent-sentinel`.
  - Imported original 36-feature catalogue and evaluation dossier into `docs/`.
  - Defined the `Agent-Sentinel` product wedge (Capability Security + Shadow Preview + Rollback Ledger).
  - Configured Claude Code CLI bridge and `CLAUDE.md` deep-thinking profile.
  - Initialized `PROJECT_CONTEXT.md` as the unified multi-agent source of truth.

* **2026-11-04:**
  - Solved Architecture Deliberation #001 (`docs/architecture_deliberations/001_initial_synthesis_and_wedge_resolution.md`).
  - Implemented the complete working prototype in `agent_sentinel/` (Core O-Caps, Inert Envelopes, Shadow Sandboxes, Action Ledger, Gateway, and Framework Adapters).
  - Authored comprehensive test suite (27 tests across all modules, 100% pass rate in 0.006s).
  - Created executable end-to-end interactive demo (`examples/demo.py`) proving indirect prompt injection defense, state diffs, and Saga rollback under 2-core / 4GB RAM constraints.

* **2026-11-05 (v1.1 Enterprise Adapters & WORM Compliance):**
  - Released Agent-Sentinel v1.1 with end-to-end multi-agent enterprise framework adapters and WORM compliance.
  - Added Network Egress Guard (`shadow/network_guard.py`) with domain allowlists, schema checks, and VCR replay.
  - Added WORM Compliance Exporter (`ledger/worm_exporter.py`) with Ed25519-signed Merkle checkpoints.
  - Added full Framework Adapters for LangGraph (`LangGraphSentinelNode`) and CrewAI (`CrewAISentinelGuard`).
  - Added interactive Human-In-The-Loop Approval Console (`ui/approval_console.py`) and unified CLI (`cli/main.py`).
  - Expanded test suite to **59 tests (100% passing in 7.05s)**.

* **2026-11-05 (v1.2 Vibe Coder Ergonomics & Web Console):**
  - Implemented SecretShield (`core/secret_shield.py`) preventing agents from reading or exfiltrating `.env`, SSH private keys, AWS credentials, and live API tokens.
  - Implemented zero-configuration Vibe Coder API (`vibe.py`) featuring `with guard()` context manager, `@protect` decorator, and 1-click `undo()` rollback.
  - Engineered real-time Web Dashboard (`web/app.py` & `web/templates/index.html`) offering visual diff previews, token telemetry, and browser-based 1-click approvals.
  - Authored standard PyPI packaging manifest (`pyproject.toml`) declaring `agent-sentinel` 1.2.0.
  - Expanded test suite to **66 unit tests** with complete isolation and resilience against missing optional packages.
