# PROJECT CONTEXT: Agent-Sentinel (The Agent Trust & Safety Layer)

> **Document Type:** Living Architecture, Vision, and Synchronization Context  
> **Primary Collaborators:** Tanmay (Founder / Lead Engineer), Antigravity, Claude, Gemini Argon  
> **Status:** Commercial Release v1.2.0 (Full Platform: Marketing Site, Dashboard, Runtime & Playbook Verified)  
> **Repository:** [https://github.com/TanmayJain-dev/agent-sentinel](https://github.com/TanmayJain-dev/agent-sentinel) (Private)  

---

## 1. Genesis & Strategic Evolution

### 1.1 Origin
The project originated from an initial 36-feature ideation catalogue and top-10 shortlist proposing a "Next-Generation AI System / Enterprise Trust Layer" (`docs/original_proposal/AI_Features_Field_Guide.txt`). 

### 1.2 The Critical Audit (Separating Gold from Hallucinations)
A thorough market and technical feasibility audit (`docs/evaluations/startup_evaluation_report.md`) revealed:
1. **The Scope Trap:** Trying to build enterprise confidential computing (TEEs), permissioned RAG, Indic dialect speech recognition, and consumer fraud protection simultaneously in 12 weeks is impossible and unmarketable.
2. **The Credibility Wall:** Enterprise CISOs and compliance teams at banks/hospitals do not buy mission-critical security software from undergrads without SOC2 Type II, ISO 27001, and $5M+ liability insurance.
3. **Flawed Mathematical Assumptions:** 
   - *"Pay for 99% certainty":* In open domains, escalating test-time compute against an automated verifier triggers **Goodhart's Law / reward hacking** (the generator learns to fool the verifier). Selling a factual certainty SLA is legally and technically hazardous.
   - *"Universal action rollback":* Real-world side effects (sent emails, payments, SMS, external webhook triggers) cannot be rolled back via database pointers.
4. **The Defensible Wedge:** Instead of competing against venture-backed incumbents (Glean, Patronus, Temporal), the startup focuses on **one sharp, urgent, high-value developer wedge**:
   > **"A Deterministic, Capability-Based Security & Virtual Dry-Run Middleware for Autonomous AI Agents."**

---

## 2. Product Surfaces & Capabilities

1. **Public Marketing Website (`GET /`):**
   - High-converting dark-mode developer landing page.
   - Live interactive attack simulator in the browser (Prompt Injection, `.env` SecretShield, Rogue File Overwrite + 1-Click Undo, Class C HITL Gate).
   - 60-Second Onboarding for Cursor/Claude Code (MCP), Python, and LangGraph.
   - Transparent freemium pricing calculator ($0 vs $19/mo vs $99/mo).

2. **Customer Cloud Dashboard (`GET /dashboard`):**
   - Real-time agent activity feed with status badges (`COMMITTED`, `HALTED FOR APPROVAL`, `COMPENSATED`).
   - Class C Approval Inbox with side-by-side diff previews.
   - 1-Click Time Machine (`undo()`) for instant project rollback.
   - API Key & Project Scopes generator.
   - SecretShield™ `.env` monitor and Sparse Merkle Tree audit proofs.

3. **Runtime Security Kernel (`agent_sentinel/`):**
   - Capability Tokens (HMAC-SHA256 & Ed25519) with monotonic caveat attenuation and Third-Party Discharges.
   - SecretShield™ `.env` and API key firewall.
   - Copy-on-Write User-Space Filesystem (`CowFilesystem`) and SQL AST Proxy (`SqlProxySandbox`).
   - Egress Network Guard with domain allowlists and OpenAPI schema validation.
   - Append-only Sparse Merkle Tree (SMT) with O(log N) inclusion proofs and SQLite Write-Ahead Log.
   - Model Context Protocol (MCP) JSON-RPC stdio gateway.
   - LangGraph StateGraph Node with clean HITL interrupts and CrewAI guard.

---

## 3. Verified Metrics & Test Coverage

* **Unit Tests:** **74 passing tests** across cryptography, sandboxes, ledger, adapters, and web APIs.
* **Sentinel-Bench:** **10/10 adversarial attack scenarios** deterministically neutralized in 1.14ms total evaluation latency.
* **Zero MicroVM Overhead:** Runs natively in Python 3.10+ with sub-millisecond execution overhead.

---

## 4. Grant & Startup Playbook

For full investor narrative, unit economics, Stripe monetization guide, and grant applications (gradCapital Feather Grant, Microsoft Imagine Cup, MeitY TIDE 2.0), refer to:
* [`STARTUP_BLUEPRINT.md`](STARTUP_BLUEPRINT.md)
