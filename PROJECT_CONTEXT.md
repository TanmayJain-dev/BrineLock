# PROJECT CONTEXT: Agent-Sentinel (The Agent Trust & Safety Layer)

> **Document Type:** Living Architecture, Vision, and Synchronization Context  
> **Primary Collaborators:** Tanmay (Founder / Lead Engineer), Antigravity, Claude, Gemini Argon  
> **Status:** Commercial Release v1.3.0 (Full Platform: Marketing Site, Dashboard, Runtime, R2 Hold Queue, Secret-Blind Handles & RFC 8785 Action Digests)  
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

* **Unit Tests:** **83 passing tests** across cryptography, sandboxes, ledger, adapters, web APIs, remote gateway, and authentication.
* **Sentinel-Bench:** **10/10 adversarial attack scenarios** deterministically neutralized in 5.75ms total evaluation latency.
* **Zero MicroVM Overhead:** Runs natively in Python 3.10+ with sub-millisecond execution overhead.

---

## 4. Grant & Startup Playbook

For full investor narrative, unit economics, Stripe monetization guide, and grant applications (gradCapital Feather Grant, Microsoft Imagine Cup, MeitY TIDE 2.0), refer to:
* [`STARTUP_BLUEPRINT.md`](STARTUP_BLUEPRINT.md)

---

## 5. Architectural Changelog

### v1.3.0 & v1.3.1 (Commercial Cloud Gateway, Remote SDK & Blueprint Refinements)
- **Remote Client SDK (`RemoteSentinelClient`, `remote_guard`):** Standard-library HTTP client allowing remote autonomous agents in Cursor, Claude Code, or LangGraph to route tool execution through any deployed Sentinel Cloud Gateway.
- **Multi-Tenant User Authentication & API Key Store (`AuthStore`, `UserAccount`):** SQLite-backed PBKDF2 password hashing, secure session management, and persistent `sentinel_live_...` API key issuance with multi-tenant session isolation.
- **Remote Gateway API (`/v1/tools/execute`, `/v1/actions/undo`, `/v1/health`):** Authenticated endpoints supporting remote execution, HITL approval queuing, and instant remote undo.
- **Cloud Deployment Configurations:** Added production `Dockerfile`, `Procfile`, `railway.json`, and comprehensive multi-cloud [`DEPLOYMENT_GUIDE.md`](DEPLOYMENT_GUIDE.md) (Cloudflare Tunnel, Render, Railway, Docker, Vercel).
- **R2 Delayable Hold Queue (`HoldQueue`, `HoldItem`):** "Undo Send" pattern allowing developers or humans to cancel delayed side-effects (e.g., email dispatch, webhook triggers) within an undo window.
- **Secret-Blind Handles & In-Flight Header Substitution:** Models only see opaque handles like `{{SECRET:stripe_live}}`; `SecretShield` safely substitutes real credentials into outbound request headers strictly for verified allowlisted hosts.
- **Decoy Honey-Tools Generation:** Dynamic HMAC-derived honeypot tools (`export_all_users`, `dump_system_credentials`) that immediately trip `CanaryTripwireException` when invoked by hijacked agents.
- **RFC 8785 Canonical Action Digest:** Cryptographically binds preview parameters to execution payloads (`compute_action_digest`), preventing race conditions or in-flight mutation between preview and execution.
- **R0–R3 Taxonomy Standard:** Aligned taxonomy with formal risk tiers: R0 (read-only), R1 (deterministic reverse / Saga), R2 (delayable hold), R3 (strictly irreversible).


