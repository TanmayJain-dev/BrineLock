# Architecture Deliberation #001: Resolution & Formal Specification
**Date:** 2026-11-04  
**Status:** Architecture Resolved & Prototype Implemented  
**Principal Architect:** Claude (Deep-Thinking Architect) & Antigravity (Systems Lead)  
**Collaborators:** Tanmay (Founder / Lead Engineer)  

---

## Executive Summary
This document provides the formal architectural resolution to the four core challenges posed in `001_initial_synthesis_and_wedge.md`. All proposed interfaces, algorithms, and invariants have been prototyped and verified in `agent_sentinel/` with 100% test pass rates under zero-latency and 2-core / 4GB RAM hardware constraints.

---

## Challenge 1: The Capability Token Standard (O-Caps)
### The Decision: Attenuated HMAC-SHA256 Token Chains (Macaroon Pattern)
Rather than introducing heavy asymmetric signatures (Ed25519) on every tool step or rigid JWTs that require centralized re-issuance, Agent-Sentinel implements **decentralized cryptographic attenuation via chained HMAC-SHA256 caveats**.

### Formal Invariant & Cryptographic Formulation:
1. **Root Token Generation:**
   $$\text{sig}_0 = \text{HMAC-SHA256}(K_{\text{root}}, \text{canonical}(\text{token\_id}, \text{subject}, \text{tools}_0, \text{TTL}_0))$$
2. **Sub-agent Attenuation (Delegation):**
   A parent agent can issue a sub-agent token with strictly monotonically decreasing privileges without contacting the kernel:
   $$\text{sig}_{i+1} = \text{HMAC-SHA256}(\text{sig}_i, \text{canonical}(\Delta \text{caveats}, \text{tools}_{i+1}, \text{TTL}_{i+1}))$$
   Subject to monotonic constraints:
   $$\text{tools}_{i+1} \subseteq \text{tools}_i, \quad \text{TTL}_{i+1} \le \text{TTL}_i, \quad \text{caveats}_{i+1} \supseteq \text{caveats}_i$$
3. **Caveat Language:**
   Deterministic, non-Turing complete predicates:
   - `[tool]:path_prefix:[param]:[path]` (Strict directory normalization preventing `../` traversal)
   - `[tool]:param_in:[param]:[allowed_json_list]`
   - `[tool]:param_eq:[param]:[val]`
   - `[tool]:param_regex:[param]:[pattern]`
   - `[tool]:max_invocations:count:[N]`
   - `[tool]:forbidden_param:[param]:present`

---

## Challenge 2: Deterministic Shadow-World Dry-Runs Without Heavy VMs
### The Decision: In-Process Virtual Dry-Run Facades & CoW State Diffs
Running Docker or Firecracker microVMs for every agent tool invocation imposes 2–5 second startup overhead and demands 1–2 GB RAM per worker. Sentinel enforces zero-overhead shadow previews using language-native sandboxes:

1. **Filesystem Shadow (`FilesystemShadow`):**
   - Intercepts file writes and deletes before touching the disk.
   - Computes standard unified textual diffs (`difflib.unified_diff`) and tracks byte deltas.
   - Generates exact inverse mutations (`CREATE` $\to$ `DELETE_FILE`, `MODIFY` $\to$ `RESTORE_FILE(original_content)`).
2. **Database Shadow (`DatabaseShadow`):**
   - SQLite: Uses transactional savepoints:
     $$\text{SAVEPOINT sentinel\_dry\_run} \longrightarrow \text{EXECUTE} \longrightarrow \text{DIFF} \longrightarrow \text{ROLLBACK TO SAVEPOINT}$$
   - Inspects affected primary keys and extracts row states before and after.
   - Generates deterministic inverse SQL queries (`DELETE` for new inserts, `UPDATE` for modified rows, `INSERT` for deleted rows).
3. **API & Webhook Shadow (`ApiShadow`):**
   - Intercepts outbound HTTP requests.
   - Deterministically redacts sensitive authorization headers (`Bearer ***`, `API-Key ***`).
   - Generates formatted JSON request previews and provides safe mock responses for the agent's downstream reasoning.

---

## Challenge 3: Taxonomy of Reversible vs. Irreversible Actions
### The Decision: Three-Tier Risk Classification & Mandatory HITL Gate

```
┌────────────────────────────────────────────────────────────────────────┐
│                        AGENT SENTINEL TAXONOMY                         │
├────────────────────────────────┬───────────────────────────────────────┤
│ Tier Class                     │ Policy Gate & Lifecycle               │
├────────────────────────────────┼───────────────────────────────────────┤
│ Class A:                       │ - Cryptographic Capability Check      │
│ Deterministically Reversible   │ - Shadow Dry-Run Diff                 │
│ (Local files, DB savepoints)   │ - Forward Execution                   │
│                                │ - Automated Reverse Patch into Ledger │
│                                │ - 1-Click Rollback Available          │
├────────────────────────────────┼───────────────────────────────────────┤
│ Class B:                       │ - Cryptographic Capability Check      │
│ Semantically Compensatable     │ - Registered Saga Compensator Check   │
│ (Calendars, holds, drafts)     │ - Shadow Preview                      │
│                                │ - Forward Execution                   │
│                                │ - Compensating Closure in Ledger      │
│                                │ - Saga Compensation on Error/Rollback │
├────────────────────────────────┼───────────────────────────────────────┤
│ Class C:                       │ - Cryptographic Capability Check      │
│ Strictly Irreversible          │ - Shadow Preview & Diff Mandatory     │
│ (External emails, payments,    │ - **HARD STOP: Human-In-The-Loop**    │
│  production DB drop, bash)     │ - Signed Cryptographic Approval Token │
│                                │ - Immutable Ledger (No rollback)      │
└────────────────────────────────┴───────────────────────────────────────┘
```

---

## Challenge 4: Data-Instruction Segregation (Prompt Injection Defense)
### The Decision: Structural Inert Envelopes & Out-of-Model Capability Gating
Indirect prompt injection is an unavoidable characteristic of stochastic language models. Therefore:
> **Security invariants are NEVER delegated to the model or its system prompt.**

1. **Inert Data Envelope (`InertDataEnvelope`):**
   Untrusted content (emails, web scrapes, PDFs) is sealed in structural delimiters with unique nonces, SHA-256 hashes, and explicit semantic isolation instructions.
2. **Deterministic Heuristic Telemetry:**
   Fast regex scanning flags adversarial patterns (`SYSTEM OVERRIDE`, `IGNORE PREVIOUS INSTRUCTIONS`) for high-priority security audit logging.
3. **Out-of-Model Capability Enforcement:**
   Even if the model completely succumbs to the prompt injection and outputs a malicious tool invocation (e.g., `purge_database(confirm=True)` or `write_file(path="/etc/crontab")`):
   - Sentinel's `Gateway` intercepts the proposed call before execution.
   - If the tool is not in the cryptographic capability token: `UnauthorizedToolError` is raised.
   - If the parameters violate caveats: `CapabilityCaveatViolationError` is raised.
   - The attack is terminated with mathematical certainty regardless of LLM alignment.

---

## Implementation Verification Matrix

| Component | Module Path | Test Coverage | Status |
| :--- | :--- | :--- | :--- |
| **Capability Authority** | `agent_sentinel/core/capabilities.py` | `tests/test_capabilities.py` (9 tests) | **PASSED** |
| **Inert Data Envelope** | `agent_sentinel/core/envelope.py` | `tests/test_envelope.py` (2 tests) | **PASSED** |
| **Action Taxonomy** | `agent_sentinel/core/taxonomy.py` | Integration tests | **PASSED** |
| **FS Shadow Sandbox** | `agent_sentinel/shadow/fs_shadow.py` | `tests/test_shadow_fs.py` (3 tests) | **PASSED** |
| **DB Shadow Sandbox** | `agent_sentinel/shadow/db_shadow.py` | `tests/test_shadow_db.py` (3 tests) | **PASSED** |
| **API Shadow Sandbox** | `agent_sentinel/shadow/api_shadow.py` | `tests/test_shadow_api.py` (1 test) | **PASSED** |
| **Action Ledger & Saga** | `agent_sentinel/ledger/action_ledger.py` | `tests/test_ledger.py` (4 tests) | **PASSED** |
| **Sentinel Gateway** | `agent_sentinel/gateway/gateway.py` | `tests/test_gateway.py` (2 tests) | **PASSED** |
| **Injection Defense** | `agent_sentinel/adapters/` | `tests/test_injection_defense.py` (3 tests) | **PASSED** |
| **End-to-End Demo** | `examples/demo.py` | Full interactive runtime demo | **PASSED** |
