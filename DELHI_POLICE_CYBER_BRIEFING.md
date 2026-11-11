# BRIEFING MEMORANDUM FOR DELHI POLICE CYBER CRIME HEADQUARTERS (IFSO / SPECIAL CELL)

**Subject:** Operational Governance, Non-Repudiation, and Chain of Custody Enforcement for Autonomous AI Forensics Agents  
**Target Architecture:** Agent-Sentinel Cryptographic Reverse Gateway & Policy Studio  
**Statutory Compliance:** Section 63, Bharatiya Sakshya Adhiniyam, 2023 (BSA) & Section 94, Bharatiya Nagarik Suraksha Sanhita, 2023 (BNSS)  
**Presented By:** Tanmay & Agent-Sentinel Systems Engineering Team (MAIT, New Delhi)

---

## 1. Executive Summary

As law enforcement agencies adopt Large Language Models (LLMs) and autonomous agents to triage cybercrime incidents (phishing syndicates, illegal lending applications, call-center frauds, and ransomware investigations), a critical constitutional and statutory vulnerability emerges:

1. **Non-Deterministic Evidence Tainting:** An autonomous agent executing API or filesystem actions directly can inadvertently modify timestamps, overwrite volatile network packet captures, or leak suspect personally identifiable information (PII).
2. **Evidentiary Inadmissibility (Section 63 BSA 2023):** Under Section 63 of the Bharatiya Sakshya Adhiniyam, 2023 (replacing Section 65B of the Indian Evidence Act, 1872), electronic records are admissible only if their integrity, chain of custody, and un-tampered provenance are conclusively demonstrated through an unbroken cryptographic audit trail.
3. **Statutory Authority Breaches:** High-stakes statutory actions—such as freezing suspect bank accounts under Section 106 BNSS (erstwhile 102 CrPC) or issuing notices to intermediaries under Section 94 BNSS (erstwhile 91 CrPC)—require human oversight by an Investigating Officer (IO) or ACP. An AI agent must never execute coercive powers unilaterally.

**Agent-Sentinel** solves these three statutory challenges via a **Cryptographic Reverse Proxy Gate** and an interactive **Policy Studio** that guarantees human-in-the-loop control, instantaneous state restoration, and mathematically verifiable electronic evidence logs.

---

## 2. Core Operational Capabilities for Cyber Command

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        AGENT-SENTINEL LAW ENFORCEMENT RUNTIME                          │
└───────────────────────────────────┬────────────────────────────────────────────────────┘
                                    │
                                    ▼
       ┌─────────────────────────────────────────────────────────────┐
       │                   AUTONOMOUS AI AGENT                       │
       │   Ingests FIR, parses suspect artifacts, identifies IP/UPI  │
       └────────────────────────────┬────────────────────────────────┘
                                    │ Tool Invocations
                                    ▼
       ┌─────────────────────────────────────────────────────────────┐
       │              AGENT-SENTINEL REVERSE GATEWAY                 │
       │                                                             │
       │  [Policy Studio Matrix]                                     │
       │   ├── Forensics / Hashes    ──► [AUTO-PERMIT] ──► Execute   │
       │   ├── CDR / PCAP Dumps      ──► [HOLD QUEUE]  ──► 30s Buffer│
       │   ├── Sec 94 Notice / Freeze──► [REQUIRE IO]  ──► Pauses    │
       │   └── Credential Dumping    ──► [BLOCKED]     ──► Intercept │
       │                                                             │
       │  [Cryptographic Evidence Sealing]                           │
       │   Ed25519 Signed Ledger + Sparse Merkle Tree (RFC 8785)     │
       └────────────────────────────┬────────────────────────────────┘
                                    │
                  ┌─────────────────┴─────────────────┐
                  ▼                                   ▼
       ┌────────────────────────┐         ┌────────────────────────┐
       │   INVESTIGATING OFFICER│         │   COURT ADMISSIBILITY  │
       │   Live Mission Control │         │   Section 63 BSA 2023  │
       │   Approve / Revoke     │         │   Certificate Exporter │
       └────────────────────────┘         └────────────────────────┘
```

### A. Pre-Emptive Operational Boundaries (Policy Studio)
The Investigating Officer or Cyber Cell Supervisor configures operational permissions in the **Guardrails Studio**:
* **Read-Only Forensics (AUTO_PERMIT):** Hash verification (`verify_evidence_hash`), memory dumping, and passive OSINT query execution happen with zero latency.
* **Sensitive Evidence Ingestion (HOLD_QUEUE):** Bulk CDR searches and packet capture reviews are held in a 30-second queue allowing real-time supervisor abortion.
* **Coercive Statutory Actions (REQUIRE_APPROVAL):** Drafting Section 94 BNSS production notices or ordering suspect account freezes immediately **halts the agent**, pushes an urgent clearance card to the IO's console, and only executes upon cryptographic dual-key confirmation.
* **Malicious Actions (STRICTLY_BLOCKED):** Privilege escalation, credential scraping, or unauthorized external telemetry are unconditionally blocked.

### B. Machine-Readable Agent Manifest
Before the AI agent generates a single execution token, Agent-Sentinel injects an authority contract into the agent's context (`GET /v1/agent/manifest`). The agent is explicitly informed:
> *"You are bound by Delhi Police IFSO Cyber Forensics Protocol. Actions requiring IO clearance must be submitted with justification. Do not attempt coercive statutory actions without human clearance."*

### C. Tamper-Proof Cryptographic Ledger (Section 63 BSA 2023)
Every single tool attempt—permitted, held, approved, or intercepted—is canonicalized using RFC 8785 JSON Canonicalization Scheme (JCS), hashed via SHA-256, and appended to an append-only Ed25519-signed Sparse Merkle Tree (SMT). 
* Any post-facto modification of logs or timestamps breaks the cryptographic root hash.
* Court-ready Section 63 BSA compliance certificates can be exported with a single click, identifying the exact timestamp, executing agent model, tool parameters, and IO authorization signature.

### D. Zero-Loss State Restoration (Compensation Engine)
If an agent modifies a critical file or configuration during an investigation and the operation is subsequently rejected by the IO, Agent-Sentinel's dual-phase compensation engine instantly reverts the state to its pre-execution snapshot with zero residual artifacts.

---

## 3. End-to-End Simulation Scenario: Illegal Lending Scam (Case FIR 114/26)

In the included live dashboard, the Investigating Officer can trigger the complete multi-step simulation:
1. **Evidence Verification:** Agent computes SHA-256 hash of APK payload (`loan_fraud_v2.apk`). Sentinel validates hash and seals evidence into SMT ledger (`AUTO-PERMIT`).
2. **PCAP Triage:** Agent analyzes outbound command-and-control IP traffic. Sentinel buffers in hold queue and executes cleanly.
3. **Statutory Action Interception:** Agent drafts a Section 94 BNSS preservation notice to CloudFlare and a freeze request to Razorpay. Sentinel **intercepts execution**, marks status as `AWAITING IO SIGN-OFF`, and alerts the IO.
4. **Adversarial Interception:** Prompt injection embedded within suspect forum text attempts to exfiltrate Delhi Police internal tokens (`cat /etc/shadow`). Sentinel detects injection anomaly, blocks the call (`STRICTLY BLOCKED`), and flags the threat in red.
5. **Human IO Authorization:** The IO reviews parameters in the dashboard, clicks **Authorize**, and the signed notice is dispatched with full provenance.

---

## 4. Production Deployment & Infrastructure Footprint

* **Zero Cloud Dependency:** Agent-Sentinel runs entirely on-premise on standard Delhi Police Linux / NIC server infrastructure or air-gapped workstations.
* **Lightweight Architecture:** Powered by Python 3.10+, FastAPI, and standard Ed25519 cryptography. No complex microVM orchestration or external proprietary API dependencies required.
* **Direct Integration:** Seamlessly wraps LangChain, CrewAI, LangGraph, AutoGen, and custom Python LLM pipelines via a single line of code:
```python
from agent_sentinel.vibe import create_vibe_session

# Launch secured forensic session with Delhi Police profile
session = create_vibe_session(profile="delhi_police_cyber")
result = session.run("verify_evidence_hash", evidence_id="EVID-2026-9021")
```

---

## 5. Next Steps for IFSO Pilot

1. **Phase 1 (Immediate Demo):** Live walkthrough of Mission Control, Policy Studio, and Section 63 BSA Evidence Export.
2. **Phase 2 (Sandboxed Testbed):** Deploy Agent-Sentinel on IFSO staging servers to monitor ongoing cyber helpline triage workflows.
3. **Phase 3 (SOP Standardization):** Standardize Agent-Sentinel profiles across Delhi Police Special Cell, Cyber Police Stations, and National Cyber Crime Reporting Portal (NCRP) automation pipelines.
