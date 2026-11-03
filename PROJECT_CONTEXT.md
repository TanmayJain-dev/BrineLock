# PROJECT CONTEXT: Agent-Sentinel (The Agent Trust & Safety Layer)

> **Document Type:** Living Architecture, Vision, and Synchronization Context  
> **Primary Collaborators:** Tanmay (Founder / Lead Engineer), Antigravity (Implementation & Systems Engine), Claude (Deep-Thinking & Architectural Stress-Tester)  
> **Status:** Active Architecture & Specification Phase  
> **Repository:** [https://github.com/TanmayJain-dev/agent-sentinel](https://github.com/TanmayJain-dev/agent-sentinel) (Private)  
> **Local Path:** `/home/tanmay/.gemini/antigravity-cli/scratch/agent-sentinel`  

---

## 1. Genesis & The Problem Statement

### 1.1 Origin
The project originated from a 36-feature ideation catalogue and top-10 shortlist compiled by Rishabh Jamdagni (MAIT '29 CSE) proposing a "Next-Generation AI System / Enterprise Trust Layer" (`docs/original_proposal/AI_Features_Field_Guide.txt`). 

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

## 3. System Architecture & Component Layers

```
                     ┌────────────────────────────────────────┐
                     │    User / Application Request          │
                     └───────────────────┬────────────────────┘
                                         ▼
                     ┌────────────────────────────────────────┐
                     │       Capability Token Issuer          │
                     │  (Narrow scope, TTL, allowed tools)    │
                     └───────────────────┬────────────────────┘
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                       AGENT REASONING BOUNDARY                              │
│                                                                             │
│   ┌──────────────────────┐               ┌──────────────────────────────┐   │
│   │  Base Agent Engine   │               │   Untrusted Input Quoter     │   │
│   │ (LangGraph / Hermes) │ ◄──────────── │   (Tagged as literal data)   │   │
│   └──────────┬───────────┘               └──────────────────────────────┘   │
└──────────────┼──────────────────────────────────────────────────────────────┘
               │ Proposed Tool Call
               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                  DETERMINISTIC SENTINEL SECURITY SHIM                       │
│                                                                             │
│   ┌─────────────────────────────────────────────────────────────────────┐   │
│   │ 1. Policy Gate (Checks tool call against cryptographic capability)  │   │
│   │    - Denied -> Immediate exception & audit log                      │   │
│   │    - Allowed -> Forward to Sandbox Runner                           │   │
│   └──────────────────────────────────┬──────────────────────────────────┘   │
│                                      ▼                                      │
│   ┌─────────────────────────────────────────────────────────────────────┐   │
│   │ 2. Shadow-World Virtual Sandbox                                     │   │
│   │    - Dry-run / mock environment execution                           │   │
│   │    - State Diff Generator (Files, DB, API mutations)                │   │
│   └──────────────────────────────────┬──────────────────────────────────┘   │
│                                      ▼                                      │
│   ┌─────────────────────────────────────────────────────────────────────┐   │
│   │ 3. Action Ledger & Compensator Registry (Saga pattern)              │   │
│   │    - Append-only mutation log + inverse rollback definition         │   │
│   └─────────────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       ▼ Real System Execution
                             Target SaaS / DB / Files
```

---

## 4. Dual-Agent Collaboration Protocol (Claude + Antigravity)

To achieve maximum depth of thought, engineering speed, and zero hallucination, the project uses a two-agent pairing model:

| Role | Agent | Primary Responsibilities |
| :--- | :--- | :--- |
| **Deep-Thinking Architect** | **Claude (Claude 3.7 / 3.5 Sonnet)** | High-level architectural trade-offs, formal security threat modeling, cryptographic token schemas, adversarial edge-case analysis, and PRD refinement. |
| **Systems & Implementation Lead** | **Antigravity (Google DeepMind)** | Codebase management, rapid prototyping, local environment integration, test execution, benchmark automation, and continuous context updates. |

### The Communication Loop:
1. **Dispatches:** Complex architectural questions or threat models are framed in `docs/architecture_deliberations/` and dispatched to Claude via `scripts/ask_claude.sh` or via structured prompts.
2. **Critique & Synthesis:** Claude analyzes edge cases, failure modes, and mathematical soundness.
3. **Synchronization:** Conclusions, verified interfaces, and implementation steps are merged directly back into `PROJECT_CONTEXT.md`.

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
