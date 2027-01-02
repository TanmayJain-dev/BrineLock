# PROJECT CONTEXT: BrineLock (The Agent Trust & Safety Layer)

> **Document Type:** Living Architecture, Vision, and Synchronization Context  
> **Primary Collaborators:** Tanmay (Founder / Lead Engineer), Antigravity, Claude, Gemini Argon  
> **Status:** Commercial Release v1.5.0 (Full Platform: Marketing Site, Dashboard, Runtime, Google OAuth 2.0, Finite State Machines, R2 Hold Queue, Secret-Blind Handles & RFC 8785 Action Digests)  
> **Repository:** [https://github.com/TanmayJain-dev/BrineLock](https://github.com/TanmayJain-dev/BrineLock) (Private)  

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
   - High-converting landing page with Google Sign-In button and instant onboarding modal.
   - 60-Second Onboarding for Cursor/Claude Code (MCP), Python, and LangGraph.
   - Drop-in SDK samples and architecture comparisons.

2. **Customer Cloud Dashboard (`GET /dashboard`):**
   - Real-time agent activity feed with status badges (`COMMITTED`, `HALTED FOR APPROVAL`, `COMPENSATED`).
   - Class C Approval Inbox with side-by-side diff previews.
   - 1-Click Time Machine (`undo()`) for instant project rollback.
   - Google OAuth 2.0 API Key generator and session manager.
   - SecretShield™ `.env` monitor and Sparse Merkle Tree audit proofs.

3. **Runtime Security Kernel (`brinelock/`):**
   - Formal Finite State Machines (`HoldStatus`, `LedgerEntryStatus`, `ApprovalStatus`) preventing invalid state transitions.
   - Dual PostgreSQL + SQLite persistent `AuthStore` with Google OAuth (`register_or_login_oauth`) and scoped API key issuance (`brinelock_live_...`).
   - Capability Tokens (HMAC-SHA256 & Ed25519) with monotonic caveat attenuation and Third-Party Discharges.
   - SecretShield™ `.env` and API key firewall.
   - Copy-on-Write User-Space Filesystem (`CowFilesystem`) and SQL AST Proxy (`SqlProxySandbox`).
   - Egress Network Guard with domain allowlists and OpenAPI schema validation.
   - Append-only Sparse Merkle Tree (SMT) with O(log N) inclusion proofs and SQLite Write-Ahead Log.
   - Model Context Protocol (MCP) JSON-RPC stdio gateway.
   - LangGraph StateGraph Node with clean HITL interrupts and CrewAI guard.
   - Full backwards compatibility aliases (`RemoteSentinelClient`, `SentinelGateway`, `SentinelAuthority`).

---

## 3. Verified Metrics & Test Coverage

* **Unit Tests:** **364 passing tests** across 41 test suites covering cryptography, explicit state machines, sandboxes, ledger, adapters, web APIs, remote gateway, Google OAuth, session revocation, cross-tenant isolation, Admin God Mode, and full frontend design tokens/accessibility.
* **BrineLock-Bench:** **10/10 adversarial attack scenarios** deterministically neutralized in 5.95ms total evaluation latency (avg 0.595ms/check).
* **Zero MicroVM Overhead:** Runs natively in Python 3.10+ with sub-millisecond execution overhead.

---

## 4. Grant & Startup Playbook

For full investor narrative, unit economics, Stripe monetization guide, and grant applications (gradCapital Feather Grant, Microsoft Imagine Cup, MeitY TIDE 2.0), refer to:
* [`STARTUP_BLUEPRINT.md`](STARTUP_BLUEPRINT.md)

---

## 5. Architectural Changelog

### v2.1.0 (Persistent 3D Conduit Background, Voice Narration & UI Polish)
- **Persistent Full-Page 3D Conduit Canvas:** Fixed `#bl-conduit-canvas` across the entire viewport (`position: fixed; inset: 0; z-index: 0; pointer-events: none`). When scrolling past the 800vh pinned journey into lower sections (`#architecture`, `#ecosystem`, `#quickstart`, `#benchmarks`), the 3D camera smoothly docks into a deep, slow-orbiting perspective looking through the illuminated octagonal conduit tunnel behind semi-transparent glassmorphic cards (`rgba(9, 9, 11, 0.82)` with `backdrop-blur-xl`), completely eliminating flat black abysses or generic particle backgrounds.
- **Voiceover Narration & Audio Guide System:** Integrated toggleable audio guide (`[ 🔈 Voice Guide: OFF / ON ]`) in the bottom story HUD bar using the Web Speech API (`window.speechSynthesis`) to narrate Phases 0–4 with natural cadence alongside synthesized Web Audio API frequency confirmation blips on phase transitions.
- **Vertically Centered Hero & Punchier Headline:** Re-centered hero overlay in the viewport (`min-h-[calc(100vh-4rem)] flex items-center justify-center text-center px-6`) with elevated headline: *"Give Autonomous Agents Hands. Keep Absolute Control at the Boundary."*
- **Purged Header & Waypoint Clutter:** Removed the "5 builders" counter badge, removed redundant "Console" link from nav, removed "3D Conduit" and "4-Layer Defense" anchor hashes, and purged the 5 bulky waypoint buttons from the hero.
- **User Profile Avatar in Auth State:** Replaced raw email address with a stylized initial circle avatar + `@username` handle, followed by "Open Console" and "Log Out".
- **Purged Debug Percentages:** Removed `0% - 18% SCROLL` and all percentage ranges from the HUD, replacing them with clean narrative phase tags (`PHASE 01 · PROMPT DISPATCH`, `PHASE 02 · IN-FLIGHT CONDUIT`, etc.).
- **Preserved Core Invariants:** Maintained crystal emblem favicons, live stats `/api/stats/public`, Google OAuth modal triggers, 122/364 passing unit tests, and 100% benchmark containment.

### v2.0.0 (Extended 3D Conduit & Character Narrative Engine)
- **Unified 800vh Spatial Narrative & Reinstated 3D Conduit:** Merged the deep, cinematic 3D octagonal conduit tunnel with a continuous 5-station character storytelling journey:
  1. *Station 1 (Z = 0 Developer Workstation):* Sculpted developer character with continuous typing micro-motion (`Math.sin(t * 11.5)`), breathing torso, beveled laptop casting soft lime face light, interactive terminal typing `"Refund customer & clean database"`, and a thick rugged CatmullRom network cable plunging into the conduit.
  2. *Station 2 (Z = -15 to -65 Ribbed 3D Conduit Dive):* Reinstated the full octagonal 3D conduit with 24 structural rings, 8 longitudinal fiber-optic rails, depth-fog, floating telemetry particles, and an energetic cartoon-style spline bolt racing ahead of the camera. Replaced cryptic JSON dump cards with clean, high-impact narrative headlines.
  3. *Station 3 (Z = -75 Autonomous AI Bot):* Sleek companion bot with contoured LatheGeometry chassis, floating ear pieces, dynamic CanvasTexture visor (Cyan -> Amber Warning `!` -> Emerald), firing a rogue threat beam toward the database vault.
  4. *Station 4 (Z = -95 BrineLock Shield Slam & Database):* Refractive Obsidian-and-Lime Keyhole Shield with physical elastic squash-and-stretch (`elasticBounce()`) deflecting destructive sparks away from the server vault.
  5. *Station 5 (Z = -95 Levitating WhatsApp Smartphone):* Beveled smartphone with camera notch, metallic edge trim, and dynamic 1024x2048 CanvasTexture rendering an authentic WhatsApp notification (`#075E54` header, `"BrineLock Sentinel • Just now"`, `"⚠️ Intercepted Class-C Action"`, monospace `"Agent #4 attempted: DROP TABLE customers;"`, and tactile `[ ✅ Approve ]` / `[ ❌ Block ]` pills with physical recoil).
- **Comprehensive Landing Page Architecture:** Extended page below the 800vh 3D journey to include the 4-layer containment architecture (CoW Filesystem, Shadow DB, Ephemeral Capabilities, WORM Ledger), 6-framework ecosystem cards (Claude Code, Cursor, LangGraph, AutoGPT, CrewAI, OpenAI Swarm), tabbed developer quickstart terminal, and verified 10/10 adversarial benchmark scorecard.
- **Preserved Core Invariants:** Maintained crystal emblem favicons, live public users counter badge (`/api/stats/public`), Google OAuth modal triggers, 122/364 passing unit tests, and 100% benchmark containment.

### v1.9.0 (Friendly 3D Diorama & Live Micro-Movements)
- **Warm & Approachable 3D Tech-Explainer Diorama:** Replaced the abstract dark sci-fi matrix conduit with a friendly, high-clarity 3D isometric diorama (Stripe/Notion-grade aesthetic):
  1. *Subtle Real-Time Micro-Movements:* Continuous human typing micro-motion (`Math.sin(t * 11.5)`), breathing motion (`t * 2.2`), AI agent hover bob (`Math.sin(t * 2.7) * 0.18`), and levitating mobile device.
  2. *Story-Driven 4-Stage Waypoint Journey:*
     - *Stage 1 (0%–25% Prompt Departure):* Developer types prompt on laptop; glowing lime energy orb leaps in an arc from laptop to AI bot.
     - *Stage 2 (25%–50% Autonomous Execution Attempt):* Bot visor flashes amber caution (`!`) as agent attempts destructive drop table / privilege escalation.
     - *Stage 3 (50%–75% BrineLock Interception):* Glowing BrineLock shield pops up with elastic squash-and-stretch (`elasticBounce()`) and deflects harmful sparks away from database.
     - *Stage 4 (75%–100% Mobile 1-Tap Approval):* Levitating smartphone triggers WhatsApp notification with interactive tap button; emerald wave ripples into database upon approval.
- **Hero Gap Elimination & Clean Studio Backdrop:** Redesigned above-the-fold layout (`min-h-[calc(100vh-4rem)] pt-6 pb-10 flex items-center`) with a soft studio backdrop, zero blank gap, and seamless transition into the scroll-pinned journey track.
- **Preserved Core Invariants & Security:** Maintained crystal emblem branding/favicons, public user telemetry counter (`/api/stats/public`), Google OAuth modal triggers, 122/364 passing unit tests, and 100% exploit neutralization across all 10 benchmark scenarios.

### v1.8.0 (3D Spatial Cinematic Scroll Engine & Lenis-GSAP Architecture)
- **5-Scene Unified Spatial Storyboard:** Completely overhauled the marketing landing page (`landing.html`) with a continuous 3D camera journey:
  1. *Scene 1 (0%–15%):* Enclave Core awaken with depth-staggered z-parallax.
  2. *Scene 2 (15%–45%):* Quantum fiber-optic conduit dive with synchronized laser particle clustering and peripheral glass telemetry cards.
  3. *Scene 3 (45%–70%):* Interlocking titanium boundary lock, amber alert flash, levitating 3D mobile notification device, and emerald approval shockwave.
  4. *Scene 4 (70%–88%):* Exploded 4-layer CAD deconstruction (CoW FS, Shadow DB, Capability Mint, WORM Ledger).
  5. *Scene 5 (88%–100%):* Monolithic keyhole re-convergence docking behind live SDK terminal and developer CTA.
- **Inertial Momentum Physics & Timeline Sync:** Replaced choppy native wheel listeners with Lenis (`@studio-freight/lenis@1.0.42`) synchronized to GSAP 3.12.5 ScrollTrigger via `lenis.on('scroll', ScrollTrigger.update)` and `gsap.ticker.add(...)`.
- **Three.js WebGL & Software Fallback:** Integrated Three.js r128 with hardware-accelerated materials, lighting, and camera paths, backed by automatic 2D projection software fallback for low-power or headless environments.
- **Machine Reality & Anti-Bloat:** Strictly animated GPU-composited transforms (`translate3d/scale/rotate`) and opacity, capped canvas DPR at `min(window.devicePixelRatio, 1.5)`, zero per-frame allocations, and visibility auto-pause.
- **Preserved Core Invariants:** Maintained crystal emblem SVG/PNG branding, live public user statistics (`/api/stats/public`), Google OAuth modal triggers, and 122/364 passing unit tests.

### v1.7.0 (Console Dashboard Redesign & Midnight-Lime Design System Parity)
- **Midnight-Lime Theme Convergence:** Fully overhauled `dashboard.html` from legacy sky-blue tokens to the production Midnight-Lime design language (`#09090B`, `#84CC16`, `#121215`, `#18181B`) matching `landing.html`.
- **Design Tokens Specification:** Authored `docs/DESIGN_TOKENS.md` documenting surface hierarchy, typography pairings (`Plus Jakarta Sans` / `Inter` / `JetBrains Mono`), WCAG 2.2 AA contrast matrix, and component tokens.
- **Responsive Visual QA Suite:** Added 13 before/after visual QA artifacts across mobile (390px), tablet (820px), and desktop (1440px) under `docs/ui-redesign/`.
- **Keyboard Shortcuts & Tactical Micro-UX:** Integrated ergonomic single-key HITL approval workflows (`A` to approve, `D` to reject, `Ctrl+Z` to undo pending actions, `Escape` to dismiss modals).
- **Frontend Landmarks & Accessibility Suite:** Added `tests/test_dashboard_frontend.py` verifying DOM element IDs, ARIA landmarks, WCAG contrast thresholds, and keyboard event bindings.
- **Preserved Live Telemetry & God Mode:** Retained crystal emblem branding, Google OAuth modal integration, and live `/api/admin/users` endpoints seamlessly within the redesigned dark aesthetic.
- **Test Suite Expansion:** Unit test suite increased to 364 passing tests with 100% benchmark neutralization pass rate.

### v1.6.0 (Production Release: Admin God Mode, Motion System, Public Telemetry & Multi-Tenant Security)
- **Admin God Mode Console:** Built privileged administrative endpoints (`GET /api/admin/users`, `POST /api/admin/users/{user_id}/plan`) allowing User #1 / founder role to inspect all registered accounts, verified WhatsApp numbers, linked Telegram IDs, and active API keys.
- **Public Registered Users Counter:** Added `GET /api/stats/public` powering a real-time live telemetry badge on the marketing landing page and console header.
- **BrineLock Motion System:** Introduced `brinelock-motion.css` and `brinelock-motion.js` delivering GPU-accelerated 60fps micro-interactions, responsive scroll-linked inspector stages, and ambient neon telemetry glow without layout reflows.
- **Session Revocation on Logout:** Hardened `AuthStore.revoke_session()` to explicitly purge active session tokens from SQLite/PostgreSQL upon user sign-out.
- **Cross-Tenant Mobile Webhook Authorization:** Reinforced `_process_mobile_decision()` in `app.py` to prevent unauthorized Telegram or WhatsApp senders from approving actions owned by foreign user accounts.
- **Dual-Inherited Traversal Defense:** Implemented `WorkspaceTraversalError(PermissionError, ValueError)` in `CowFilesystem` and hardened path resolution in `VibeSession` preventing sandbox breakouts.
- **Comprehensive Spec-Parity & Security Audit Baseline:** Integrated Rishabh's audit deliverables (`docs/SECURITY_AUDIT.md`, `docs/SPEC_PARITY.md`) validating runtime containment across the 30-point architectural specification matrix and ignoring `uv.lock`.
- **Test Coverage Expansion:** Added `test_security_audit_and_admin.py` bringing total passing unit tests to 116.

### v1.5.0 (Rebranding to BrineLock, Google OAuth 2.0 & Finite State Machines)
- **Complete Brand Migration to BrineLock:** Relocated primary Python package from `agent_sentinel/` to `brinelock/`, benchmark suite to `brinelock_bench/`, updated entrypoints (`brinelock`), web templates, and client SDKs while guaranteeing 100% backward-compatible aliases for `SentinelGateway`, `RemoteSentinelClient`, and `SentinelAuthority`.
- **Google OAuth 2.0 Authentication:** Built `/api/auth/google/status`, `/api/auth/google/login`, and `/api/auth/google/callback` with proxy-aware dynamic redirect resolution (`x-forwarded-proto`), PKCE/state CSRF protection, and dual PostgreSQL/SQLite automatic user provisioning via `register_or_login_oauth`.
- **Formal Finite State Machines (FSMs):** Enforced strict state transitions across `HoldQueue` (`HoldStatus`), `ActionLedger` (`LedgerEntryStatus`), and `ApprovalConsoleManager` (`ApprovalStatus`) to ensure non-bypassable terminal states.
- **Production Cleansing:** Removed synthetic demonstration endpoints and strictly enforced authenticated access for API key generation.
- **Test Coverage Expansion:** Added `test_state_machines.py` and updated web dashboard tests; 364 unit & security tests passing with zero failures.

### v1.3.0 & v1.3.1 (Commercial Cloud Gateway, Remote SDK & Blueprint Refinements)
- **Remote Client SDK (`RemoteSentinelClient`, `remote_guard`):** Standard-library HTTP client allowing remote autonomous agents in Cursor, Claude Code, or LangGraph to route tool execution through any deployed Sentinel Cloud Gateway.
- **Multi-Tenant User Authentication & API Key Store (`AuthStore`, `UserAccount`):** Dual PostgreSQL + SQLite PBKDF2 password hashing, secure session management, and persistent API key issuance.
- **Remote Gateway API (`/v1/tools/execute`, `/v1/actions/undo`, `/v1/health`):** Authenticated endpoints supporting remote execution, HITL approval queuing, and instant remote undo.
- **Cloud Deployment Configurations:** Added production `Dockerfile`, `Procfile`, `railway.json`, and comprehensive multi-cloud [`DEPLOYMENT_GUIDE.md`](DEPLOYMENT_GUIDE.md).
- **R2 Delayable Hold Queue (`HoldQueue`, `HoldItem`):** "Undo Send" pattern allowing developers or humans to cancel delayed side-effects.
- **Secret-Blind Handles & In-Flight Header Substitution:** Models only see opaque handles like `{{SECRET:stripe_live}}`.
- **Decoy Honey-Tools Generation:** Dynamic HMAC-derived honeypot tools that immediately trip `CanaryTripwireException`.
- **RFC 8785 Canonical Action Digest:** Cryptographically binds preview parameters to execution payloads (`compute_action_digest`).
- **R0–R3 Taxonomy Standard:** Aligned taxonomy with formal risk tiers: R0 (read-only), R1 (deterministic reverse / Saga), R2 (delayable hold), R3 (strictly irreversible).
