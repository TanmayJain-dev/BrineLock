# BrineLock Full Codebase Security & Quality Audit (AUDIT.md)

> **Audit Date:** 2026-11-13  
> **Branch:** `audit/2026-11-13-hardening`  
> **Auditors:** Principal Security Engineer, Staff Software Engineer, Senior AI/ML Safety Engineer  
> **Scope:** Full repository (`brinelock/`, `tests/`, `api/`, `pyproject.toml`, Dockerfile, configs)

---

## Findings Table

| ID | Area | Severity | File:Line Evidence | Impact | Planned Fix | Status |
|---|---|---|---|---|---|---|
| SEC-01 | Secrets / AuthN | **Critical** | `brinelock/web/auth.py:52-54`, `brinelock/web/auth.py:191-229` | Hardcoded live seed API keys (`sentinel_live_5a02b2...`, `brinelock_live_5a02b2...`) and default password hash seeded automatically into production database tables on startup. Any attacker who clones or reads the repo gets root administrative control. | Remove hardcoded seed keys and default static credentials. Seed keys only if explicitly enabled via `BRINELOCK_DEV_SEED=1`, and generate cryptographically random keys if seeded. | Fixed |
| SEC-02 | AuthZ / Access Control | **Critical** | `brinelock/web/app.py:785-791, 800-805, 814-815, 835-837` | Sensitive control plane operations (`/api/approve/{id}`, `/api/reject/{id}`, `/api/undo`, `/api/cancel-held/{id}`) silently fall back to an unauthenticated shared singleton `default_session` when no user session cookie/token is provided. Any unauthenticated caller can approve/reject actions or undo system operations. | Require authentication (`resolve_user_from_req`) and return HTTP 401 Unauthorized for unauthenticated callers. | Fixed |
| SEC-03 | Sandbox / Path Traversal | **High** | `brinelock/shadow/cow_fs.py:50-56` | `CowFilesystem._rel()` does not prevent path traversal escapes (`../`). Absolute paths outside `lower_dir` fall back to `os.path.basename`, and relative paths with `..` can escape the CoW upper/lower directory boundaries, allowing agents to read or overwrite arbitrary host files. | Implement strict path resolution validating that target paths remain strictly contained within `lower_dir` and `upper_dir` using `os.path.commonpath`. Raise `PermissionError` on traversal. | Fixed |
| SEC-04 | AuthZ / Webhooks | **High** | `brinelock/web/app.py:672-714` | The Telegram webhook endpoint accepts `/approve <id>` and `/reject <id>` from any incoming POST request without validating Telegram webhook secret tokens (`X-Telegram-Bot-Api-Secret-Token`), allowing forged approvals of Class C/R3 irreversible actions. | Add Telegram secret token verification (`TELEGRAM_WEBHOOK_SECRET`) and reject unverified requests. | Fixed |
| SEC-05 | Capabilities / Boundary | **Medium** | `brinelock/core/capabilities.py:112` | In `Caveat.path_prefix`, `target_norm.startswith(prefix_norm)` matches sibling folders sharing a name prefix (e.g., prefix `/app` allows `/app_secrets`). | Use `os.path.commonpath` or ensure path prefix matches strict directory boundaries (`prefix` or `prefix + os.sep`). | Fixed |
| ENG-01 | Packaging / Build | **Medium** | `pyproject.toml:19-25` | Testing dependencies (`pytest`, `httpx`) are missing from `pyproject.toml`, preventing clean automated testing without ad-hoc flag overrides. | Add `[project.optional-dependencies] test = ["pytest", "httpx"]`. | Fixed |
| OPS-01 | CI/CD & Hygiene | **Low** | `.gitignore`, repository root | Missing `.env.example` template and missing GitHub Actions CI workflow to verify security, linting, and tests on push. | Add `.env.example` and `.github/workflows/ci.yml`. | Fixed |

---

## Baseline Verification
- Baseline Test Suite: 108/108 tests passing before changes.
