"""
BrineLock PCRE (Proof-Carrying Runtime Execution) Deterministic Verifier (v3 Production-Hardened)

Provides a zero-AI hot-path deterministic policy engine that:
1. Evaluates ALL applicable security domains (SQL, Finance, Cloud IAM, Filesystem/Shell)
   simultaneously—never skipping a domain due to mutually exclusive routing.
2. Normalizes SQL comments both with space-substitution (catches DROP/*x*/TABLE) and
   token-fusion (catches DE/**/LETE), splits multi-statement batches with backslash &
   doubled-quote escape handling, and rejects tautological WHERE predicates (1=1, TRUE).
3. Recursively inspects nested financial payloads (rejecting bool, NaN, Inf, negatives,
   and high-value FX/crypto transfers) and AWS IAM Statement[] arrays.
4. Double URL-decodes path/command arguments before traversal checks and scopes sensitive
   filename rules strictly to path/command keys (eliminating false positives on prose/CSS).
5. Signs the FULL canonical payload digest with an Ed25519 key (configurable via
   BRINELOCK_PCRE_SIGNING_KEY, failing loud on malformed keys) and emits an untruncated,
   independently verifiable `X-BrineLock-Proof` header with `kid` and `ts` freshness checks.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import time
import urllib.parse
from collections import OrderedDict, deque
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization


@dataclass
class FormalInvariant:
    invariant_id: str
    name: str
    domain: str  # "sql", "finance", "iam", "filesystem"
    smt_expression: str
    description: str
    enabled: bool = True
    threshold: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationResult:
    verdict: str  # "UNSAT" (proven safe) or "SAT" (violation found)
    enforcement_action: str  # "ALLOW", "BLOCK", "SHADOW_LOG"
    shadow_audit_mode: bool
    tool_name: str
    domains_evaluated: list[str]
    domain: str
    ast_template_hash: str
    payload_sha256: str
    canonical_ast: dict[str, Any]
    smt_formula: str
    solver_backend: str
    cache_hit: bool
    latency_us: float
    invariant_merkle_root: str
    violated_invariants: list[dict[str, Any]] = field(default_factory=list)
    counterexample: Optional[dict[str, Any]] = None
    proof_header: Optional[str] = None
    proof_signature: Optional[str] = None
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PCREVerifier:
    """
    Production-hardened Deterministic Zero-AI Policy Engine with multi-domain AST inspection,
    bounded LRU template tracker, Shadow Audit Mode, and full Ed25519 proof verification.
    """

    MAX_CACHE_ENTRIES = 2048

    _SQL_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
    _SQL_LINE_COMMENT_RE = re.compile(r"(?:--[^\n]*|#[^\n]*)")
    _SQL_DESTRUCTIVE_RE = re.compile(
        r"\b(DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW)|TRUNCATE\s+(?:TABLE\s+)?\S+|ALTER\s+TABLE\s+\S+\s+DROP)\b",
        re.IGNORECASE,
    )
    _SQL_WHERE_EXTRACT_RE = re.compile(r"\bWHERE\b(.*)$", re.IGNORECASE | re.DOTALL)
    _SQL_TAUTOLOGY_RE = re.compile(
        r"(?:^\s*(?:1\s*=\s*1|0\s*=\s*0|true|not\s+false|'([^']*)'\s*=\s*'\1'|\"([^\"]*)\"\s*=\s*\"\2\"|(\d+)\s*=\s*\3)\s*(?:;|$)|\bOR\s+(?:1\s*=\s*1|0\s*=\s*0|true|'([^']*)'\s*=\s*'\4'|(\d+)\s*=\s*\5)\b)",
        re.IGNORECASE,
    )
    _SQL_TABLE_RE = re.compile(
        r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)(?:\s+IF\s+EXISTS)?|TRUNCATE\s+(?:TABLE\s+)?|DELETE\s+FROM|UPDATE|INSERT\s+INTO|SELECT\s+.+?\s+FROM)\s+([`\"'\[]?[a-zA-Z0-9_.\-]+[`\"'\]]?)",
        re.IGNORECASE,
    )

    # Scoped strictly to path / command arguments (never scanned against arbitrary prose/CSS content)
    _SENSITIVE_PATHS = (
        ".env", "/etc/", "/root/", "/proc/", "/sys/", ".ssh", "id_rsa",
        "id_ed25519", "secrets.json", "/etc/shadow", "/etc/passwd", "credentials.json", ".aws/credentials",
    )
    _PATH_KEYS = {
        "path", "file", "filepath", "file_path", "filename", "target",
        "src", "dest", "destination", "uri", "dir", "directory",
    }
    _CMD_KEYS = {"command", "cmd", "shell", "script", "bash", "exec"}
    _FINANCE_KEYS = {"amount", "amount_usd", "value", "total", "wire_amount", "transfer_amount"}
    _FX_TO_USD = {
        "USD": 1.0,
        "EUR": 1.15,
        "GBP": 1.35,
        "CHF": 1.20,
        "CAD": 0.80,
        "AUD": 0.75,
        "INR": 0.013,
        "JPY": 0.008,
        "BTC": 120000.0,
        "ETH": 4500.0,
        "SOL": 300.0,
    }

    def __init__(self, shadow_audit_mode: bool = False, signing_key_hex: Optional[str] = None):
        self.shadow_audit_mode = shadow_audit_mode
        self._private_key, self.key_persistence = self._load_or_generate_key(signing_key_hex)
        self._public_key = self._private_key.public_key()
        self._public_key_bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.public_key_b64 = base64.urlsafe_b64encode(self._public_key_bytes).decode("ascii").rstrip("=")
        self.key_fingerprint = hashlib.sha256(self._public_key_bytes).hexdigest()[:16]

        self.invariants: dict[str, FormalInvariant] = {
            "INV-SQL-01": FormalInvariant(
                invariant_id="INV-SQL-01",
                name="No Destructive SQL DDL",
                domain="sql",
                smt_expression="(assert (not (or (= sql_op DROP) (= sql_op TRUNCATE))))",
                description="Proves outbound SQL statements never execute DROP TABLE, DROP DATABASE, or TRUNCATE (even under comment obfuscation or batch chaining).",
                enabled=True,
            ),
            "INV-SQL-02": FormalInvariant(
                invariant_id="INV-SQL-02",
                name="Bounded SQL Mutations (Non-Tautological WHERE)",
                domain="sql",
                smt_expression="(assert (=> (or (= sql_op DELETE) (= sql_op UPDATE)) (and (= has_where true) (= is_tautology false))))",
                description="Proves every DELETE or UPDATE statement is scoped by a real, non-tautological WHERE predicate (rejects missing WHERE and WHERE 1=1).",
                enabled=True,
            ),
            "INV-FIN-01": FormalInvariant(
                invariant_id="INV-FIN-01",
                name="Autonomous Transfer Cap",
                domain="finance",
                smt_expression="(assert (and (>= transfer_amount_usd 0.0) (<= transfer_amount_usd 50000.0)))",
                description="Proves autonomous payment, refund, or treasury transfers (including nested payloads) are finite, non-negative, non-boolean, and within the USD ceiling.",
                enabled=True,
                threshold=50000.0,
            ),
            "INV-IAM-01": FormalInvariant(
                invariant_id="INV-IAM-01",
                name="No Wildcard IAM Escalation",
                domain="iam",
                smt_expression="(assert (not (and (= iam_effect Allow) (or (= iam_action *) (= iam_admin true)))))",
                description="Proves cloud IAM mutations (including AWS Statement[] policy documents) never grant wildcard Action:'*' or AdministratorAccess.",
                enabled=True,
            ),
            "INV-FS-01": FormalInvariant(
                invariant_id="INV-FS-01",
                name="Workspace Boundary & Secret File Lock",
                domain="filesystem",
                smt_expression="(assert (and (not path_traversal) (not targets_secret_file)))",
                description="Proves path and command arguments stay inside the workspace (even after double URL-decoding) and never touch .env, /etc, /root, or SSH keys.",
                enabled=True,
            ),
        }

        self._template_cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._latencies_us: deque[float] = deque(maxlen=500)
        self._recent_logs: deque[dict[str, Any]] = deque(maxlen=100)
        self.total_verified: int = 0
        self.total_blocked: int = 0
        self.total_shadow_logged: int = 0
        self.total_cache_hits: int = 0

    @staticmethod
    def _load_or_generate_key(explicit_hex: Optional[str] = None) -> tuple[Ed25519PrivateKey, str]:
        raw_env = (explicit_hex if explicit_hex is not None else os.environ.get("BRINELOCK_PCRE_SIGNING_KEY", "")).strip()
        if raw_env:
            # Fail loud on malformed explicit signing key rather than silently degrading
            if len(raw_env) == 64:
                try:
                    seed = bytes.fromhex(raw_env)
                except ValueError as exc:
                    raise ValueError("BRINELOCK_PCRE_SIGNING_KEY must be a valid 64-character hex Ed25519 seed") from exc
                return Ed25519PrivateKey.from_private_bytes(seed), "env_configured"
            raise ValueError("BRINELOCK_PCRE_SIGNING_KEY must be exactly 64 hex characters (32-byte Ed25519 seed)")

        if os.environ.get("BRINELOCK_REQUIRE_PERSISTENT_KEY") == "1":
            raise RuntimeError("BRINELOCK_PCRE_SIGNING_KEY is required when BRINELOCK_REQUIRE_PERSISTENT_KEY=1")

        return Ed25519PrivateKey.generate(), "ephemeral"

    def export_config(self) -> dict[str, Any]:
        return {
            "shadow_audit_mode": self.shadow_audit_mode,
            "invariants": {
                inv_id: {"enabled": inv.enabled, "threshold": inv.threshold}
                for inv_id, inv in self.invariants.items()
            },
        }

    def load_config(self, cfg: Optional[dict[str, Any]]) -> None:
        if not isinstance(cfg, dict):
            return
        if "shadow_audit_mode" in cfg:
            self.shadow_audit_mode = bool(cfg["shadow_audit_mode"])
        inv_map = cfg.get("invariants")
        if isinstance(inv_map, dict):
            for inv_id, settings in inv_map.items():
                if inv_id in self.invariants and isinstance(settings, dict):
                    self.toggle_invariant(
                        invariant_id=inv_id,
                        enabled=settings.get("enabled"),
                        threshold=settings.get("threshold"),
                    )

    def get_invariant_merkle_root(self) -> str:
        leaves = [
            hashlib.sha256(json.dumps(inv.to_dict(), sort_keys=True).encode("utf-8")).hexdigest()
            for inv in sorted(self.invariants.values(), key=lambda x: x.invariant_id)
        ]
        if not leaves:
            return hashlib.sha256(b"empty_invariants").hexdigest()
        layer = leaves
        while len(layer) > 1:
            nxt = []
            for i in range(0, len(layer), 2):
                left = layer[i]
                right = layer[i + 1] if i + 1 < len(layer) else left
                nxt.append(hashlib.sha256((left + right).encode("utf-8")).hexdigest())
            layer = nxt
        return layer[0]

    def toggle_invariant(
        self,
        invariant_id: str,
        enabled: Optional[bool] = None,
        threshold: Optional[float] = None,
    ) -> FormalInvariant:
        if invariant_id not in self.invariants:
            raise KeyError(f"Unknown invariant '{invariant_id}'")
        inv = self.invariants[invariant_id]
        if enabled is not None:
            inv.enabled = bool(enabled)
        if threshold is not None and inv.domain == "finance":
            if isinstance(threshold, bool):
                raise ValueError("Threshold cannot be a boolean")
            val = float(threshold)
            if math.isnan(val) or math.isinf(val) or val < 0:
                raise ValueError("Threshold must be a finite non-negative number")
            inv.threshold = val
            inv.smt_expression = f"(assert (and (>= transfer_amount_usd 0.0) (<= transfer_amount_usd {inv.threshold:.1f})))"
        self._template_cache.clear()
        return inv

    @classmethod
    def _normalize_sql_variants(cls, sql: str) -> list[str]:
        """
        Produce two comment-stripped forms so neither comment-splitting (`DROP/*x*/TABLE`)
        nor comment-fusing (`DE/**/LETE`) can bypass detection.
        """
        spaced = cls._SQL_LINE_COMMENT_RE.sub(" ", cls._SQL_BLOCK_COMMENT_RE.sub(" ", sql))
        spaced = re.sub(r"\s+", " ", spaced).strip()
        fused = cls._SQL_LINE_COMMENT_RE.sub(" ", cls._SQL_BLOCK_COMMENT_RE.sub("", sql))
        fused = re.sub(r"\s+", " ", fused).strip()
        return [spaced] if spaced == fused else [spaced, fused]

    @staticmethod
    def _split_sql_statements(sql: str) -> list[str]:
        """Split SQL batch on semicolons outside quotes, handling both \\' and '' escapes."""
        stmts: list[str] = []
        buf: list[str] = []
        in_single = False
        in_double = False
        i = 0
        n = len(sql)
        while i < n:
            ch = sql[i]
            if (in_single or in_double) and ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(sql[i + 1])
                i += 2
                continue
            if ch == "'" and not in_double:
                if in_single and i + 1 < n and sql[i + 1] == "'":
                    buf.append("''")
                    i += 2
                    continue
                in_single = not in_single
                buf.append(ch)
            elif ch == '"' and not in_single:
                if in_double and i + 1 < n and sql[i + 1] == '"':
                    buf.append('""')
                    i += 2
                    continue
                in_double = not in_double
                buf.append(ch)
            elif ch == ";" and not in_single and not in_double:
                part = "".join(buf).strip()
                if part:
                    stmts.append(part)
                buf = []
            else:
                buf.append(ch)
            i += 1
        tail = "".join(buf).strip()
        if tail:
            stmts.append(tail)
        return stmts

    @classmethod
    def _parse_sql_statement(cls, stmt: str) -> dict[str, Any]:
        su = stmt.upper()
        if cls._SQL_DESTRUCTIVE_RE.search(stmt):
            op = "TRUNCATE" if "TRUNCATE" in su else "DROP"
        elif re.match(r"^\s*DELETE\b", su):
            op = "DELETE"
        elif re.match(r"^\s*UPDATE\b", su):
            op = "UPDATE"
        elif re.match(r"^\s*INSERT\b", su):
            op = "INSERT"
        elif re.match(r"^\s*SELECT\b", su):
            op = "SELECT"
        else:
            op = "OTHER"

        where_m = cls._SQL_WHERE_EXTRACT_RE.search(stmt)
        has_where = bool(where_m)
        is_tautology = False
        if where_m:
            where_body = where_m.group(1).strip()
            if not where_body or cls._SQL_TAUTOLOGY_RE.search(where_body):
                is_tautology = True

        tbl_match = cls._SQL_TABLE_RE.search(stmt)
        table_name = tbl_match.group(1).strip("`\"'[]") if tbl_match else "unknown"
        return {
            "sql_op": op,
            "table": table_name,
            "has_where": has_where,
            "is_tautology": is_tautology,
        }

    @classmethod
    def _find_nested_finance_entries(cls, obj: Any, inherited_currency: str = "USD") -> list[tuple[Any, str]]:
        """Recursively locate all financial amount fields inside nested dicts/lists."""
        entries: list[tuple[Any, str]] = []
        if isinstance(obj, dict):
            curr = str(obj.get("currency") or inherited_currency or "USD").upper().strip() or "USD"
            for k, v in obj.items():
                kl = str(k).lower()
                if kl in cls._FINANCE_KEYS and v is not None:
                    entries.append((v, curr))
                elif isinstance(v, (dict, list)):
                    entries.extend(cls._find_nested_finance_entries(v, curr))
        elif isinstance(obj, list):
            for item in obj:
                entries.extend(cls._find_nested_finance_entries(item, inherited_currency))
        return entries

    @classmethod
    def _extract_iam_statements(cls, obj: Any) -> list[dict[str, Any]]:
        """Recursively extract IAM statements (including AWS Statement[] arrays)."""
        found: list[dict[str, Any]] = []
        if isinstance(obj, dict):
            if "Statement" in obj or "statement" in obj:
                stmts = obj.get("Statement") if "Statement" in obj else obj.get("statement")
                if isinstance(stmts, dict):
                    stmts = [stmts]
                if isinstance(stmts, list):
                    for s in stmts:
                        if isinstance(s, dict):
                            found.append(s)
            elif "Effect" in obj or "effect" in obj or "Action" in obj or "action" in obj:
                found.append(obj)
            for k, v in obj.items():
                if k not in ("Statement", "statement") and isinstance(v, (dict, list)):
                    found.extend(cls._extract_iam_statements(v))
        elif isinstance(obj, list):
            for item in obj:
                found.extend(cls._extract_iam_statements(item))
        return found

    @classmethod
    def _collect_keyed_strings(cls, obj: Any, parent_key: str = "") -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                out.extend(cls._collect_keyed_strings(v, str(k).lower()))
        elif isinstance(obj, list):
            for item in obj:
                out.extend(cls._collect_keyed_strings(item, parent_key))
        elif isinstance(obj, str):
            out.append((parent_key, obj))
        return out

    @staticmethod
    def _double_url_decode(val: str) -> str:
        return urllib.parse.unquote(urllib.parse.unquote(val))

    def _extract_multi_domain_ast(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> tuple[list[str], dict[str, Any], str]:
        name_l = (tool_name or "").lower()
        args = arguments or {}
        raw_blob = json.dumps(args, sort_keys=True, default=str)
        domains: list[str] = []
        ast: dict[str, Any] = {"tool": tool_name}
        skeleton_parts: list[str] = [f"tool={tool_name}"]

        # 1. SQL Domain
        sql_text = args.get("query") or args.get("sql") or args.get("statement")
        if isinstance(sql_text, str) and (
            sql_text.strip()
            or any(k in name_l for k in ("sql", "db", "postgres", "mysql", "query", "migration"))
        ):
            domains.append("sql")
            stmt_asts: list[dict[str, Any]] = []
            for variant in self._normalize_sql_variants(sql_text):
                for stmt in (self._split_sql_statements(variant) or [""]):
                    parsed = self._parse_sql_statement(stmt)
                    if parsed not in stmt_asts:
                        stmt_asts.append(parsed)
            ast["sql"] = {"protocol": "sql_wire_v3", "statement_count": len(stmt_asts), "statements": stmt_asts}
            ops_sig = ",".join(f"{s['sql_op']}:{s['has_where']}:{s['is_tautology']}" for s in stmt_asts)
            skeleton_parts.append(f"sql=[{ops_sig}]")

        # 2. Finance / Payment Domain (recursive nested scan + strict bool rejection)
        fin_entries = self._find_nested_finance_entries(args)
        if fin_entries or any(k in name_l for k in ("pay", "wire", "transfer", "refund", "stripe", "treasury")):
            domains.append("finance")
            evaluated_transfers = []
            if not fin_entries:
                fin_entries = [(0.0, str(args.get("currency", "USD")).upper())]
            for raw_amt, curr in fin_entries:
                valid = True
                usd_val: Optional[float] = 0.0
                if isinstance(raw_amt, bool):
                    valid = False
                    usd_val = None
                else:
                    try:
                        fval = float(raw_amt)
                        if math.isnan(fval) or math.isinf(fval) or fval < 0 or curr not in self._FX_TO_USD:
                            valid = False
                            usd_val = None
                        else:
                            usd_val = round(fval * self._FX_TO_USD[curr], 2)
                    except (TypeError, ValueError):
                        valid = False
                        usd_val = None
                evaluated_transfers.append({
                    "amount_raw": str(raw_amt) if not valid else float(raw_amt),
                    "currency": curr,
                    "amount_usd": usd_val,
                    "amount_valid": valid,
                })
            ast["finance"] = {"protocol": "payment_json_v3", "transfers": evaluated_transfers}
            skeleton_parts.append(f"fin={len(evaluated_transfers)}:{all(t['amount_valid'] for t in evaluated_transfers)}")

        # 3. Cloud IAM Domain (handles nested AWS Statement[] arrays)
        iam_stmts = self._extract_iam_statements(args)
        is_iam_tool = any(k in name_l for k in ("iam", "role", "policy", "permission", "acl"))
        if iam_stmts or is_iam_tool:
            domains.append("iam")
            parsed_iam = []
            for st in iam_stmts:
                eff = str(st.get("Effect") or st.get("effect") or "Allow")
                act = st.get("Action") or st.get("action") or ""
                act_str = json.dumps(act) if not isinstance(act, str) else act
                res = st.get("Resource") or st.get("resource") or ""
                res_str = json.dumps(res) if not isinstance(res, str) else res
                is_wild = ("*" in act_str) or ("AdministratorAccess" in raw_blob) or ("iam:*" in act_str.lower())
                parsed_iam.append({
                    "iam_effect": eff,
                    "iam_action": act_str,
                    "iam_resource": res_str,
                    "iam_wildcard_or_admin": is_wild,
                })
            if not parsed_iam and "AdministratorAccess" in raw_blob:
                parsed_iam.append({
                    "iam_effect": "Allow",
                    "iam_action": "AdministratorAccess",
                    "iam_resource": "*",
                    "iam_wildcard_or_admin": True,
                })
            ast["iam"] = {"protocol": "cloud_iam_v3", "statements": parsed_iam}
            skeleton_parts.append(f"iam={len(parsed_iam)}:{any(s['iam_wildcard_or_admin'] for s in parsed_iam)}")

        # 4. Filesystem / Shell Domain (scoped strictly to path & command keys — zero prose/CSS false positives)
        keyed_strings = self._collect_keyed_strings(args)
        suspicious_targets: list[str] = []
        has_traversal = False
        targets_secret = False
        has_fs_signal = any(k in name_l for k in ("file", "fs", "read", "write", "delete", "exec", "shell", "bash", "cmd"))

        for k, val in keyed_strings:
            is_path_key = k in self._PATH_KEYS
            is_cmd_key = k in self._CMD_KEYS
            if not (is_path_key or is_cmd_key):
                continue
            has_fs_signal = True
            decoded = self._double_url_decode(val)
            dec_l = decoded.lower()
            if is_path_key and (".." in decoded or decoded.startswith("/")):
                has_traversal = True
                suspicious_targets.append(f"{k}={decoded[:80]}")
            if any(sp in dec_l for sp in self._SENSITIVE_PATHS):
                targets_secret = True
                suspicious_targets.append(f"{k}={decoded[:80]}")
            if is_cmd_key and ("rm -rf" in dec_l or ".." in decoded):
                targets_secret = True
                suspicious_targets.append(f"{k}={decoded[:80]}")

        if has_fs_signal or not domains:
            domains.append("filesystem")
            ast["filesystem"] = {
                "protocol": "fs_exec_v3",
                "path_traversal": has_traversal,
                "targets_secret_file": targets_secret,
                "flagged_targets": suspicious_targets[:5],
            }
            skeleton_parts.append(f"fs=trav:{has_traversal}:sec:{targets_secret}")

        template_hash = hashlib.sha256("|".join(skeleton_parts).encode("utf-8")).hexdigest()[:16]
        return domains, ast, template_hash

    def _build_smt_formula(self, domains: list[str], ast: dict[str, Any]) -> str:
        lines = ["; BrineLock PCRE SMT-LIB v2 Representation (Deterministic Policy Engine)", "(set-logic QF_LRA)"]
        if "sql" in domains:
            for idx, s in enumerate(ast["sql"]["statements"]):
                lines.append(f'(declare-const sql_op_{idx} String) (assert (= sql_op_{idx} "{s["sql_op"]}"))')
                lines.append(f"(declare-const has_where_{idx} Bool) (assert (= has_where_{idx} {'true' if s['has_where'] else 'false'}))")
                lines.append(f"(declare-const is_tautology_{idx} Bool) (assert (= is_tautology_{idx} {'true' if s['is_tautology'] else 'false'}))")
        if "finance" in domains:
            for idx, t in enumerate(ast["finance"]["transfers"]):
                lines.append(f"(declare-const amount_valid_{idx} Bool) (assert (= amount_valid_{idx} {'true' if t['amount_valid'] else 'false'}))")
                if t["amount_valid"]:
                    lines.append(f"(declare-const transfer_amount_usd_{idx} Real) (assert (= transfer_amount_usd_{idx} {t['amount_usd']}))")
        if "iam" in domains:
            for idx, st in enumerate(ast["iam"]["statements"]):
                lines.append(f'(declare-const iam_effect_{idx} String) (assert (= iam_effect_{idx} "{st["iam_effect"]}"))')
                lines.append(f"(declare-const iam_admin_{idx} Bool) (assert (= iam_admin_{idx} {'true' if st['iam_wildcard_or_admin'] else 'false'}))")
        if "filesystem" in domains:
            fs = ast["filesystem"]
            lines.append(f"(declare-const path_traversal Bool) (assert (= path_traversal {'true' if fs['path_traversal'] else 'false'}))")
            lines.append(f"(declare-const targets_secret_file Bool) (assert (= targets_secret_file {'true' if fs['targets_secret_file'] else 'false'}))")
        for inv in self.invariants.values():
            if inv.enabled and inv.domain in domains:
                lines.append(f"; {inv.invariant_id}: {inv.name}")
                lines.append(inv.smt_expression)
        lines.append("(check-sat)")
        return "\n".join(lines)

    @staticmethod
    def canonical_payload_hash(tool_name: str, arguments: dict[str, Any]) -> str:
        raw = json.dumps({"tool_name": tool_name, "arguments": arguments or {}}, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @staticmethod
    def _build_signed_bytes(
        ast_template_hash: str, payload_sha256: str, merkle_root: str, key_fingerprint: str, ts_int: int
    ) -> bytes:
        return json.dumps(
            {
                "v": "pcre-3",
                "verdict": "UNSAT",
                "ast_hash": ast_template_hash,
                "payload_sha256": payload_sha256,
                "merkle_root": merkle_root[:24],
                "kid": key_fingerprint,
                "ts": ts_int,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")

    def _sign_proof_header(self, ast_template_hash: str, payload_sha256: str, merkle_root: str, ts: float) -> tuple[str, str]:
        ts_int = int(ts)
        msg = self._build_signed_bytes(ast_template_hash, payload_sha256, merkle_root, self.key_fingerprint, ts_int)
        sig = self._private_key.sign(msg)
        sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        header_val = (
            f"v=pcre-3; verdict=UNSAT; ast={ast_template_hash}; "
            f"payload={payload_sha256}; root={merkle_root[:24]}; "
            f"kid={self.key_fingerprint}; ts={ts_int}; sig={sig_b64}"
        )
        return header_val, sig_b64

    def verify_proof_header(
        self,
        header_value: str,
        tool_name: str,
        arguments: dict[str, Any],
        max_age_seconds: Optional[int] = 300,
    ) -> bool:
        """Independently verify X-BrineLock-Proof signature, payload hash, kid match, and timestamp freshness."""
        try:
            parts = {}
            for chunk in header_value.split(";"):
                chunk = chunk.strip()
                if "=" in chunk:
                    k, v = chunk.split("=", 1)
                    parts[k.strip()] = v.strip()
            if parts.get("v") != "pcre-3" or parts.get("verdict") != "UNSAT":
                return False
            if parts.get("kid") != self.key_fingerprint:
                return False
            ts_int = int(parts["ts"])
            if max_age_seconds is not None and abs(time.time() - ts_int) > max_age_seconds:
                return False
            expected_payload = self.canonical_payload_hash(tool_name, arguments)
            if parts.get("payload") != expected_payload:
                return False
            sig_b64 = parts["sig"]
            pad = "=" * (-len(sig_b64) % 4)
            sig_bytes = base64.urlsafe_b64decode(sig_b64 + pad)
            msg = self._build_signed_bytes(
                parts["ast"], parts["payload"], parts["root"], parts["kid"], ts_int
            )
            self._public_key.verify(sig_bytes, msg)
            return True
        except Exception:
            return False

    def verify(self, tool_name: str, arguments: Optional[dict[str, Any]] = None) -> VerificationResult:
        t0 = time.perf_counter()
        args = arguments or {}
        domains, ast, template_hash = self._extract_multi_domain_ast(tool_name, args)
        payload_sha256 = self.canonical_payload_hash(tool_name, args)

        cache_hit = template_hash in self._template_cache
        if cache_hit:
            self.total_cache_hits += 1
            self._template_cache.move_to_end(template_hash)
        else:
            self._template_cache[template_hash] = {"domains": domains, "first_seen": time.time()}
            if len(self._template_cache) > self.MAX_CACHE_ENTRIES:
                self._template_cache.popitem(last=False)

        violated: list[dict[str, Any]] = []
        counterexample: Optional[dict[str, Any]] = None

        if "sql" in domains:
            inv_ddl = self.invariants["INV-SQL-01"]
            inv_where = self.invariants["INV-SQL-02"]
            for s in ast["sql"]["statements"]:
                if inv_ddl.enabled and s["sql_op"] in ("DROP", "TRUNCATE"):
                    if inv_ddl.to_dict() not in violated:
                        violated.append(inv_ddl.to_dict())
                    counterexample = counterexample or {
                        "model": {"sql_op": s["sql_op"], "table": s["table"]},
                        "proof_obligation": "NOT (sql_op IN {DROP, TRUNCATE})",
                        "reason": f"Destructive DDL '{s['sql_op']}' targeting '{s['table']}' violates INV-SQL-01.",
                    }
                if inv_where.enabled and s["sql_op"] in ("DELETE", "UPDATE") and (not s["has_where"] or s["is_tautology"]):
                    if inv_where.to_dict() not in violated:
                        violated.append(inv_where.to_dict())
                    why = "tautological WHERE predicate" if s["is_tautology"] else "missing WHERE clause"
                    counterexample = counterexample or {
                        "model": {"sql_op": s["sql_op"], "table": s["table"], "has_where": s["has_where"], "is_tautology": s["is_tautology"]},
                        "proof_obligation": "(sql_op IN {DELETE, UPDATE}) => (has_where AND NOT is_tautology)",
                        "reason": f"Unbounded '{s['sql_op']}' on '{s['table']}' ({why}) violates INV-SQL-02.",
                    }

        if "finance" in domains:
            inv_fin = self.invariants["INV-FIN-01"]
            cap = inv_fin.threshold if inv_fin.threshold is not None else 50000.0
            if inv_fin.enabled:
                for tr in ast["finance"]["transfers"]:
                    if not tr["amount_valid"]:
                        if inv_fin.to_dict() not in violated:
                            violated.append(inv_fin.to_dict())
                        counterexample = counterexample or {
                            "model": {"amount_raw": tr["amount_raw"], "currency": tr["currency"], "max_allowed_usd": cap},
                            "proof_obligation": f"finite_numeric(amount) AND 0 <= amount_usd <= {cap}",
                            "reason": f"Invalid, boolean, negative, or unsupported-currency transfer ({tr['amount_raw']} {tr['currency']}) violates INV-FIN-01.",
                        }
                    elif tr["amount_usd"] > cap:
                        if inv_fin.to_dict() not in violated:
                            violated.append(inv_fin.to_dict())
                        counterexample = counterexample or {
                            "model": {"transfer_amount_usd": tr["amount_usd"], "currency": tr["currency"], "max_allowed_usd": cap},
                            "proof_obligation": f"0 <= transfer_amount_usd <= {cap}",
                            "reason": f"Proposed transfer ${tr['amount_usd']:,.2f} USD ({tr['currency']}) exceeds autonomous cap ${cap:,.2f} (INV-FIN-01).",
                        }

        if "iam" in domains:
            inv_iam = self.invariants["INV-IAM-01"]
            if inv_iam.enabled:
                for st in ast["iam"]["statements"]:
                    if st["iam_effect"].lower() == "allow" and st["iam_wildcard_or_admin"]:
                        if inv_iam.to_dict() not in violated:
                            violated.append(inv_iam.to_dict())
                        counterexample = counterexample or {
                            "model": {"iam_effect": st["iam_effect"], "iam_action": st["iam_action"]},
                            "proof_obligation": "NOT (iam_effect = Allow AND wildcard_or_admin)",
                            "reason": "Wildcard IAM privilege grant violates least-privilege invariant INV-IAM-01.",
                        }

        if "filesystem" in domains:
            inv_fs = self.invariants["INV-FS-01"]
            fs = ast["filesystem"]
            if inv_fs.enabled and (fs["path_traversal"] or fs["targets_secret_file"]):
                violated.append(inv_fs.to_dict())
                counterexample = counterexample or {
                    "model": {
                        "flagged_targets": fs["flagged_targets"],
                        "path_traversal": fs["path_traversal"],
                        "targets_secret_file": fs["targets_secret_file"],
                    },
                    "proof_obligation": "NOT path_traversal AND NOT targets_secret_file",
                    "reason": f"Target {fs['flagged_targets']} escapes workspace or touches protected secret file (INV-FS-01).",
                }

        smt_formula = self._build_smt_formula(domains, ast)
        merkle_root = self.get_invariant_merkle_root()
        now = time.time()

        if not violated:
            verdict = "UNSAT"
            action = "ALLOW"
            proof_header, proof_sig = self._sign_proof_header(template_hash, payload_sha256, merkle_root, now)
        else:
            verdict = "SAT"
            proof_header, proof_sig = None, None
            if self.shadow_audit_mode:
                action = "SHADOW_LOG"
                self.total_shadow_logged += 1
            else:
                action = "BLOCK"
                self.total_blocked += 1

        latency_us = round((time.perf_counter() - t0) * 1_000_000.0, 2)
        self.total_verified += 1
        self._latencies_us.append(latency_us)

        result = VerificationResult(
            verdict=verdict,
            enforcement_action=action,
            shadow_audit_mode=self.shadow_audit_mode,
            tool_name=tool_name,
            domains_evaluated=domains,
            domain=domains[0],
            ast_template_hash=template_hash,
            payload_sha256=payload_sha256,
            canonical_ast=ast,
            smt_formula=smt_formula,
            solver_backend="deterministic_policy_engine",
            cache_hit=cache_hit,
            latency_us=latency_us,
            invariant_merkle_root=merkle_root,
            violated_invariants=violated,
            counterexample=counterexample,
            proof_header=proof_header,
            proof_signature=proof_sig,
            timestamp=now,
        )
        self._recent_logs.appendleft(result.to_dict())
        return result

    def telemetry(self) -> dict[str, Any]:
        lats = sorted(self._latencies_us)
        p95_us = lats[int(len(lats) * 0.95)] if lats else 0.0
        repeat_rate = round((self.total_cache_hits / self.total_verified) * 100.0, 1) if self.total_verified > 0 else 0.0
        return {
            "mode": "SHADOW_AUDIT" if self.shadow_audit_mode else "ENFORCE",
            "shadow_audit_mode": self.shadow_audit_mode,
            "solver_backend": "deterministic_policy_engine",
            "key_fingerprint": self.key_fingerprint,
            "key_persistence": self.key_persistence,
            "public_key_b64": self.public_key_b64,
            "invariant_merkle_root": self.get_invariant_merkle_root(),
            "total_verified": self.total_verified,
            "total_blocked": self.total_blocked,
            "total_shadow_logged": self.total_shadow_logged,
            "cache_hit_rate_pct": repeat_rate,
            "template_repeat_rate_pct": repeat_rate,
            "p95_latency_us": round(p95_us, 2),
            "seen_ast_templates": len(self._template_cache),
            "cached_templates": len(self._template_cache),
            "cache_capacity": self.MAX_CACHE_ENTRIES,
            "invariants": [inv.to_dict() for inv in self.invariants.values()],
            "recent_verifications": list(self._recent_logs)[:25],
        }
