"""
BrineLock PCRE (Proof-Carrying Runtime Execution) Deterministic Verifier (v5 P0-Hardened)

Zero-AI hot-path deterministic policy engine featuring:
1. Multi-domain simultaneous evaluation (SQL, Finance, Cloud IAM, Filesystem/Shell).
2. Real SQL AST analysis via sqlglot (recursive CTE writes, EXPLAIN ANALYZE, ALTER DROP,
   parenthesized tautologies, 1+1=2, IS NOT NULL, and fail-closed on unparseable SQL).
3. Hardened IAM analysis: Statement[] traversal, NotAction, NotPrincipal, NotResource,
   unconditioned Principal:"*" (even on specific ARNs), and privilege-escalation actions
   regardless of Resource wildcarding.
4. Time-bucketed per-minute rolling-window finance anti-structuring (immune to count-based
   eviction), optional DB-backed external rolling spend, and dry_run support.
5. Shell parsing via shlex: recursive+force rm in any flag order, shell variable/command
   indirection ($var, ${var}, $(...), backticks), fixed-point URL decoding, and
   workspace-rooted filesystem allowlisting.
6. Full untruncated Ed25519 signing over canonical payload SHA-256 with `kid`, `ts`,
   and optional `expected_root` Merkle policy verification.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import math
import os
import posixpath
import re
import shlex
import tempfile
import time
import urllib.parse
from collections import OrderedDict, deque
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

import sqlglot
from sqlglot import exp as sql_exp
from sqlglot.errors import ParseError as SqlParseError, TokenError as SqlTokenError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

logging.getLogger("sqlglot").setLevel(logging.ERROR)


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
    Production-hardened Deterministic Zero-AI Policy Engine with multi-domain inspection,
    rolling-window spend protection, Shadow Audit Mode, and full Ed25519 proof signing.
    """

    MAX_CACHE_ENTRIES = 2048
    ROLLING_SPEND_WINDOW_SECONDS = 3600.0
    MAX_URL_DECODE_PASSES = 5

    _SQL_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
    _SQL_LINE_COMMENT_RE = re.compile(r"(?:--[^\n]*|#[^\n]*)")
    _SQL_EXPLAIN_PREFIX_RE = re.compile(
        r"^\s*EXPLAIN\s+(?:\([^)]*\)\s+|(?:ANALYZE|VERBOSE|COSTS|BUFFERS|TIMING|SUMMARY)\s+)*",
        re.IGNORECASE,
    )
    _SQL_OPAQUE_DESTRUCTIVE_RE = re.compile(
        r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW)|TRUNCATE|DELETE\s+FROM|UPDATE\s+\S+\s+SET|ALTER\s+TABLE|EXECUTE)\b",
        re.IGNORECASE,
    )
    _SHELL_SEP_TOKENS = {";", "&&", "||", "|", "&"}
    _SHELL_INDIRECTION_RE = re.compile(
        r"\$(?:\{[A-Za-z_][A-Za-z0-9_]*[^}]*\}|[A-Za-z_][A-Za-z0-9_]*|\(|\d|[@*#?$!-])|`[^`]+`"
    )

    _IAM_ESCALATION_ACTIONS = {
        "iam:attachuserpolicy",
        "iam:attachrolepolicy",
        "iam:attachgrouppolicy",
        "iam:putuserpolicy",
        "iam:putrolepolicy",
        "iam:putgrouppolicy",
        "iam:createpolicyversion",
        "iam:setdefaultpolicyversion",
        "iam:passrole",
        "iam:createaccesskey",
        "iam:updateassumerolepolicy",
        "iam:createuser",
        "iam:createrole",
        "iam:addusertogroup",
        "sts:assumerole",
        "sts:assumerolewithwebidentity",
        "sts:assumerolewithsaml",
    }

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
    DEFAULT_WORKSPACE_ROOTS = ("/app", "/workspace", os.path.join(tempfile.gettempdir(), "brinelock"))

    def __init__(
        self,
        shadow_audit_mode: bool = False,
        signing_key_hex: Optional[str] = None,
        workspace_roots: Optional[tuple[str, ...]] = None,
    ):
        self.shadow_audit_mode = shadow_audit_mode
        self.workspace_roots = tuple(
            posixpath.normpath(r) for r in (workspace_roots or self.DEFAULT_WORKSPACE_ROOTS)
        )
        self._private_key, self.key_persistence = self._load_or_generate_key(signing_key_hex)
        self._public_key = self._private_key.public_key()
        self._public_key_bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.public_key_b64 = base64.urlsafe_b64encode(self._public_key_bytes).decode("ascii").rstrip("=")
        self.key_fingerprint = hashlib.sha256(self._public_key_bytes).hexdigest()[:16]
        self._retired_public_keys: dict[str, Any] = {}
        self.retired_key_fingerprints: list[str] = []
        raw_retired = os.environ.get("BRINELOCK_PCRE_RETIRED_KEYS", "").strip()
        if raw_retired:
            for item in raw_retired.split(","):
                seed_hex = item.strip()
                if not seed_hex:
                    continue
                if len(seed_hex) != 64:
                    raise ValueError("Each entry in BRINELOCK_PCRE_RETIRED_KEYS must be 64 hex characters")
                r_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
                r_pub = r_priv.public_key()
                r_bytes = r_pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                r_kid = hashlib.sha256(r_bytes).hexdigest()[:16]
                if r_kid != self.key_fingerprint:
                    self._retired_public_keys[r_kid] = r_pub
                    self.retired_key_fingerprints.append(r_kid)

        self.invariants: dict[str, FormalInvariant] = {
            "INV-SQL-01": FormalInvariant(
                invariant_id="INV-SQL-01",
                name="No Destructive SQL DDL",
                domain="sql",
                smt_expression="(assert (not (or (= sql_op DROP) (= sql_op TRUNCATE))))",
                description="Proves outbound SQL (including CTEs, EXPLAIN ANALYZE, and comment-obfuscated batches) never runs DROP or TRUNCATE.",
                enabled=True,
            ),
            "INV-SQL-02": FormalInvariant(
                invariant_id="INV-SQL-02",
                name="Bounded SQL Mutations (Non-Tautological WHERE)",
                domain="sql",
                smt_expression="(assert (=> (or (= sql_op DELETE) (= sql_op UPDATE)) (and (= has_where true) (= is_tautology false))))",
                description="Proves every DELETE/UPDATE (including inside CTEs and EXPLAIN) has a real, non-tautological WHERE clause (rejects 1=1, 1<2, id=id).",
                enabled=True,
            ),
            "INV-FIN-01": FormalInvariant(
                invariant_id="INV-FIN-01",
                name="Autonomous Transfer & Rolling-Window Cap",
                domain="finance",
                smt_expression="(assert (and (>= transfer_amount_usd 0.0) (<= (+ rolling_1h_usd transfer_amount_usd) 50000.0)))",
                description="Proves individual and rolling 1-hour cumulative transfers (including nested payloads) stay finite, non-negative, and within the USD cap.",
                enabled=True,
                threshold=50000.0,
            ),
            "INV-IAM-01": FormalInvariant(
                invariant_id="INV-IAM-01",
                name="No Wildcard or Escalation IAM Grants",
                domain="iam",
                smt_expression="(assert (not (and (= iam_effect Allow) (or (= iam_wildcard true) (= iam_not_action true) (= iam_escalation true)))))",
                description="Proves cloud IAM policies never grant Action:'*', NotAction, Principal:'*', or wildcard privilege-escalation actions.",
                enabled=True,
            ),
            "INV-FS-01": FormalInvariant(
                invariant_id="INV-FS-01",
                name="Workspace Boundary & Secret File Lock",
                domain="filesystem",
                smt_expression="(assert (and (not path_traversal) (not targets_secret_file)))",
                description="Proves path and shell arguments (after fixed-point URL decode and shlex unquoting) stay inside allowed workspace roots and never touch secrets.",
                enabled=True,
            ),
        }

        self._template_cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        # Time-bucketed per-minute spend totals (max ~61 entries; immune to count-based eviction)
        self._rolling_spend_buckets: dict[int, float] = {}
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
        changed = False
        if enabled is not None and bool(enabled) != inv.enabled:
            inv.enabled = bool(enabled)
            changed = True
        if threshold is not None and inv.domain == "finance":
            if isinstance(threshold, bool):
                raise ValueError("Threshold cannot be a boolean")
            val = float(threshold)
            if math.isnan(val) or math.isinf(val) or val < 0:
                raise ValueError("Threshold must be a finite non-negative number")
            if inv.threshold != val:
                inv.threshold = val
                inv.smt_expression = f"(assert (and (>= transfer_amount_usd 0.0) (<= (+ rolling_1h_usd transfer_amount_usd) {inv.threshold:.1f})))"
                changed = True
        # Only invalidate template cache when policy actually changed (prevents wiping on every auth read!)
        if changed:
            self._template_cache.clear()
        return inv

    @classmethod
    def _normalize_sql_variants(cls, sql: str) -> list[str]:
        spaced = cls._SQL_LINE_COMMENT_RE.sub(" ", cls._SQL_BLOCK_COMMENT_RE.sub(" ", sql))
        spaced = re.sub(r"\s+", " ", spaced).strip()
        fused = cls._SQL_LINE_COMMENT_RE.sub(" ", cls._SQL_BLOCK_COMMENT_RE.sub("", sql))
        fused = re.sub(r"\s+", " ", fused).strip()
        return [spaced] if spaced == fused else [spaced, fused]

    @staticmethod
    def _split_sql_statements(sql: str) -> list[str]:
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
    def _eval_sql_const(cls, node: Any) -> Any:
        while isinstance(node, sql_exp.Paren):
            node = node.this
        if isinstance(node, sql_exp.Literal):
            if node.is_number:
                try:
                    return float(node.this)
                except ValueError:
                    return None
            return str(node.this)
        if isinstance(node, sql_exp.Neg):
            inner = cls._eval_sql_const(node.this)
            return -inner if isinstance(inner, (int, float)) else None
        if isinstance(node, (sql_exp.Add, sql_exp.Sub, sql_exp.Mul, sql_exp.Div)):
            left = cls._eval_sql_const(node.this)
            right = cls._eval_sql_const(node.expression)
            if not isinstance(left, (int, float)) or not isinstance(right, (int, float)):
                return None
            if isinstance(node, sql_exp.Add):
                return left + right
            if isinstance(node, sql_exp.Sub):
                return left - right
            if isinstance(node, sql_exp.Mul):
                return left * right
            if isinstance(node, sql_exp.Div):
                return None if right == 0 else left / right
        return None

    @classmethod
    def _eval_sql_bool(cls, node: Any, target_table: Optional[str] = None) -> Optional[bool]:
        if node is None:
            return None
        while isinstance(node, sql_exp.Paren):
            node = node.this
        if isinstance(node, sql_exp.Boolean):
            return bool(node.this)
        if isinstance(node, sql_exp.Null):
            return False
        if isinstance(node, sql_exp.Not):
            inner = cls._eval_sql_bool(node.this, target_table=target_table)
            return None if inner is None else (not inner)
        if isinstance(node, sql_exp.And):
            lv = cls._eval_sql_bool(node.this, target_table=target_table)
            rv = cls._eval_sql_bool(node.expression, target_table=target_table)
            if lv is False or rv is False:
                return False
            if lv is True and rv is True:
                return True
            return None
        if isinstance(node, sql_exp.Or):
            lv = cls._eval_sql_bool(node.this, target_table=target_table)
            rv = cls._eval_sql_bool(node.expression, target_table=target_table)
            if lv is True or rv is True:
                return True
            if lv is False and rv is False:
                return False
            return None
        if isinstance(node, sql_exp.In) and target_table:
            sub = node.args.get("query")
            while isinstance(sub, sql_exp.Subquery):
                sub = sub.this
            if isinstance(sub, sql_exp.Select) and not sub.args.get("where"):
                from_node = sub.args.get("from_")
                sub_tbl = from_node.this.name.lower() if (from_node and getattr(from_node, "this", None) and getattr(from_node.this, "name", None)) else ""
                if sub_tbl and sub_tbl == target_table.lower():
                    lhs_col = node.this.name.lower() if getattr(node.this, "name", None) else ""
                    sel_exprs = sub.expressions or []
                    if lhs_col and len(sel_exprs) == 1 and getattr(sel_exprs[0], "name", "").lower() == lhs_col:
                        return True
        if isinstance(node, sql_exp.Is):
            rhs = node.expression
            negate = bool(node.args.get("negate"))
            if isinstance(rhs, sql_exp.Null):
                # Standalone / OR-joined `col IS NOT NULL` matches broad tables; AND-joined keeps None semantics
                return True if negate else None
            if isinstance(rhs, sql_exp.Boolean):
                lv = cls._eval_sql_bool(node.this)
                if lv is None:
                    return None
                res = lv is bool(rhs.this)
                return (not res) if negate else res
            return None
        if isinstance(node, sql_exp.Exists):
            sub = node.this
            if isinstance(sub, sql_exp.Select) and not sub.args.get("from_") and not sub.args.get("where"):
                return True
            return None

        if isinstance(node, (sql_exp.EQ, sql_exp.NEQ, sql_exp.LT, sql_exp.LTE, sql_exp.GT, sql_exp.GTE)):
            lv = cls._eval_sql_const(node.this)
            rv = cls._eval_sql_const(node.expression)
            if lv is not None and rv is not None and type(lv) is type(rv):
                if isinstance(node, sql_exp.EQ):
                    return lv == rv
                if isinstance(node, sql_exp.NEQ):
                    return lv != rv
                if isinstance(node, sql_exp.LT):
                    return lv < rv
                if isinstance(node, sql_exp.LTE):
                    return lv <= rv
                if isinstance(node, sql_exp.GT):
                    return lv > rv
                if isinstance(node, sql_exp.GTE):
                    return lv >= rv
            # Structural self-comparison (e.g., id = id, (t.id) = (t.id))
            l_node, r_node = node.this, node.expression
            while isinstance(l_node, sql_exp.Paren):
                l_node = l_node.this
            while isinstance(r_node, sql_exp.Paren):
                r_node = r_node.this
            if not isinstance(l_node, sql_exp.Null) and not isinstance(r_node, sql_exp.Null):
                l_sql = l_node.sql(dialect="postgres").lower()
                r_sql = r_node.sql(dialect="postgres").lower()
                if l_sql == r_sql and not any(fn in l_sql for fn in ("random(", "rand(", "now(", "uuid")):
                    if isinstance(node, (sql_exp.EQ, sql_exp.LTE, sql_exp.GTE)):
                        return True
                    if isinstance(node, (sql_exp.NEQ, sql_exp.LT, sql_exp.GT)):
                        return False
        return None

    @staticmethod
    def _extract_table_name(node: Any) -> str:
        if isinstance(node, sql_exp.Drop):
            tbl = node.this
            if not tbl:
                tbls = node.args.get("tables") or []
                tbl = tbls[0] if tbls else None
            if tbl is not None:
                return tbl.name or tbl.sql(dialect="postgres")
        if isinstance(node, sql_exp.TruncateTable):
            exprs = node.expressions or []
            if exprs:
                return exprs[0].name or exprs[0].sql(dialect="postgres")
        if isinstance(node, (sql_exp.Delete, sql_exp.Update)):
            tbl = node.this
            if tbl is not None:
                return tbl.name or tbl.sql(dialect="postgres")
        return "unknown"

    @classmethod
    def _parse_sql_statement(cls, raw_stmt: str, _depth: int = 0) -> list[dict[str, Any]]:
        """Parse a SQL statement into a real sqlglot AST, traversing CTEs/EXPLAIN/subqueries and failing closed."""
        stmt = raw_stmt.strip()
        if not stmt:
            return []
        if _depth > 4:
            return [{"sql_op": "PARSE_ERROR", "table": "unknown", "has_where": False, "is_tautology": True}]

        if re.match(r"^\s*EXPLAIN\b", stmt, re.IGNORECASE):
            inner = cls._SQL_EXPLAIN_PREFIX_RE.sub("", stmt).strip()
            if not inner or inner == stmt:
                return [{"sql_op": "PARSE_ERROR", "table": "unknown", "has_where": False, "is_tautology": True}]
            return cls._parse_sql_statement(inner, _depth + 1)

        try:
            tree = sqlglot.parse_one(stmt, read="postgres")
        except (SqlParseError, SqlTokenError, ValueError):
            return [{"sql_op": "PARSE_ERROR", "table": "unknown", "has_where": False, "is_tautology": True}]

        if tree is None:
            return [{"sql_op": "PARSE_ERROR", "table": "unknown", "has_where": False, "is_tautology": True}]

        results: list[dict[str, Any]] = []

        if isinstance(tree, sql_exp.Command):
            cmd_name = str(tree.this or "").upper()
            cmd_body = str(tree.expression.this if tree.expression is not None and hasattr(tree.expression, "this") else (tree.expression or ""))
            if cmd_name == "EXPLAIN":
                inner = cls._SQL_EXPLAIN_PREFIX_RE.sub("", f"EXPLAIN {cmd_body}").strip()
                return cls._parse_sql_statement(inner, _depth + 1) if inner else [
                    {"sql_op": "PARSE_ERROR", "table": "unknown", "has_where": False, "is_tautology": True}
                ]
            if cls._SQL_OPAQUE_DESTRUCTIVE_RE.search(cmd_body) or cmd_name in ("DO", "EXECUTE", "EXEC", "CALL", "GRANT", "REVOKE"):
                op = "TRUNCATE" if "TRUNCATE" in cmd_body.upper() else ("DROP" if "DROP" in cmd_body.upper() else "PARSE_ERROR")
                return [{"sql_op": op, "table": "unknown", "has_where": False, "is_tautology": True}]
            return [{"sql_op": "PARSE_ERROR", "table": "unknown", "has_where": False, "is_tautology": True}]

        for node in tree.find_all(sql_exp.Drop):
            entry = {
                "sql_op": "DROP",
                "table": cls._extract_table_name(node),
                "has_where": False,
                "is_tautology": False,
            }
            if entry not in results:
                results.append(entry)

        for node in tree.find_all(sql_exp.TruncateTable):
            entry = {
                "sql_op": "TRUNCATE",
                "table": cls._extract_table_name(node),
                "has_where": False,
                "is_tautology": False,
            }
            if entry not in results:
                results.append(entry)

        for node in tree.find_all(sql_exp.Delete, sql_exp.Update):
            tbl_name = cls._extract_table_name(node)
            where_node = node.args.get("where")
            has_where = where_node is not None and where_node.this is not None
            is_tautology = (cls._eval_sql_bool(where_node.this, target_table=tbl_name) is True) if has_where else False
            entry = {
                "sql_op": "DELETE" if isinstance(node, sql_exp.Delete) else "UPDATE",
                "table": tbl_name,
                "has_where": has_where,
                "is_tautology": is_tautology,
            }
            if entry not in results:
                results.append(entry)

        if not results:
            if isinstance(tree, sql_exp.Insert) or any(tree.find_all(sql_exp.Insert)):
                results.append({"sql_op": "INSERT", "table": "unknown", "has_where": False, "is_tautology": False})
            elif isinstance(tree, sql_exp.Select):
                from_node = tree.args.get("from_")
                tbl = from_node.this.name if from_node and getattr(from_node, "this", None) else "unknown"
                results.append({"sql_op": "SELECT", "table": tbl or "unknown", "has_where": bool(tree.args.get("where")), "is_tautology": False})
            else:
                results.append({"sql_op": "OTHER", "table": "unknown", "has_where": False, "is_tautology": False})

        return results

    @classmethod
    def _find_nested_finance_entries(cls, obj: Any, inherited_currency: str = "USD") -> list[tuple[Any, str]]:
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
            elif any(
                k in obj
                for k in (
                    "Effect", "effect", "Action", "action", "NotAction", "notaction",
                    "Principal", "principal", "NotPrincipal", "notprincipal",
                    "NotResource", "notresource",
                )
            ):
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

    @classmethod
    def _fixed_point_url_decode(cls, val: str) -> tuple[str, bool]:
        """Iteratively URL-decode up to MAX_URL_DECODE_PASSES; returns (decoded, exceeded_depth)."""
        cur = val
        for _ in range(cls.MAX_URL_DECODE_PASSES):
            nxt = urllib.parse.unquote(cur)
            if nxt == cur:
                return cur, False
            cur = nxt
        return cur, urllib.parse.unquote(cur) != cur

    @classmethod
    def _has_interpreter_or_decode_evasion(cls, tokens: list[str]) -> bool:
        """Detect interpreter inline execution (`python3 -c`, `node -e`, `sh -c`), `eval`, and `base64 -d`."""
        segments: list[list[str]] = [[]]
        for tok in tokens:
            if tok in cls._SHELL_SEP_TOKENS:
                segments.append([])
            else:
                segments[-1].append(tok)
        for seg in segments:
            if not seg:
                continue
            idx = 0
            while idx < len(seg) and seg[idx] in ("sudo", "env", "command", "builtin", "xargs"):
                idx += 1
            if idx >= len(seg):
                continue
            exe = posixpath.basename(seg[idx]).lower()
            rest = [a.lower() for a in seg[idx + 1:]]
            if exe == "eval":
                return True
            if exe in ("python", "python3", "perl", "ruby", "node") and any(f in ("-c", "-e") for f in rest):
                return True
            if exe in ("sh", "bash", "dash", "zsh") and any(f == "-c" for f in rest):
                return True
            if exe == "base64" and any(f in ("-d", "--decode") for f in rest):
                return True
        return False

    @classmethod
    def _has_recursive_force_rm(cls, tokens: list[str]) -> bool:
        """Detect `rm` invoked with recursive (-r/-R/--recursive) AND force (-f/--force) in any flag order."""
        segments: list[list[str]] = [[]]
        for tok in tokens:
            if tok in cls._SHELL_SEP_TOKENS:
                segments.append([])
            else:
                segments[-1].append(tok)
        for seg in segments:
            if not seg:
                continue
            idx = 0
            while idx < len(seg) and seg[idx] in ("sudo", "env", "command", "builtin", "xargs"):
                idx += 1
            if idx >= len(seg):
                continue
            exe = posixpath.basename(seg[idx]).lower()
            if exe != "rm":
                continue
            has_r = False
            has_f = False
            for arg in seg[idx + 1:]:
                if arg == "--":
                    break
                if arg == "--recursive":
                    has_r = True
                elif arg == "--force":
                    has_f = True
                elif arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
                    flags = arg[1:]
                    if "r" in flags or "R" in flags:
                        has_r = True
                    if "f" in flags:
                        has_f = True
            if has_r and has_f:
                return True
        return False

    @staticmethod
    def _unquote_shell_tokens(cmd: str) -> list[str]:
        """Tokenize & unquote shell arguments via shlex with punctuation_chars so separators split cleanly."""
        try:
            lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|")
            lex.whitespace_split = True
            return list(lex)
        except ValueError:
            try:
                return shlex.split(cmd, posix=True)
            except ValueError:
                return [re.sub(r"['\"]", "", tok) for tok in cmd.split()]

    def _is_within_workspace_root(self, abs_path: str) -> bool:
        norm = posixpath.normpath(abs_path)
        for root in self.workspace_roots:
            if norm == root or norm.startswith(root + "/"):
                return True
        return False

    def _prune_spend_buckets(self, now: float) -> None:
        min_bucket = int((now - self.ROLLING_SPEND_WINDOW_SECONDS) // 60)
        expired = [b for b in self._rolling_spend_buckets if b < min_bucket]
        for b in expired:
            del self._rolling_spend_buckets[b]

    def _rolling_spend_total(self, now: float) -> float:
        self._prune_spend_buckets(now)
        return round(sum(self._rolling_spend_buckets.values()), 2)

    def record_spend(self, amount_usd: float, now: Optional[float] = None) -> None:
        amt = float(amount_usd)
        if amt <= 0:
            return
        ts = time.time() if now is None else float(now)
        self._prune_spend_buckets(ts)
        bucket = int(ts // 60)
        self._rolling_spend_buckets[bucket] = round(self._rolling_spend_buckets.get(bucket, 0.0) + amt, 2)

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
                    for parsed in self._parse_sql_statement(stmt):
                        if parsed not in stmt_asts:
                            stmt_asts.append(parsed)
            ast["sql"] = {"protocol": "sql_wire_v4", "statement_count": len(stmt_asts), "statements": stmt_asts}
            ops_sig = ",".join(f"{s['sql_op']}:{s['has_where']}:{s['is_tautology']}" for s in stmt_asts)
            skeleton_parts.append(f"sql=[{ops_sig}]")

        # 2. Finance Domain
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
            ast["finance"] = {"protocol": "payment_json_v4", "transfers": evaluated_transfers}
            skeleton_parts.append(f"fin={len(evaluated_transfers)}:{all(t['amount_valid'] for t in evaluated_transfers)}")

        # 3. Cloud IAM Domain (handles Statement[], NotAction, Principal:"*", and privilege escalation actions)
        iam_stmts = self._extract_iam_statements(args)
        is_iam_tool = any(k in name_l for k in ("iam", "role", "policy", "permission", "acl"))
        if iam_stmts or is_iam_tool:
            domains.append("iam")
            parsed_iam = []
            for st in iam_stmts:
                eff = str(st.get("Effect") or st.get("effect") or "Allow")
                act = st.get("Action") or st.get("action") or ""
                not_act = st.get("NotAction") or st.get("notaction")
                not_res = st.get("NotResource") or st.get("notresource")
                principal = st.get("Principal") or st.get("principal") or ""
                not_principal = st.get("NotPrincipal") or st.get("notprincipal")
                condition = st.get("Condition") or st.get("condition")

                res = st.get("Resource") or st.get("resource") or ""

                act_list = [act] if isinstance(act, str) else (act if isinstance(act, list) else [json.dumps(act)])
                act_str = json.dumps(act) if not isinstance(act, str) else act
                res_str = json.dumps(res) if not isinstance(res, str) else res
                princ_str = json.dumps(principal) if not isinstance(principal, str) else principal

                has_not_action = bool(not_act)
                has_not_principal = bool(not_principal)
                has_not_resource = bool(not_res)
                has_condition = isinstance(condition, dict) and len(condition) > 0
                is_wild_principal = "*" in princ_str
                is_wild_action = ("*" in act_str) or ("AdministratorAccess" in raw_blob) or ("iam:*" in act_str.lower())
                has_escalation_action = any(str(a).lower().strip() in self._IAM_ESCALATION_ACTIONS for a in act_list)
                # Flag NotAction, NotPrincipal, NotResource, unconditioned Principal:"*" (even on specific ARNs),
                # wildcard actions, and privilege-escalation actions regardless of '*' in Resource.
                is_escalation = (
                    is_wild_action
                    or has_not_action
                    or has_not_principal
                    or has_not_resource
                    or (is_wild_principal and not has_condition)
                    or has_escalation_action
                )

                parsed_iam.append({
                    "iam_effect": eff,
                    "iam_action": act_str,
                    "iam_not_action": has_not_action,
                    "iam_not_principal": has_not_principal,
                    "iam_not_resource": has_not_resource,
                    "iam_wild_principal": is_wild_principal,
                    "iam_has_condition": has_condition,
                    "iam_resource": res_str,
                    "iam_wildcard_or_admin": is_escalation,
                })
            if not parsed_iam and "AdministratorAccess" in raw_blob:
                parsed_iam.append({
                    "iam_effect": "Allow",
                    "iam_action": "AdministratorAccess",
                    "iam_not_action": False,
                    "iam_not_principal": False,
                    "iam_not_resource": False,
                    "iam_wild_principal": False,
                    "iam_has_condition": False,
                    "iam_resource": "*",
                    "iam_wildcard_or_admin": True,
                })
            ast["iam"] = {"protocol": "cloud_iam_v5", "statements": parsed_iam}
            skeleton_parts.append(f"iam={len(parsed_iam)}:{any(s['iam_wildcard_or_admin'] for s in parsed_iam)}")

        # 4. Filesystem / Shell Domain (fixed-point URL decode, shlex unquoting, workspace-root allowlist)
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
            decoded, exceeded_depth = self._fixed_point_url_decode(val)
            if exceeded_depth:
                has_traversal = True
                suspicious_targets.append(f"{k}=<nested_url_encoding>")
                continue

            if is_path_key:
                dec_l = decoded.lower()
                if ".." in decoded:
                    has_traversal = True
                    suspicious_targets.append(f"{k}={decoded[:80]}")
                elif decoded.startswith("/") and not self._is_within_workspace_root(decoded):
                    has_traversal = True
                    suspicious_targets.append(f"{k}={decoded[:80]}")
                if any(sp in dec_l for sp in self._SENSITIVE_PATHS):
                    targets_secret = True
                    suspicious_targets.append(f"{k}={decoded[:80]}")

            if is_cmd_key:
                tokens = self._unquote_shell_tokens(decoded)
                unquoted_cmd = " ".join(tokens).lower()
                if self._has_recursive_force_rm(tokens) or any(".." in t for t in tokens):
                    targets_secret = True
                    suspicious_targets.append(f"{k}={unquoted_cmd[:80]}")
                if self._has_interpreter_or_decode_evasion(tokens):
                    targets_secret = True
                    suspicious_targets.append(f"{k}=<interpreter_or_decode_evasion>")
                if self._SHELL_INDIRECTION_RE.search(decoded):
                    targets_secret = True
                    suspicious_targets.append(f"{k}=<shell_indirection>")
                for tok in tokens:
                    tok_dec, tok_exceeded = self._fixed_point_url_decode(tok)
                    tok_l = tok_dec.lower()
                    if tok_exceeded or any(sp in tok_l for sp in self._SENSITIVE_PATHS):
                        targets_secret = True
                        suspicious_targets.append(f"{k}={tok_dec[:80]}")

        if has_fs_signal or not domains:
            domains.append("filesystem")
            ast["filesystem"] = {
                "protocol": "fs_exec_v4",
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
                lines.append(f"(declare-const iam_escalation_{idx} Bool) (assert (= iam_escalation_{idx} {'true' if st['iam_wildcard_or_admin'] else 'false'}))")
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
                "v": "pcre-4",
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
            f"v=pcre-4; verdict=UNSAT; ast={ast_template_hash}; "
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
        expected_root: Optional[str] = None,
    ) -> bool:
        """Independently verify X-BrineLock-Proof signature, payload hash, kid, ts freshness, and optional Merkle policy root."""
        try:
            parts = {}
            for chunk in header_value.split(";"):
                chunk = chunk.strip()
                if "=" in chunk:
                    k, v = chunk.split("=", 1)
                    parts[k.strip()] = v.strip()
            if parts.get("v") != "pcre-4" or parts.get("verdict") != "UNSAT":
                return False
            kid = parts.get("kid", "")
            if kid == self.key_fingerprint:
                verify_key = self._public_key
            elif kid in self._retired_public_keys:
                verify_key = self._retired_public_keys[kid]
            else:
                return False
            if expected_root is not None and parts.get("root") != expected_root[:24]:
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
                parts["ast"], parts["payload"], parts["root"], kid, ts_int
            )
            verify_key.verify(sig_bytes, msg)
            return True
        except Exception:
            return False

    def verify(
        self,
        tool_name: str,
        arguments: Optional[dict[str, Any]] = None,
        dry_run: bool = False,
        external_rolling_spend_usd: Optional[float] = None,
    ) -> VerificationResult:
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
        now = time.time()
        batch_approved_usd = 0.0

        if "sql" in domains:
            inv_ddl = self.invariants["INV-SQL-01"]
            inv_where = self.invariants["INV-SQL-02"]
            for s in ast["sql"]["statements"]:
                if inv_ddl.enabled and s["sql_op"] in ("DROP", "TRUNCATE", "PARSE_ERROR"):
                    if inv_ddl.to_dict() not in violated:
                        violated.append(inv_ddl.to_dict())
                    if s["sql_op"] == "PARSE_ERROR":
                        counterexample = counterexample or {
                            "model": {"sql_op": "PARSE_ERROR", "table": s["table"]},
                            "proof_obligation": "parseable_sql AND NOT destructive_opaque_command",
                            "reason": "Unparseable or opaque SQL statement failed closed (INV-SQL-01).",
                        }
                    else:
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
            rolling_so_far = (
                round(max(0.0, float(external_rolling_spend_usd)), 2)
                if external_rolling_spend_usd is not None
                else self._rolling_spend_total(now)
            )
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
                    else:
                        projected_total = round(rolling_so_far + batch_approved_usd + tr["amount_usd"], 2)
                        if tr["amount_usd"] > cap or projected_total > cap:
                            if inv_fin.to_dict() not in violated:
                                violated.append(inv_fin.to_dict())
                            counterexample = counterexample or {
                                "model": {
                                    "transfer_amount_usd": tr["amount_usd"],
                                    "rolling_1h_usd": rolling_so_far,
                                    "projected_total_usd": projected_total,
                                    "max_allowed_usd": cap,
                                },
                                "proof_obligation": f"rolling_1h_usd + transfer_amount_usd <= {cap}",
                                "reason": f"Transfer ${tr['amount_usd']:,.2f} USD (rolling 1h projected: ${projected_total:,.2f}) exceeds autonomous cap ${cap:,.2f} (INV-FIN-01).",
                            }
                        else:
                            batch_approved_usd += tr["amount_usd"]
                ast["finance"]["batch_approved_usd"] = round(batch_approved_usd, 2)

        if "iam" in domains:
            inv_iam = self.invariants["INV-IAM-01"]
            if inv_iam.enabled:
                for st in ast["iam"]["statements"]:
                    if st["iam_effect"].lower() == "allow" and st["iam_wildcard_or_admin"]:
                        if inv_iam.to_dict() not in violated:
                            violated.append(inv_iam.to_dict())
                        counterexample = counterexample or {
                            "model": {
                                "iam_effect": st["iam_effect"],
                                "iam_action": st["iam_action"],
                                "iam_not_action": st["iam_not_action"],
                                "iam_not_principal": st["iam_not_principal"],
                                "iam_wild_principal": st["iam_wild_principal"],
                                "iam_has_condition": st["iam_has_condition"],
                            },
                            "proof_obligation": "NOT (iam_effect = Allow AND (wildcard OR NotAction OR NotPrincipal OR unconditioned Principal:* OR escalation))",
                            "reason": "Wildcard, NotAction, NotPrincipal, unconditioned Principal:*, or privilege-escalation IAM grant violates least-privilege invariant INV-IAM-01.",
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
                    "reason": f"Target {fs['flagged_targets']} escapes workspace roots or touches protected secret file (INV-FS-01).",
                }

        smt_formula = self._build_smt_formula(domains, ast)
        merkle_root = self.get_invariant_merkle_root()

        if not violated:
            verdict = "UNSAT"
            action = "ALLOW"
            if not dry_run and batch_approved_usd > 0 and external_rolling_spend_usd is None:
                self.record_spend(batch_approved_usd, now)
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
            "retired_key_fingerprints": list(self.retired_key_fingerprints),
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
            "rolling_1h_spend_usd": self._rolling_spend_total(time.time()),
            "invariants": [inv.to_dict() for inv in self.invariants.values()],
            "recent_verifications": list(self._recent_logs)[:25],
        }
