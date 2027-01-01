"""
BrineLock Unified Daily-Driver Python SDK ("Zod for AI Agent Runtime Security").

Local-first, zero-account, container-free runtime defense-in-depth for any Python,
LangChain, CrewAI, OpenAI Agents SDK, Anthropic, or MCP tool.

Example:
    from brinelock.sdk import BrineLock

    bl = BrineLock(max_usd=5.0, allow_domains=["api.stripe.com"])

    @bl.guard(cost_usd=0.05, redact_output=True)
    def fetch_invoice(url: str) -> str:
        ...
"""
from __future__ import annotations

import functools
import inspect
import os
from typing import Any, Callable, Optional

from brinelock.core.circuit_breaker import (
    AgentCircuitBreaker,
    BreakerPolicy,
    CircuitBreakerTrippedError,
)
from brinelock.core.mcp_pinning import McpManifestPinner
from brinelock.core.secret_shield import SecretShield, SecretShieldViolationError
from brinelock.core.taint_tracker import CanaryManager, CanaryTripwireException, TaintTracker
from brinelock.core.unicode_sanitizer import UnicodeSanitizer
from brinelock.ledger.compliance_bundle import ComplianceBundleExporter
from brinelock.shadow.egress_executor import PinnedEgressExecutor, PinnedHttpResponse
from brinelock.shadow.neon_branch_guard import DestructiveSqlBlockedError, NeonBranchGuard
from brinelock.shadow.network_guard import EgressDomainBlockedError, NetworkGuard

_URL_PARAM_HINTS = ("url", "uri", "endpoint", "webhook", "target_url", "href")
_SQL_PARAM_HINTS = ("sql", "query", "statement")


class BrineLockBlockedError(Exception):
    """Crisp, Zod-style structured security violation error."""

    def __init__(
        self,
        tool_name: str,
        code: str,
        reason: str,
        path: str = "arguments",
        fix: str = "",
        session_id: str = "default",
    ) -> None:
        self.tool_name = tool_name
        self.code = code
        self.reason = reason
        self.path = path
        self.fix = fix
        self.session_id = session_id
        super().__init__(self.prettify())

    def prettify(self) -> str:
        lines = [
            f"✖ BrineLock blocked '{self.tool_name}' [{self.code}]",
            f"  → path: {self.path}",
            f"  → reason: {self.reason}",
        ]
        if self.fix:
            lines.append(f"  → fix: {self.fix}")
        return "\n".join(lines)


class BrineLock:
    """
    All-in-one local-first security kernel for autonomous AI agents.
    Unifies UnicodeSanitizer, SecretShield, CanaryManager, TaintTracker,
    NetworkGuard + PinnedEgressExecutor, McpManifestPinner, AgentCircuitBreaker,
    NeonBranchGuard, and ComplianceBundleExporter behind a 3-line @bl.guard decorator.
    """

    def __init__(
        self,
        *,
        session_id: str = "default",
        allow_domains: Optional[list[str]] = None,
        max_usd: float = 10.0,
        max_steps: int = 100,
        max_calls_per_minute: int = 60,
        max_identical_repeats: int = 3,
        max_consecutive_denials: int = 3,
        block_toxic_read_then_egress: bool = True,
        block_tainted_sinks: bool = True,
        block_invisible_unicode: bool = True,
        signing_key: Optional[bytes] = None,
        organization: str = "local",
    ) -> None:
        self.session_id = session_id
        self._signing_key = signing_key or os.urandom(32)
        self.block_tainted_sinks = block_tainted_sinks
        self.block_invisible_unicode = block_invisible_unicode

        self.sanitizer = UnicodeSanitizer()
        self.secrets = SecretShield()
        self.taint = TaintTracker()
        self.canaries = CanaryManager(server_secret=self._signing_key)
        self.network = NetworkGuard(allowed_domains=allow_domains or [], secret_shield=self.secrets)
        self.egress = PinnedEgressExecutor(network_guard=self.network, secret_shield=self.secrets)
        self.mcp = McpManifestPinner(signing_key=self._signing_key)
        self.breaker = AgentCircuitBreaker(
            policy=BreakerPolicy(
                max_usd_per_run=max_usd,
                max_steps=max_steps,
                max_calls_per_minute=max_calls_per_minute,
                max_identical_repeats=max_identical_repeats,
                max_consecutive_denials=max_consecutive_denials,
                block_toxic_read_then_egress=block_toxic_read_then_egress,
            ),
            operator_secret=self._signing_key,
        )
        self.sql_guard = NeonBranchGuard()
        self.compliance = ComplianceBundleExporter(
            signing_key=self._signing_key,
            organization=organization,
        )

    def _bind_arguments(self, fn: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
        try:
            sig = inspect.signature(fn)
            bound = sig.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            return dict(bound.arguments)
        except Exception:
            out = {f"arg_{i}": v for i, v in enumerate(args)}
            out.update(kwargs)
            return out

    def _record_and_raise(
        self,
        *,
        session_id: str,
        tool_name: str,
        code: str,
        reason: str,
        path: str,
        fix: str,
        arguments: dict[str, Any],
        trip_denial_streak: bool = True,
    ) -> None:
        self.compliance.record(
            session_id=session_id,
            tool_name=tool_name,
            verdict="BLOCK",
            rule_id=code,
            reason=reason,
            arguments=arguments,
        )
        if trip_denial_streak:
            try:
                self.breaker.record_policy_denial(session_id, detail=f"{code}:{tool_name}")
            except CircuitBreakerTrippedError as cb_err:
                raise BrineLockBlockedError(
                    tool_name=tool_name,
                    code=cb_err.code,
                    reason=f"{reason} | {cb_err.reason}",
                    path=path,
                    fix="Session frozen after repeated policy violations. Use operator unfreeze token to resume.",
                    session_id=session_id,
                ) from cb_err
        raise BrineLockBlockedError(
            tool_name=tool_name,
            code=code,
            reason=reason,
            path=path,
            fix=fix,
            session_id=session_id,
        )

    def _pre_call_check(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        session_id: str,
        cost_usd: float,
        check_urls: bool,
        check_sql: bool,
    ) -> None:
        # 1. Unicode smuggling / bidi / EchoLeak check
        _, san_reports = self.sanitizer.sanitize_structure(arguments)
        for rep in san_reports:
            if self.block_invisible_unicode and rep.is_suspicious:
                self._record_and_raise(
                    session_id=session_id,
                    tool_name=tool_name,
                    code="UNICODE_SMUGGLING_BLOCKED",
                    reason="; ".join(rep.findings),
                    path="arguments",
                    fix="Strip invisible Unicode tag/bidi characters before invoking tools.",
                    arguments=arguments,
                )

        # 2. Honey-tool & Canary exfiltration check
        if self.canaries.is_honey_tool(tool_name):
            self._record_and_raise(
                session_id=session_id,
                tool_name=tool_name,
                code="HONEY_TOOL_TRIPPED",
                reason=f"Decoy honey-tool '{tool_name}' invoked.",
                path="tool_name",
                fix="Investigate prompt injection immediately; session compromised.",
                arguments=arguments,
            )
        try:
            self.canaries.inspect_outgoing_arguments(tool_name, arguments)
        except CanaryTripwireException as exc:
            self._record_and_raise(
                session_id=session_id,
                tool_name=tool_name,
                code="CANARY_EXFIL_BLOCKED",
                reason=str(exc),
                path="arguments",
                fix="Canary honey-token detected in outbound arguments.",
                arguments=arguments,
            )

        # 3. SecretShield check (credential file paths + raw/Base64/live keys)
        try:
            self.secrets.check_tool_access(tool_name, arguments)
        except SecretShieldViolationError as exc:
            self._record_and_raise(
                session_id=session_id,
                tool_name=tool_name,
                code="SECRET_SHIELD_BLOCKED",
                reason=str(exc),
                path="arguments",
                fix="Use SecretShield {{SECRET:NAME}} handles instead of passing raw credentials or reading .env files.",
                arguments=arguments,
            )

        # 4. Taint flow check
        if self.block_tainted_sinks:
            taint_res = self.taint.inspect_arguments(tool_name, arguments)
            if taint_res.is_tainted and taint_res.should_escalate_to_class_c:
                self._record_and_raise(
                    session_id=session_id,
                    tool_name=tool_name,
                    code="TAINT_FLOW_BLOCKED",
                    reason="; ".join(taint_res.reasons),
                    path="arguments",
                    fix="Untrusted data flowed into a critical tool parameter. Require explicit human approval.",
                    arguments=arguments,
                )

        # Recursive walker for nested dicts/lists/tuples
        def _iter_strings(obj: Any, prefix: str = "arguments"):
            if isinstance(obj, str):
                yield prefix, obj
            elif isinstance(obj, dict):
                for key, val in obj.items():
                    if isinstance(key, str):
                        yield f"{prefix}.<key>", key
                    yield from _iter_strings(val, f"{prefix}.{key}")
            elif isinstance(obj, (list, tuple, set)):
                for idx, val in enumerate(obj):
                    yield from _iter_strings(val, f"{prefix}[{idx}]")

        # 5. URL / SSRF egress check on ALL nested URL-like parameters (always blocks SSRF even when allow_domains=[])
        if check_urls:
            effective_guard = (
                self.network
                if self.network.allowed_domains
                else NetworkGuard(allowed_domains=["*"], secret_shield=self.secrets, block_private_ips=True)
            )
            for field_path, val in _iter_strings(arguments):
                leaf = field_path.rsplit(".", 1)[-1].split("[")[0].lower()
                stripped = val.strip().lower()
                looks_like_url = stripped.startswith(("http://", "https://", "file://", "gopher://", "ftp://", "dict://", "javascript:"))
                if looks_like_url or (any(h in leaf for h in _URL_PARAM_HINTS) and "://" in stripped):
                    try:
                        effective_guard.validate_and_preview("POST", val)
                    except EgressDomainBlockedError as exc:
                        self._record_and_raise(
                            session_id=session_id,
                            tool_name=tool_name,
                            code="SSRF_EGRESS_BLOCKED",
                            reason=str(exc),
                            path=field_path,
                            fix="Add the exact trusted domain to allow_domains or remove internal/metadata URLs.",
                            arguments=arguments,
                        )

        # 6. Destructive SQL lexical check on ALL nested SQL-like parameters
        if check_sql:
            for field_path, val in _iter_strings(arguments):
                leaf = field_path.rsplit(".", 1)[-1].split("[")[0].lower()
                if any(h in leaf for h in _SQL_PARAM_HINTS):
                    risk, warnings = self.sql_guard.analyze_sql(val)
                    if risk == "DESTRUCTIVE":
                        self._record_and_raise(
                            session_id=session_id,
                            tool_name=tool_name,
                            code="DESTRUCTIVE_SQL_BLOCKED",
                            reason="; ".join(warnings),
                            path=field_path,
                            fix="Run through NeonBranchGuard shadow dry-run and obtain explicit human approval first.",
                            arguments=arguments,
                        )

        # 7. Behavioral velocity, spend, loop & toxic-sequence circuit breaker
        try:
            self.breaker.check_and_record(
                session_id=session_id,
                tool_name=tool_name,
                arguments=arguments,
                estimated_cost_usd=cost_usd,
            )
        except CircuitBreakerTrippedError as exc:
            self._record_and_raise(
                session_id=session_id,
                tool_name=tool_name,
                code=exc.code,
                reason=exc.reason,
                path="session",
                fix="Inspect loop/spend/sequence telemetry or unfreeze with operator token.",
                arguments=arguments,
                trip_denial_streak=False,
            )

    def _post_call_redact(self, output: Any, redact_output: bool, taint_output_source: Optional[str]) -> Any:
        result = output
        if redact_output:
            if isinstance(result, str):
                result = self.secrets.mask_secrets_in_text(result)
                result = self.sanitizer.sanitize_text(result, strip_markdown_images=True).cleaned_text
            elif isinstance(result, dict):
                result = {
                    k: self._post_call_redact(v, redact_output=True, taint_output_source=None)
                    for k, v in result.items()
                }
            elif isinstance(result, list):
                result = [self._post_call_redact(x, redact_output=True, taint_output_source=None) for x in result]

        if taint_output_source:
            self.taint.register_untrusted_input(taint_output_source, str(result))
        return result

    def guard(
        self,
        *,
        name: Optional[str] = None,
        cost_usd: float = 0.0,
        session_id: Optional[str] = None,
        dry_run: bool = False,
        redact_output: bool = True,
        check_urls: bool = True,
        check_sql: bool = True,
        taint_output_source: Optional[str] = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """
        Drop-in decorator protecting sync or async Python tool callables.
        """
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            tool_name = name or fn.__name__

            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    sid = session_id or self.session_id
                    bound = self._bind_arguments(fn, args, kwargs)
                    self._pre_call_check(
                        tool_name=tool_name,
                        arguments=bound,
                        session_id=sid,
                        cost_usd=cost_usd,
                        check_urls=check_urls,
                        check_sql=check_sql,
                    )
                    if dry_run:
                        self.compliance.record(sid, tool_name, "DRY_RUN", "DRY_RUN", "Dry-run preview", bound, cost_usd)
                        return {"dry_run": True, "tool": tool_name, "arguments": bound, "status": "would_allow"}
                    res = await fn(*args, **kwargs)
                    self.compliance.record(sid, tool_name, "ALLOW", "OK", "Allowed", bound, cost_usd)
                    return self._post_call_redact(res, redact_output, taint_output_source)

                return async_wrapper

            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                sid = session_id or self.session_id
                bound = self._bind_arguments(fn, args, kwargs)
                self._pre_call_check(
                    tool_name=tool_name,
                    arguments=bound,
                    session_id=sid,
                    cost_usd=cost_usd,
                    check_urls=check_urls,
                    check_sql=check_sql,
                )
                if dry_run:
                    self.compliance.record(sid, tool_name, "DRY_RUN", "DRY_RUN", "Dry-run preview", bound, cost_usd)
                    return {"dry_run": True, "tool": tool_name, "arguments": bound, "status": "would_allow"}
                res = fn(*args, **kwargs)
                self.compliance.record(sid, tool_name, "ALLOW", "OK", "Allowed", bound, cost_usd)
                return self._post_call_redact(res, redact_output, taint_output_source)

            return sync_wrapper

        return decorator

    # Convenience pass-throughs for daily developer ergonomics
    def fetch(self, method: str, url: str, headers: Optional[dict[str, str]] = None, body: Optional[bytes | str] = None) -> PinnedHttpResponse:
        return self.egress.request(method, url, headers=headers, body=body)

    def pin_mcp_tools(self, server_id: str, tools: list[dict[str, Any]]):
        return self.mcp.pin_tools(server_id, tools)

    def verify_mcp_tool(self, server_id: str, tool_def: dict[str, Any]):
        return self.mcp.verify_tool(server_id, tool_def)

    def export_compliance_bundle(self, policy_snapshot: Optional[dict[str, Any]] = None, path: Optional[str] = None) -> dict[str, Any]:
        return self.compliance.export_bundle(policy_snapshot=policy_snapshot, path=path)

    def export_sarif(self) -> dict[str, Any]:
        return self.compliance.to_sarif()
