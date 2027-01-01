"""
Agent-Sentinel: Capability Token Standard (O-Caps with Cryptographic Attenuation)

Implements Macaroon-inspired attenuated capability tokens using HMAC-SHA256 chains.
Sub-agents can independently attenuate (restrict) tokens by appending caveats and
chaining the cryptographic signature without contacting the root authority.
Privileges can only be diminished, never elevated.
"""

from __future__ import annotations
import hmac
import hashlib
import time
import uuid
import re
import os
import json
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

from brinelock.core.exceptions import (
    CapabilitySecurityError,
    InvalidCapabilityTokenError,
    ExpiredCapabilityTokenError,
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    MaxDelegationDepthExceededError,
)


@dataclass(frozen=True)
class Caveat:
    """
    Structured caveat representing a deterministic constraint on tool parameters.
    Format:
      - Global: "ctype:param_name:constraint_value" (applies to any tool taking param_name)
      - Tool-scoped: "tool_name:ctype:param_name:constraint_value" (specifically bound to tool_name)
    """
    raw: str

    @classmethod
    def path_prefix(cls, param_name: str, allowed_prefix: str, tool: str = "*") -> Caveat:
        clean_prefix = os.path.normpath(allowed_prefix)
        return cls(f"{tool}:path_prefix:{param_name}:{clean_prefix}")

    @classmethod
    def param_eq(cls, param_name: str, value: Any, tool: str = "*") -> Caveat:
        return cls(f"{tool}:param_eq:{param_name}:{json.dumps(value, sort_keys=True)}")

    @classmethod
    def param_in(cls, param_name: str, allowed_values: list[Any], tool: str = "*") -> Caveat:
        return cls(f"{tool}:param_in:{param_name}:{json.dumps(allowed_values, sort_keys=True)}")

    @classmethod
    def param_regex(cls, param_name: str, pattern: str, tool: str = "*") -> Caveat:
        return cls(f"{tool}:param_regex:{param_name}:{pattern}")

    @classmethod
    def forbidden_param(cls, param_name: str, tool: str = "*") -> Caveat:
        return cls(f"{tool}:forbidden_param:{param_name}:present")

    @classmethod
    def max_invocations(cls, limit: int, tool: str = "*") -> Caveat:
        return cls(f"{tool}:max_invocations:count:{limit}")

    def evaluate(self, tool_name: str, args: dict[str, Any], invocation_count: int = 1) -> tuple[bool, str]:
        """
        Deterministically evaluates whether the tool call complies with this caveat.
        Returns (is_valid, failure_reason).
        """
        parts = self.raw.split(":")
        if len(parts) >= 4:
            target_tool, ctype, param_name = parts[0], parts[1], parts[2]
            constraint = ":".join(parts[3:])
        elif len(parts) == 3:
            target_tool = "*"
            ctype, param_name, constraint = parts[0], parts[1], parts[2]
        else:
            return False, f"Malformed caveat string: '{self.raw}'"

        # If caveat is scoped to a specific tool and doesn't match current tool, skip
        if target_tool != "*" and target_tool != tool_name:
            return True, ""

        if ctype == "max_invocations":
            try:
                max_allowed = int(constraint)
                if invocation_count > max_allowed:
                    return False, f"Invocation limit exceeded ({invocation_count} > {max_allowed})"
                return True, ""
            except ValueError:
                return False, f"Invalid max_invocations value: '{constraint}'"

        # Check parameter presence
        if param_name not in args:
            if ctype == "forbidden_param":
                return True, ""
            # If caveat is global (*), it only applies to tools that receive this parameter
            if target_tool == "*":
                return True, ""
            # If caveat was explicitly bound to this tool, the parameter is strictly required
            return False, f"Required parameter '{param_name}' missing from arguments for tool '{tool_name}'"

        arg_val = args[param_name]

        if ctype == "path_prefix":
            if not isinstance(arg_val, str):
                return False, f"Parameter '{param_name}' must be a string path"
            if "\x00" in arg_val:
                return False, f"Null byte detected in path parameter '{param_name}'"
            from urllib.parse import unquote
            decoded = arg_val
            for _ in range(5):
                nxt = unquote(decoded)
                if nxt == decoded:
                    break
                decoded = nxt
            target_real = os.path.realpath(os.path.abspath(decoded))
            prefix_real = os.path.realpath(os.path.abspath(constraint))
            try:
                if os.path.commonpath([target_real, prefix_real]) != prefix_real:
                    return False, f"Path '{target_real}' is outside permitted prefix '{prefix_real}'"
            except ValueError:
                return False, f"Path '{target_real}' is on a different drive/root than '{prefix_real}'"
            return True, ""

        elif ctype == "param_eq":
            try:
                expected = json.loads(constraint)
                if isinstance(arg_val, bool) != isinstance(expected, bool) or arg_val != expected:
                    return False, f"Parameter '{param_name}' value '{arg_val}' does not equal expected '{expected}'"
                return True, ""
            except json.JSONDecodeError:
                if str(arg_val) != constraint:
                    return False, f"Parameter '{param_name}' mismatch"
                return True, ""

        elif ctype == "param_in":
            try:
                allowed_list = json.loads(constraint)
                if not isinstance(allowed_list, list):
                    return False, f"Malformed param_in caveat: '{constraint}'"
                matched = any(
                    isinstance(arg_val, bool) == isinstance(item, bool) and arg_val == item
                    for item in allowed_list
                )
                if not matched:
                    return False, f"Parameter '{param_name}' with value '{arg_val}' not in permitted set {allowed_list}"
                return True, ""
            except json.JSONDecodeError:
                return False, f"Malformed param_in caveat: '{constraint}'"

        elif ctype == "param_regex":
            if not isinstance(arg_val, str):
                arg_val = str(arg_val)
            if len(arg_val) > 8192:
                return False, f"Parameter '{param_name}' exceeds maximum regex evaluation length (8192 chars)"
            if not re.search(constraint, arg_val):
                return False, f"Parameter '{param_name}' does not match regex pattern '{constraint}'"
            return True, ""

        elif ctype == "forbidden_param":
            return False, f"Forbidden parameter '{param_name}' was provided"

        return False, f"Unknown caveat type '{ctype}'"


@dataclass
class CapabilityToken:
    """
    Object Capability Token supporting cryptographic Macaroon-style attenuation.
    """
    token_id: str
    issuer: str
    subject: str
    issued_at: float
    expires_at: float
    allowed_tools: list[str]
    caveats: list[str] = field(default_factory=list)
    delegation_depth: int = 0
    max_delegation_depth: int = 3
    signature: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CapabilityToken:
        return cls(**data)

    def is_expired(self, current_time: Optional[float] = None) -> bool:
        now = current_time if current_time is not None else time.time()
        return now > self.expires_at

    def attenuate(
        self,
        new_allowed_tools: Optional[list[str]] = None,
        new_caveats: Optional[list[Caveat | str]] = None,
        new_expires_at: Optional[float] = None,
    ) -> CapabilityToken:
        """
        Cryptographic attenuation: Derives a new, strictly less privileged token.
        Can only narrow allowed tools, add caveats, or shorten TTL.
        """
        if self.delegation_depth >= self.max_delegation_depth:
            raise MaxDelegationDepthExceededError(
                f"Cannot attenuate: maximum delegation depth of {self.max_delegation_depth} reached"
            )

        derived_tools = list(self.allowed_tools)
        if new_allowed_tools is not None:
            for tool in new_allowed_tools:
                if tool not in self.allowed_tools:
                    raise CapabilitySecurityError(
                        f"Privilege escalation denied: Tool '{tool}' is not in parent token permissions"
                    )
            derived_tools = [t for t in self.allowed_tools if t in new_allowed_tools]

        derived_expires_at = self.expires_at
        if new_expires_at is not None:
            if new_expires_at > self.expires_at:
                raise CapabilitySecurityError(
                    f"TTL extension denied: requested expires_at ({new_expires_at}) exceeds parent ({self.expires_at})"
                )
            derived_expires_at = new_expires_at

        added_caveat_strings: list[str] = []
        if new_caveats:
            for c in new_caveats:
                c_str = c.raw if isinstance(c, Caveat) else str(c)
                added_caveat_strings.append(c_str)

        all_caveats = list(self.caveats) + added_caveat_strings

        attenuation_payload = json.dumps({
            "added_caveats": added_caveat_strings,
            "allowed_tools": derived_tools,
            "expires_at": derived_expires_at,
            "depth": self.delegation_depth + 1,
        }, sort_keys=True).encode("utf-8")

        new_signature = hmac.new(
            key=bytes.fromhex(self.signature),
            msg=attenuation_payload,
            digestmod=hashlib.sha256,
        ).hexdigest()

        return CapabilityToken(
            token_id=str(uuid.uuid4()),
            issuer=self.issuer,
            subject=f"{self.subject}->subagent-{self.delegation_depth + 1}",
            issued_at=time.time(),
            expires_at=derived_expires_at,
            allowed_tools=derived_tools,
            caveats=all_caveats,
            delegation_depth=self.delegation_depth + 1,
            max_delegation_depth=self.max_delegation_depth,
            signature=new_signature,
        )


class CapabilityAuthority:
    """
    Root Capability Authority.
    Mints root tokens and verifies root and attenuated tokens using root_secret.
    """

    def __init__(self, root_secret: Optional[bytes] = None):
        if root_secret is None:
            self._root_secret = os.urandom(32)
        else:
            self._root_secret = root_secret
        self._consumed_hitl_jtis: dict[str, float] = {}

    def mint_root_token(
        self,
        subject: str,
        allowed_tools: list[str],
        ttl_seconds: float = 3600.0,
        caveats: Optional[list[Caveat | str]] = None,
        max_delegation_depth: int = 3,
        issuer: str = "agent-sentinel-kernel",
    ) -> CapabilityToken:
        token_id = str(uuid.uuid4())
        now = time.time()
        expires_at = now + ttl_seconds

        caveat_strings: list[str] = []
        if caveats:
            for c in caveats:
                c_str = c.raw if isinstance(c, Caveat) else str(c)
                caveat_strings.append(c_str)

        base_payload = json.dumps({
            "token_id": token_id,
            "issuer": issuer,
            "subject": subject,
            "issued_at": now,
            "expires_at": expires_at,
            "allowed_tools": sorted(allowed_tools),
            "caveats": caveat_strings,
            "delegation_depth": 0,
            "max_delegation_depth": max_delegation_depth,
        }, sort_keys=True).encode("utf-8")

        root_signature = hmac.new(
            key=self._root_secret,
            msg=base_payload,
            digestmod=hashlib.sha256,
        ).hexdigest()

        return CapabilityToken(
            token_id=token_id,
            issuer=issuer,
            subject=subject,
            issued_at=now,
            expires_at=expires_at,
            allowed_tools=sorted(allowed_tools),
            caveats=caveat_strings,
            delegation_depth=0,
            max_delegation_depth=max_delegation_depth,
            signature=root_signature,
        )

    def verify_token(
        self,
        token: CapabilityToken,
        tool_name: str,
        arguments: dict[str, Any],
        current_time: Optional[float] = None,
        invocation_count: int = 1,
    ) -> bool:
        if token.is_expired(current_time):
            raise ExpiredCapabilityTokenError(
                f"Token '{token.token_id}' expired at {token.expires_at} (current: {current_time or time.time()})"
            )

        if token.delegation_depth > token.max_delegation_depth:
            raise MaxDelegationDepthExceededError(
                f"Delegation depth {token.delegation_depth} exceeds max {token.max_delegation_depth}"
            )

        if tool_name not in token.allowed_tools:
            raise UnauthorizedToolError(tool_name, token.allowed_tools)

        if token.delegation_depth == 0:
            expected_payload = json.dumps({
                "token_id": token.token_id,
                "issuer": token.issuer,
                "subject": token.subject,
                "issued_at": token.issued_at,
                "expires_at": token.expires_at,
                "allowed_tools": sorted(token.allowed_tools),
                "caveats": token.caveats,
                "delegation_depth": 0,
                "max_delegation_depth": token.max_delegation_depth,
            }, sort_keys=True).encode("utf-8")

            expected_sig = hmac.new(
                key=self._root_secret,
                msg=expected_payload,
                digestmod=hashlib.sha256,
            ).hexdigest()

            if not hmac.compare_digest(expected_sig, token.signature):
                raise InvalidCapabilityTokenError(f"Forged or corrupt capability token '{token.token_id}'")

        for caveat_str in token.caveats:
            caveat = Caveat(caveat_str)
            valid, reason = caveat.evaluate(tool_name, arguments, invocation_count)
            if not valid:
                raise CapabilityCaveatViolationError(caveat_str, reason)

        return True

    def mint_hitl_approval(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        operator_id: str = "human-operator",
        ttl_seconds: float = 300.0,
    ) -> str:
        now = time.time()
        payload = json.dumps({
            "type": "HITL_APPROVAL_CLASS_C",
            "jti": str(uuid.uuid4()),
            "tool_name": tool_name,
            "args_hash": hashlib.sha256(json.dumps(arguments, sort_keys=True).encode()).hexdigest(),
            "operator_id": operator_id,
            "issued_at": now,
            "expires_at": now + ttl_seconds,
        }, sort_keys=True)

        sig = hmac.new(
            key=self._root_secret,
            msg=payload.encode("utf-8"),
            digestmod=hashlib.sha256,
        ).hexdigest()

        return f"{payload}|SIG|{sig}"

    @staticmethod
    def extract_hitl_claims(approval_token: str) -> Optional[dict[str, Any]]:
        try:
            parts = approval_token.split("|SIG|")
            if len(parts) != 2:
                return None
            return json.loads(parts[0])
        except Exception:
            return None

    def verify_hitl_approval(
        self,
        approval_token: str,
        tool_name: str,
        arguments: dict[str, Any],
        consume: bool = True,
    ) -> bool:
        try:
            parts = approval_token.split("|SIG|")
            if len(parts) != 2:
                return False
            payload_str, sig = parts[0], parts[1]

            expected_sig = hmac.new(
                key=self._root_secret,
                msg=payload_str.encode("utf-8"),
                digestmod=hashlib.sha256,
            ).hexdigest()

            if not hmac.compare_digest(expected_sig, sig):
                return False

            data = json.loads(payload_str)
            if data.get("type") != "HITL_APPROVAL_CLASS_C":
                return False
            if time.time() > data.get("expires_at", 0):
                return False
            if data.get("tool_name") != tool_name:
                return False

            args_hash = hashlib.sha256(json.dumps(arguments, sort_keys=True).encode()).hexdigest()
            if data.get("args_hash") != args_hash:
                return False

            jti = data.get("jti")
            if not isinstance(jti, str) or not jti.strip():
                return False
            if not hasattr(self, "_consumed_hitl_jtis") or not isinstance(self._consumed_hitl_jtis, dict):
                self._consumed_hitl_jtis = {}
            now = time.time()
            # Prune expired JTIs so memory stays bounded
            self._consumed_hitl_jtis = {k: exp for k, exp in self._consumed_hitl_jtis.items() if exp > now}
            if jti in self._consumed_hitl_jtis:
                return False
            if consume:
                self._consumed_hitl_jtis[jti] = float(data["expires_at"])

            return True
        except Exception:
            return False
