"""
Agent-Sentinel: Asymmetric Capability Tokens (Ed25519 & Datalog-Style Attenuation)

Provides public-key verifiable capability tokens using Ed25519 signatures,
relational policy predicate evaluation, and third-party discharge authorizations.
Allows distributed worker nodes to verify agent capabilities without access to the root secret.
"""

from __future__ import annotations
import base64
import json
import os
import re
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

from agent_sentinel.core.exceptions import (
    CapabilitySecurityError,
    InvalidCapabilityTokenError,
    ExpiredCapabilityTokenError,
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    MaxDelegationDepthExceededError,
)


@dataclass(frozen=True)
class DatalogFact:
    predicate: str
    arguments: tuple[str, ...]

    def __str__(self) -> str:
        args_str = ", ".join(self.arguments)
        return f"{self.predicate}({args_str})"


@dataclass
class AsymmetricDelegationBlock:
    """
    An immutable attenuation block chained to an asymmetric capability token.
    Signed by the delegator using their key.
    """
    block_index: int
    added_caveats: list[str]
    allowed_tools: list[str]
    expires_at: float
    parent_signature: str
    signature: str


@dataclass
class AsymmetricCapabilityToken:
    """
    Public-key verifiable capability token.
    Verified using the Authority's Ed25519 Public Key.
    """
    token_id: str
    issuer: str
    subject: str
    issued_at: float
    expires_at: float
    allowed_tools: list[str]
    caveats: list[str] = field(default_factory=list)
    delegation_depth: int = 0
    max_delegation_depth: int = 5
    authority_public_key_b64: str = ""
    root_signature: str = ""
    delegation_blocks: list[dict[str, Any]] = field(default_factory=list)
    discharges: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AsymmetricCapabilityToken:
        return cls(**data)

    def is_expired(self, current_time: Optional[float] = None) -> bool:
        now = current_time if current_time is not None else time.time()
        return now > self.expires_at

    def canonical_root_bytes(self) -> bytes:
        data = {
            "token_id": self.token_id,
            "issuer": self.issuer,
            "subject": self.subject,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "allowed_tools": sorted(self.allowed_tools),
            "caveats": self.caveats,
            "max_delegation_depth": self.max_delegation_depth,
        }
        return json.dumps(data, sort_keys=True).encode("utf-8")

    def attenuate(
        self,
        new_allowed_tools: Optional[list[str]] = None,
        new_caveats: Optional[list[str]] = None,
        new_expires_at: Optional[float] = None,
        signing_key: Optional[ed25519.Ed25519PrivateKey] = None,
    ) -> AsymmetricCapabilityToken:
        """
        Derives an attenuated sub-token with strictly reduced privileges.
        """
        if self.delegation_depth >= self.max_delegation_depth:
            raise MaxDelegationDepthExceededError(
                f"Cannot attenuate: maximum delegation depth of {self.max_delegation_depth} reached"
            )

        # Monotonic tool restriction
        derived_tools = list(self.allowed_tools)
        if new_allowed_tools is not None:
            for t in new_allowed_tools:
                if t not in self.allowed_tools:
                    raise CapabilitySecurityError(
                        f"Privilege escalation denied: Tool '{t}' not in parent permissions"
                    )
            derived_tools = [t for t in self.allowed_tools if t in new_allowed_tools]

        # Monotonic TTL shortening
        derived_expires_at = self.expires_at
        if new_expires_at is not None:
            if new_expires_at > self.expires_at:
                raise CapabilitySecurityError(
                    f"TTL extension denied: requested {new_expires_at} exceeds parent {self.expires_at}"
                )
            derived_expires_at = new_expires_at

        added_caveats = list(new_caveats) if new_caveats else []
        all_caveats = list(self.caveats) + added_caveats

        # Block signature
        delegator_key = signing_key or ed25519.Ed25519PrivateKey.generate()
        block_data = json.dumps({
            "block_index": self.delegation_depth + 1,
            "added_caveats": added_caveats,
            "allowed_tools": derived_tools,
            "expires_at": derived_expires_at,
            "parent_sig": self.root_signature if not self.delegation_blocks else self.delegation_blocks[-1]["signature"],
        }, sort_keys=True).encode("utf-8")

        block_sig = base64.b64encode(delegator_key.sign(block_data)).decode("utf-8")

        new_block = {
            "block_index": self.delegation_depth + 1,
            "added_caveats": added_caveats,
            "allowed_tools": derived_tools,
            "expires_at": derived_expires_at,
            "signature": block_sig,
        }

        blocks = list(self.delegation_blocks) + [new_block]

        return AsymmetricCapabilityToken(
            token_id=str(uuid.uuid4()),
            issuer=self.issuer,
            subject=f"{self.subject}->subagent-{self.delegation_depth + 1}",
            issued_at=time.time(),
            expires_at=derived_expires_at,
            allowed_tools=derived_tools,
            caveats=all_caveats,
            delegation_depth=self.delegation_depth + 1,
            max_delegation_depth=self.max_delegation_depth,
            authority_public_key_b64=self.authority_public_key_b64,
            root_signature=self.root_signature,
            delegation_blocks=blocks,
            discharges=list(self.discharges),
        )

    def attach_discharge(self, discharge_token: dict[str, Any]):
        """Attaches a third-party discharge token satisfying a discharge_required caveat."""
        self.discharges.append(discharge_token)


class AsymmetricCapabilityAuthority:
    """
    Ed25519 Asymmetric Capability Authority.
    Possesses the private key to mint root tokens; distributes the public key for zero-secret verification.
    """

    def __init__(self, private_key: Optional[ed25519.Ed25519PrivateKey] = None):
        self._private_key = private_key or ed25519.Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self._public_key_b64 = base64.b64encode(
            self._public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("utf-8")

    @property
    def public_key_b64(self) -> str:
        return self._public_key_b64

    def mint_root_token(
        self,
        subject: str,
        allowed_tools: list[str],
        ttl_seconds: float = 3600.0,
        caveats: Optional[list[str]] = None,
        max_delegation_depth: int = 5,
        issuer: str = "agent-sentinel-asymmetric-kernel",
    ) -> AsymmetricCapabilityToken:
        token_id = str(uuid.uuid4())
        now = time.time()
        expires_at = now + ttl_seconds
        caveats_list = list(caveats) if caveats else []

        token = AsymmetricCapabilityToken(
            token_id=token_id,
            issuer=issuer,
            subject=subject,
            issued_at=now,
            expires_at=expires_at,
            allowed_tools=sorted(allowed_tools),
            caveats=caveats_list,
            delegation_depth=0,
            max_delegation_depth=max_delegation_depth,
            authority_public_key_b64=self._public_key_b64,
        )

        canonical_bytes = token.canonical_root_bytes()
        sig = base64.b64encode(self._private_key.sign(canonical_bytes)).decode("utf-8")
        token.root_signature = sig
        return token

    def verify_token(
        self,
        token: AsymmetricCapabilityToken,
        tool_name: str,
        arguments: dict[str, Any],
        current_time: Optional[float] = None,
        authority_public_key_b64: Optional[str] = None,
    ) -> bool:
        """
        Verifies token using Ed25519 public key. No private key or root secret is required.
        """
        # 1. TTL Check
        if token.is_expired(current_time):
            raise ExpiredCapabilityTokenError(
                f"Asymmetric token '{token.token_id}' expired at {token.expires_at}"
            )

        # 2. Delegation Depth Check
        if token.delegation_depth > token.max_delegation_depth:
            raise MaxDelegationDepthExceededError(
                f"Delegation depth {token.delegation_depth} exceeds max {token.max_delegation_depth}"
            )

        # 3. Tool Scope Check
        if tool_name not in token.allowed_tools:
            raise UnauthorizedToolError(tool_name, token.allowed_tools)

        # 4. Verify Root Ed25519 Signature
        pubkey_b64 = authority_public_key_b64 or token.authority_public_key_b64
        try:
            pub_bytes = base64.b64decode(pubkey_b64)
            pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            sig_bytes = base64.b64decode(token.root_signature)
            pub_key.verify(sig_bytes, token.canonical_root_bytes())
        except (InvalidSignature, ValueError) as e:
            raise InvalidCapabilityTokenError(f"Ed25519 signature verification failed: {str(e)}")

        # 5. Evaluate Caveats & Datalog Predicates
        self._evaluate_caveats(token, tool_name, arguments)
        return True

    def _evaluate_caveats(
        self,
        token: AsymmetricCapabilityToken,
        tool_name: str,
        arguments: dict[str, Any],
    ):
        for caveat in token.caveats:
            # Handle third-party discharge caveat
            if caveat.startswith("discharge_required:"):
                required_issuer = caveat.split(":", 1)[1]
                # Check attached discharges
                satisfied = any(
                    d.get("issuer") == required_issuer and not d.get("expired", False)
                    for d in token.discharges
                )
                if not satisfied:
                    raise CapabilityCaveatViolationError(
                        caveat,
                        f"Third-party authorization discharge from '{required_issuer}' is missing or expired"
                    )
                continue

            # Parse tool-scoped or global caveats
            parts = caveat.split(":")
            if len(parts) >= 4:
                target_tool, ctype, param_name = parts[0], parts[1], parts[2]
                constraint = ":".join(parts[3:])
            elif len(parts) == 3:
                target_tool = "*"
                ctype, param_name, constraint = parts[0], parts[1], parts[2]
            else:
                continue

            if target_tool != "*" and target_tool != tool_name:
                continue

            if param_name not in arguments:
                if target_tool == "*":
                    continue
                raise CapabilityCaveatViolationError(
                    caveat, f"Required parameter '{param_name}' missing for tool '{tool_name}'"
                )

            val = arguments[param_name]

            if ctype == "path_prefix":
                norm_val = os.path.normpath(str(val))
                norm_prefix = os.path.normpath(constraint)
                if not (norm_val == norm_prefix or norm_val.startswith(norm_prefix + os.sep) or norm_val.startswith(norm_prefix)):
                    raise CapabilityCaveatViolationError(
                        caveat, f"Path '{norm_val}' violates permitted prefix '{norm_prefix}'"
                    )

            elif ctype == "param_in":
                try:
                    allowed = json.loads(constraint)
                    if val not in allowed:
                        raise CapabilityCaveatViolationError(
                            caveat, f"Parameter '{param_name}' ({val}) not in permitted set {allowed}"
                        )
                except json.JSONDecodeError:
                    pass

            elif ctype == "param_regex":
                if not re.search(constraint, str(val)):
                    raise CapabilityCaveatViolationError(
                        caveat, f"Parameter '{param_name}' does not match regex '{constraint}'"
                    )
