"""
Agent-Sentinel: API Shadow Sandbox (HTTP / SaaS Dry-Run Preview)

Provides inspection and dry-run preview for external API and webhook mutations.
Sanitizes sensitive headers/tokens and produces structured payload diffs.
"""

from __future__ import annotations
import json
import re
from dataclasses import dataclass, asdict
from typing import Any, Optional


SENSITIVE_KEY_PATTERNS = [
    r"(?i)authorization",
    r"(?i)api[_-]?key",
    r"(?i)token",
    r"(?i)secret",
    r"(?i)password",
    r"(?i)card[_-]?num",
]


@dataclass
class ApiDiff:
    endpoint: str
    method: str
    headers: dict[str, str]
    payload: Any
    simulated_response: dict[str, Any]
    is_idempotent: bool
    sanitized_preview: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ApiShadow:
    """
    Simulates external API and webhook tool calls without making live network requests.
    """

    def __init__(self, mock_handlers: Optional[dict[str, Any]] = None):
        self.mock_handlers = mock_handlers or {}

    def _sanitize(self, data: Any) -> Any:
        if isinstance(data, dict):
            sanitized = {}
            for k, v in data.items():
                if any(re.search(pat, k) for pat in SENSITIVE_KEY_PATTERNS):
                    sanitized[k] = "****** [REDACTED BY SENTINEL]"
                else:
                    sanitized[k] = self._sanitize(v)
            return sanitized
        elif isinstance(data, list):
            return [self._sanitize(item) for item in data]
        return data

    def preview_request(
        self,
        endpoint: str,
        method: str = "POST",
        headers: Optional[dict[str, str]] = None,
        payload: Optional[dict[str, Any]] = None,
        mock_response: Optional[dict[str, Any]] = None,
    ) -> ApiDiff:
        method_upper = method.upper()
        clean_headers = self._sanitize(headers or {})
        clean_payload = self._sanitize(payload or {})

        is_idempotent = method_upper in ("GET", "HEAD", "PUT", "DELETE", "OPTIONS")

        preview_text = json.dumps({
            "target": f"{method_upper} {endpoint}",
            "headers": clean_headers,
            "body": clean_payload,
        }, indent=2)

        default_mock = mock_response or {
            "status": "simulated_success",
            "code": 200,
            "note": "Agent-Sentinel virtual dry-run mock response",
        }

        return ApiDiff(
            endpoint=endpoint,
            method=method_upper,
            headers=clean_headers,
            payload=clean_payload,
            simulated_response=default_mock,
            is_idempotent=is_idempotent,
            sanitized_preview=preview_text,
        )
