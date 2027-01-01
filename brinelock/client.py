"""
BrineLock: Remote Client SDK & Cloud Gateway Connector

Enables autonomous agents running on any laptop or server to connect directly
to your deployed BrineLock Cloud Gateway over HTTPS:
    from brinelock import RemoteBrineLockClient, remote_guard
"""

from __future__ import annotations
import json
from contextlib import contextmanager
from typing import Any, Optional
import urllib.parse
import urllib.request
import urllib.error

from brinelock.core.exceptions import (
    SentinelError,
    HumanApprovalRequiredException,
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
)

BrineLockError = SentinelError


class RemoteBrineLockClient:
    """
    HTTP client for executing tools through a remote BrineLock gateway.
    """

    def __init__(self, api_key: str, base_url: str = "http://127.0.0.1:8000"):
        self.api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")

    def _request(self, endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.base_url}{endpoint}"
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise BrineLockError(f"Unsupported BrineLock gateway URL scheme: {url!r}")
        req_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=req_bytes,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
                "User-Agent": "BrineLock-Python-Client/1.5.0",
            },
            method="POST",
        )

        try:
            # URL scheme validated to http/https above.
            with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310
                resp_bytes = resp.read()
                return json.loads(resp_bytes.decode("utf-8"))
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8")
            try:
                err_json = json.loads(err_body)
                msg = err_json.get("detail", err_json.get("message", err_body))
            except Exception:
                msg = err_body
            raise BrineLockError(f"BrineLock Remote Gateway Error (HTTP {e.code}): {msg}")
        except urllib.error.URLError as e:
            raise BrineLockError(f"Could not connect to BrineLock Gateway at '{url}': {str(e.reason)}")

    def execute(
        self,
        tool_name: str,
        hitl_approval_token: Optional[str] = None,
        session_id: str = "default_session",
        **arguments: Any,
    ) -> dict[str, Any]:
        """
        Submits a tool call to the remote cloud gateway for execution.
        """
        payload = {
            "tool_name": tool_name,
            "arguments": arguments,
            "session_id": session_id,
            "hitl_approval_token": hitl_approval_token,
        }
        res = self._request("/v1/tools/execute", payload)

        status = res.get("status")
        if status == "success":
            return res
        elif status == "halted_for_approval":
            raise HumanApprovalRequiredException(
                tool_name=tool_name,
                action_class="R3_IRREVERSIBLE",
                state_diff=res.get("state_diff", {}),
                prompt=res.get("prompt", f"Tool '{tool_name}' halted for human approval in BrineLock Console."),
            )
        elif status == "security_blocked":
            err_type = res.get("error_type", "SecurityBlocked")
            msg = res.get("error_message", "Action blocked by BrineLock.")
            if "UnauthorizedTool" in err_type:
                raise UnauthorizedToolError(tool_name, [])
            elif "CaveatViolation" in err_type:
                raise CapabilityCaveatViolationError("[RemoteCaveat]", msg)
            raise BrineLockError(f"{err_type}: {msg}")

        return res

    def undo(self, steps: int = 1) -> dict[str, Any]:
        """
        Requests the remote gateway to roll back the user's latest committed action.
        """
        return self._request("/v1/actions/undo", {"steps": steps})


# Backwards compatibility alias
RemoteSentinelClient = RemoteBrineLockClient


class RemoteVibeSession:
    def __init__(self, client: RemoteBrineLockClient, session_id: str = "remote_session"):
        self.client = client
        self.session_id = session_id

    def run(self, tool_name: str, **arguments: Any) -> Any:
        res = self.client.execute(tool_name, session_id=self.session_id, **arguments)
        return res.get("output")

    def undo(self, steps: int = 1) -> Any:
        return self.client.undo(steps=steps)


@contextmanager
def remote_guard(api_key: str, base_url: str = "http://127.0.0.1:8000", session_id: str = "remote_guard"):
    """
    Context manager allowing any script or agent to execute through the remote deployed BrineLock URL.
    """
    client = RemoteBrineLockClient(api_key=api_key, base_url=base_url)
    session = RemoteVibeSession(client=client, session_id=session_id)
    try:
        yield session
    finally:
        pass
