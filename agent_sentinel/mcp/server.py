"""
Agent-Sentinel: Model Context Protocol (MCP) Security Gateway Server

Implements a standard MCP JSON-RPC 2.0 gateway server.
Wraps all downstream tool calls with Sentinel capability verification,
shadow-world dry-runs, and append-only ledgering for Claude Code, Cursor, and MCP clients.
"""

from __future__ import annotations
import json
import sys
from typing import Any, Optional

from agent_sentinel.gateway.gateway import SentinelGateway
from agent_sentinel.core.capabilities import CapabilityToken
from agent_sentinel.core.exceptions import (
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    HumanApprovalRequiredException,
)


class SentinelMcpServer:
    """
    Model Context Protocol (MCP) Proxy Server.
    """

    def __init__(self, gateway: SentinelGateway, active_token: Optional[CapabilityToken] = None):
        self.gateway = gateway
        self.active_token = active_token

    def set_active_token(self, token: CapabilityToken):
        self.active_token = token

    def handle_request(self, request_json: str) -> str:
        """
        Processes an incoming JSON-RPC 2.0 request string and returns the JSON-RPC response.
        """
        try:
            req = json.loads(request_json)
        except json.JSONDecodeError as e:
            return json.dumps({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {str(e)}"},
            })

        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params", {})

        if method == "tools/list":
            tools = []
            for name, meta in self.gateway.taxonomy._registry.items():
                tools.append({
                    "name": name,
                    "description": meta.description,
                    "action_class": meta.action_class.value,
                    "shadow_type": meta.shadow_type,
                    "requires_hitl": meta.requires_hitl,
                })
            return json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": tools},
            })

        elif method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments", {})
            hitl_token = params.get("hitl_approval_token")

            if not self.active_token:
                return json.dumps({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": "Security Error: No active capability token attached to MCP session",
                    },
                })

            try:
                result = self.gateway.execute(
                    token=self.active_token,
                    tool_name=tool_name,
                    arguments=arguments,
                    hitl_approval_token=hitl_token,
                )
                return json.dumps({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "status": "success",
                        "output": result.output,
                        "diff_summary": result.state_diff.diff_summary,
                        "ledger_entry_id": result.ledger_entry.entry_id if result.ledger_entry else None,
                    },
                })
            except UnauthorizedToolError as e:
                return json.dumps({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "error_type": "UnauthorizedToolError",
                        "content": [{"type": "text", "text": str(e)}],
                    },
                })
            except CapabilityCaveatViolationError as e:
                return json.dumps({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "error_type": "CapabilityCaveatViolationError",
                        "content": [{"type": "text", "text": str(e)}],
                    },
                })
            except HumanApprovalRequiredException as e:
                return json.dumps({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": True,
                        "error_type": "HumanApprovalRequiredException",
                        "requires_hitl": True,
                        "state_diff": e.state_diff,
                        "prompt": e.prompt,
                        "content": [{"type": "text", "text": e.prompt}],
                    },
                })
            except Exception as e:
                return json.dumps({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32603, "message": f"Execution error: {str(e)}"},
                })

        elif method == "sentinel/inspect_token":
            if not self.active_token:
                return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"token": None}})
            return json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"token": self.active_token.to_dict()},
            })

        return json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method '{method}' not found"},
        })
