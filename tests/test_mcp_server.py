"""
Unit Tests for Model Context Protocol (MCP) Gateway Server
"""

import unittest
import json
from agent_sentinel.gateway.gateway import SentinelGateway
from agent_sentinel.core.capabilities import CapabilityAuthority, Caveat
from agent_sentinel.core.taxonomy import ActionClass
from agent_sentinel.mcp.server import SentinelMcpServer


class TestSentinelMcpServer(unittest.TestCase):

    def setUp(self):
        self.authority = CapabilityAuthority()
        self.gateway = SentinelGateway(authority=self.authority)

        self.gateway.register_tool(
            name="echo_tool",
            executor=lambda msg: f"Echo: {msg}",
            action_class=ActionClass.CLASS_A_REVERSIBLE,
            description="Echos back message",
        )

        self.token = self.authority.mint_root_token(
            subject="mcp_client",
            allowed_tools=["echo_tool"],
        )

        self.server = SentinelMcpServer(gateway=self.gateway, active_token=self.token)

    def test_tools_list_method(self):
        req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        res_raw = self.server.handle_request(req)
        res = json.loads(res_raw)

        self.assertIn("result", res)
        tools = res["result"]["tools"]
        self.assertTrue(any(t["name"] == "echo_tool" for t in tools))

    def test_tools_call_success(self):
        req = json.dumps({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "echo_tool", "arguments": {"msg": "hello MCP"}},
        })
        res_raw = self.server.handle_request(req)
        res = json.loads(res_raw)

        self.assertEqual(res["result"]["status"], "success")
        self.assertEqual(res["result"]["output"], "Echo: hello MCP")

    def test_tools_call_unauthorized_tool_blocked(self):
        req = json.dumps({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "unauthorized_admin_tool", "arguments": {}},
        })
        res_raw = self.server.handle_request(req)
        res = json.loads(res_raw)

        self.assertTrue(res["result"]["isError"])
        self.assertEqual(res["result"]["error_type"], "UnauthorizedToolError")


if __name__ == "__main__":
    unittest.main()
