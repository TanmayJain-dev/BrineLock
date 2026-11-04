"""
Unit Tests for LangGraph StateGraph Middleware Node
"""

import unittest
from agent_sentinel.gateway.gateway import SentinelGateway
from agent_sentinel.core.capabilities import CapabilityAuthority, Caveat
from agent_sentinel.core.taxonomy import ActionClass
from agent_sentinel.adapters.langgraph import LangGraphSentinelNode


class TestLangGraphAdapter(unittest.TestCase):

    def setUp(self):
        self.authority = CapabilityAuthority()
        self.gateway = SentinelGateway(authority=self.authority)

        self.gateway.register_tool(
            name="query_notes",
            executor=lambda user: f"Notes for {user}",
            action_class=ActionClass.CLASS_A_REVERSIBLE,
        )

        self.gateway.register_tool(
            name="delete_account",
            executor=lambda user: f"Deleted {user}",
            action_class=ActionClass.CLASS_C_IRREVERSIBLE,
        )

        self.token = self.authority.mint_root_token(
            subject="langgraph_agent",
            allowed_tools=["query_notes", "delete_account"],
        )

        self.node = LangGraphSentinelNode(gateway=self.gateway)

    def test_safe_tool_execution_in_state_graph(self):
        state = {
            "capability_token": self.token,
            "proposed_tool_calls": [
                {"name": "query_notes", "arguments": {"user": "Alice"}},
            ],
        }

        new_state = self.node(state)
        self.assertFalse(new_state["hitl_interrupted"])
        self.assertEqual(len(new_state["tool_results"]), 1)
        self.assertEqual(new_state["tool_results"][0]["output"], "Notes for Alice")

    def test_class_c_tool_triggers_hitl_interrupt(self):
        state = {
            "capability_token": self.token,
            "proposed_tool_calls": [
                {"name": "delete_account", "arguments": {"user": "Bob"}},
            ],
        }

        new_state = self.node(state)
        self.assertTrue(new_state["hitl_interrupted"])
        self.assertIsNotNone(new_state["hitl_payload"])
        self.assertEqual(new_state["hitl_payload"]["tool_name"], "delete_account")

    def test_missing_token_blocks_gracefully(self):
        state = {
            "proposed_tool_calls": [{"name": "query_notes", "arguments": {}}],
        }
        new_state = self.node(state)
        self.assertIn("error", new_state)


if __name__ == "__main__":
    unittest.main()
