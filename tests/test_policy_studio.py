"""Tests for dynamic AI-assisted PolicyStudio profiles and tool discovery."""
import unittest
from brinelock.core.policy_studio import PolicyStudio, EnforcementMode


class TestPolicyStudio(unittest.TestCase):
    def setUp(self):
        self.studio = PolicyStudio()

    def test_default_user_and_org_profiles_exist_without_hardcoded_tools(self):
        profiles = self.studio.list_profiles()
        profile_ids = [p["profile_id"] for p in profiles]
        self.assertIn("personal_default", profile_ids)
        self.assertIn("org_default", profile_ids)
        self.assertEqual(len(self.studio.active_profile.rules), 0)

    def test_ai_auto_discovery_on_unseen_tools(self):
        r_read = self.studio.evaluate_tool("fetch_customer_orders", arguments={"limit": 10})
        self.assertEqual(r_read.mode, EnforcementMode.AUTO_PERMIT)
        self.assertEqual(r_read.discovered_by, "auto")

        r_deploy = self.studio.evaluate_tool("deploy_production", arguments={"service": "api"})
        self.assertEqual(r_deploy.mode, EnforcementMode.REQUIRE_APPROVAL)

        r_block = self.studio.evaluate_tool("bypass_audit_log", arguments={})
        self.assertEqual(r_block.mode, EnforcementMode.STRICTLY_BLOCKED)

        # All 3 should now be recorded in the active profile's toolset
        self.assertIn("fetch_customer_orders", self.studio.active_profile.rules)
        self.assertIn("deploy_production", self.studio.active_profile.rules)
        self.assertIn("bypass_audit_log", self.studio.active_profile.rules)

    def test_custom_rule_crud(self):
        self.studio.switch_profile("org_default")
        rule = self.studio.update_rule(
            tool_name="custom_query_tool",
            mode=EnforcementMode.AUTO_PERMIT,
            category="Analytics",
            description="Permitted analytics query",
        )
        self.assertEqual(rule.mode, EnforcementMode.AUTO_PERMIT)
        self.assertEqual(self.studio.evaluate_tool("custom_query_tool").mode, EnforcementMode.AUTO_PERMIT)

        self.studio.delete_rule("custom_query_tool")
        self.assertNotIn("custom_query_tool", self.studio.active_profile.rules)

    def test_agent_manifest_generation(self):
        self.studio.switch_profile("org_default")
        self.studio.evaluate_tool("read_orders")
        self.studio.evaluate_tool("refund_payment", arguments={"amount": 50})
        manifest = self.studio.generate_agent_manifest(gateway_url="https://api.brinelock.dev")
        self.assertEqual(manifest["profile_id"], "org_default")
        self.assertEqual(manifest["gateway_url"], "https://api.brinelock.dev")
        self.assertIn("read_orders", manifest["allowed_tools"])
        self.assertIn("refund_payment", manifest["restricted_tools"])
        self.assertIn("BRINELOCK AGENT AUTHORITY CONTRACT", manifest["manifest_prompt_block"])


if __name__ == "__main__":
    unittest.main()
