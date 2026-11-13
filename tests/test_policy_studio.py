"""Tests for customizable User & Organization PolicyStudio profiles and rules."""
import unittest
from brinelock.core.policy_studio import (
    PolicyStudio, EnforcementMode
)


class TestPolicyStudio(unittest.TestCase):
    def setUp(self):
        self.studio = PolicyStudio()

    def test_default_user_and_org_profiles_exist(self):
        profiles = self.studio.list_profiles()
        profile_ids = [p["profile_id"] for p in profiles]
        self.assertIn("personal_default", profile_ids)
        self.assertIn("org_default", profile_ids)

    def test_create_switch_and_delete_org_profile(self):
        created = self.studio.create_profile(
            profile_id="acme_security",
            name="Acme Security Team",
            profile_type="organization",
            organization_name="Acme Corp",
            clone_from="org_default",
        )
        self.assertEqual(created.profile_id, "acme_security")
        self.assertEqual(self.studio.active_profile_id, "acme_security")

        self.studio.switch_profile("personal_default")
        self.assertEqual(self.studio.active_profile_id, "personal_default")

        self.studio.delete_profile("acme_security")
        self.assertNotIn("acme_security", [p["profile_id"] for p in self.studio.list_profiles()])

    def test_custom_rule_crud(self):
        self.studio.switch_profile("org_default")
        rule = self.studio.update_rule(
            tool_name="deploy_production",
            mode=EnforcementMode.REQUIRE_APPROVAL,
            category="Deployment",
            description="Require mobile approval before deploying to production",
        )
        self.assertEqual(rule.mode, EnforcementMode.REQUIRE_APPROVAL)
        self.assertEqual(self.studio.evaluate_tool("deploy_production").mode, EnforcementMode.REQUIRE_APPROVAL)

        self.studio.delete_rule("deploy_production")
        # After deletion, falls back to default AUTO_PERMIT for unclassified non-destructive tool
        self.assertEqual(self.studio.evaluate_tool("deploy_production").mode, EnforcementMode.AUTO_PERMIT)

    def test_agent_manifest_generation(self):
        self.studio.switch_profile("org_default")
        manifest = self.studio.generate_agent_manifest()
        self.assertEqual(manifest["profile_id"], "org_default")
        self.assertIn("read_file", manifest["allowed_tools"])
        self.assertIn("send_external_refund", manifest["restricted_tools"])
        self.assertIn("drop_database_table", manifest["forbidden_tools"])
        self.assertIn("AGENT AUTHORITY CONTRACT", manifest["manifest_prompt_block"])


if __name__ == "__main__":
    unittest.main()
