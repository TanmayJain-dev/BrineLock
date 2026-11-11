"""Tests for PolicyStudio and dynamic policy governance."""
import unittest
from agent_sentinel.core.policy_studio import (
    PolicyStudio, ToolPolicyRule, PolicyProfile, EnforcementMode
)

class TestPolicyStudio(unittest.TestCase):
    def setUp(self):
        self.studio = PolicyStudio()

    def test_default_profiles_exist(self):
        profiles = self.studio.list_profiles()
        profile_ids = [p["profile_id"] for p in profiles]
        self.assertIn("vibe_coder_safe", profile_ids)
        self.assertIn("delhi_police_cyber_hq", profile_ids)
        self.assertIn("custom", profile_ids)

    def test_switch_profile(self):
        profile = self.studio.switch_profile("delhi_police_cyber")
        self.assertEqual(profile.profile_id, "delhi_police_cyber_hq")
        self.assertEqual(self.studio.active_profile_id, "delhi_police_cyber")

        # Test tool evaluation under delhi_police_cyber profile
        eval_perm = self.studio.evaluate_tool("verify_evidence_hash")
        self.assertEqual(eval_perm.mode, EnforcementMode.AUTO_PERMIT)

        eval_appr = self.studio.evaluate_tool("send_statutory_notice_sec94")
        self.assertEqual(eval_appr.mode, EnforcementMode.REQUIRE_APPROVAL)

        eval_block = self.studio.evaluate_tool("bypass_chain_of_custody")
        self.assertEqual(eval_block.mode, EnforcementMode.STRICTLY_BLOCKED)

    def test_update_rule(self):
        # Update verify_evidence_hash to REQUIRE_APPROVAL in custom profile
        self.studio.switch_profile("custom")
        rule = self.studio.update_rule(
            profile_id="custom",
            tool_name="verify_evidence_hash",
            mode=EnforcementMode.REQUIRE_APPROVAL,
            description="Require IO approval before hashing evidence"
        )
        self.assertEqual(rule.mode, EnforcementMode.REQUIRE_APPROVAL)
        eval_res = self.studio.evaluate_tool("verify_evidence_hash")
        self.assertEqual(eval_res.mode, EnforcementMode.REQUIRE_APPROVAL)

    def test_agent_manifest_generation(self):
        self.studio.switch_profile("delhi_police_cyber")
        manifest = self.studio.generate_agent_manifest()
        self.assertEqual(manifest["profile_id"], "delhi_police_cyber_hq")
        self.assertIn("verify_evidence_hash", manifest["allowed_tools"])
        self.assertIn("send_statutory_notice_sec94", manifest["restricted_tools"])
        self.assertIn("delete_evidence_log", manifest["forbidden_tools"])
        self.assertIn("manifest_prompt_block", manifest)
        self.assertIn("SENTINEL AGENT AUTHORITY CONTRACT", manifest["manifest_prompt_block"])
        self.assertIn("OPERATING DIRECTIVE", manifest["manifest_prompt_block"])

if __name__ == "__main__":
    unittest.main()
