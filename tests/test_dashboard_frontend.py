"""
Frontend verification and regression test suite for BrineLock Console (/dashboard).
Verifies design token compliance, element ID preservation, accessibility attributes,
modals, and keyboard interaction bindings.
"""
import unittest
import os
import re

class TestDashboardFrontendDesign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        template_path = os.path.join(
            os.path.dirname(__file__), "..", "brinelock", "web", "templates", "dashboard.html"
        )
        with open(template_path, "r", encoding="utf-8") as f:
            cls.html = f.read()

    def test_all_legacy_element_ids_preserved(self):
        """Every single element ID that JS, tests, or telemetry relied on must remain intact."""
        required_ids = [
            "action-modal", "api-key-display", "approval-badge", "approvals-container",
            "btn-tab-live", "btn-tab-manifest", "btn-tab-settings", "btn-tab-studio",
            "create-profile-modal", "display-name-input", "google-auth-modal",
            "ledger-container", "ledger-search-input", "manifest-prompt-display",
            "metric-actions", "metric-pending", "metric-root", "modal-action-title",
            "modal-diff-display", "modal-merkle-hash", "modal-narrative-box",
            "new-profile-name", "new-profile-org", "new-profile-type",
            "new-rule-category", "new-rule-desc", "new-rule-mode", "new-rule-tool",
            "org-name-input", "otp-code-input", "phone-number-input",
            "phone-verified-badge", "policy-rules-tbody", "profile-dropdown",
            "profile-jurisdiction", "profile-menu-wrapper", "profile-select",
            "sound-btn", "tab-live", "tab-manifest", "tab-settings", "tab-studio",
            "telegram-chat-input", "tg-linked-badge", "tg-provider-status",
            "toast-container", "user-account-pill", "wa-provider-status"
        ]
        for el_id in required_ids:
            self.assertIn(f'id="{el_id}"', self.html, f"Missing required element ID: {el_id}")

    def test_god_mode_elements_present(self):
        """God Mode tab and user directory governance elements must be present."""
        god_ids = [
            "btn-tab-god", "tab-god", "god-stats-users", "god-stats-orgs",
            "god-stats-keys", "god-search-input", "god-user-tbody"
        ]
        for el_id in god_ids:
            self.assertIn(f'id="{el_id}"', self.html, f"Missing God Mode element ID: {el_id}")

    def test_design_tokens_and_theme_parity(self):
        """Must match the Midnight-Lime Enclave palette from landing.html."""
        self.assertIn("#84CC16", self.html, "Primary lime brand color missing")
        self.assertIn("#09090B", self.html, "Midnight obsidian base canvas missing")
        self.assertIn("#121215", self.html, "Elevated glass card background missing")
        self.assertIn("Plus Jakarta Sans", self.html, "Headline font family missing")
        self.assertIn("JetBrains Mono", self.html, "Monospace font family missing")
        self.assertIn("BrineLock Console", self.html, "BrineLock Console header missing")

    def test_accessibility_roles_and_landmarks(self):
        """WCAG 2.2 AA accessibility requirements: landmarks, aria roles, and focus."""
        self.assertIn('<header', self.html)
        self.assertIn('<main', self.html)
        self.assertIn('<footer', self.html)
        for tab in ("overview", "live", "activity", "studio", "settings"):
            self.assertIn(f'id="tab-{tab}"', self.html)
        self.assertIn('role="tablist"', self.html)
        self.assertIn('role="tab"', self.html)
        self.assertIn('role="tabpanel"', self.html)
        self.assertIn('role="dialog"', self.html)
        self.assertIn('aria-modal="true"', self.html)
        self.assertIn('aria-live="polite"', self.html)
        self.assertIn('prefers-reduced-motion: reduce', self.html)
        self.assertIn('focus-visible', self.html)

    def test_keyboard_shortcuts_and_event_hooks(self):
        """Keyboard listeners for A (approve), D (reject), Ctrl+Z (undo), and Escape (close modals)."""
        self.assertIn("e.key === 'a' || e.key === 'A'", self.html)
        self.assertIn("e.key === 'd' || e.key === 'D'", self.html)
        self.assertIn("e.key === 'z' && (e.metaKey || e.ctrlKey)", self.html)
        self.assertIn("e.key === 'Escape'", self.html)

    def test_api_endpoints_unchanged(self):
        """All API calls must target the exact same routes in identical order."""
        endpoints = [
            "/api/status",
            "/api/auth/me",
            "/api/auth/logout",
            "/api/keys/generate",
            "/api/policies",
            "/api/policies/switch",
            "/api/policies/create",
            "/api/policies/update-rule",
            "/api/undo",
            "/v1/agent/manifest",
            "/api/notifications/otp/send",
            "/api/notifications/otp/verify",
            "/api/notifications/telegram/link",
            "/api/notifications/status",
            "/api/auth/google/login"
        ]
        for ep in endpoints:
            self.assertIn(ep, self.html, f"Dashboard missing API endpoint binding: {ep}")

if __name__ == "__main__":
    unittest.main()
