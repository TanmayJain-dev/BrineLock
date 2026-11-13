"""Tests for Mobile OTP verification and Telegram/WhatsApp notification integration."""
import os
import tempfile
import unittest
from unittest.mock import patch

from brinelock.notifications import OTPManager, MobileNotifier, NotificationProviderNotConfiguredError
from brinelock.web.auth import AuthStore


class TestMobileNotifications(unittest.TestCase):
    def test_otp_lifecycle_and_rate_limits(self):
        mgr = OTPManager(ttl_seconds=300.0, max_attempts=3, resend_cooldown=30.0)
        with self.assertRaises(ValueError):
            mgr.create_otp(1, "9876543210")  # Missing + country code

        phone, code = mgr.create_otp(1, "+91 98765-43210")
        self.assertEqual(phone, "+919876543210")
        self.assertEqual(len(code), 6)

        # Cooldown blocks immediate resend
        with self.assertRaises(ValueError):
            mgr.create_otp(1, "+919876543210")

        # Wrong code fails and decrements attempts
        with self.assertRaises(ValueError):
            mgr.verify_otp(1, "+919876543210", "000000" if code != "000000" else "111111")

        # Valid code succeeds
        verified_phone = mgr.verify_otp(1, "+919876543210", code)
        self.assertEqual(verified_phone, "+919876543210")

    def test_notifier_requires_credentials(self):
        notifier = MobileNotifier()
        with patch.dict(os.environ, {}, clear=True):
            status = notifier.provider_status()
            self.assertFalse(status["telegram"])
            self.assertFalse(status["whatsapp"])
            with self.assertRaises(NotificationProviderNotConfiguredError):
                notifier.send_telegram_message("12345", "hello")
            with self.assertRaises(NotificationProviderNotConfiguredError):
                notifier.send_whatsapp_message("+919876543210", "hello")

    def test_auth_store_profile_and_phone_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "test_auth.db")
            store = AuthStore(db_path=db_path)
            user = store.register_or_login_oauth("alice@acme.org", provider="google", display_name="Alice")
            updated = store.update_user_profile(
                user.id,
                organization_name="Acme Corp",
                telegram_chat_id="99887766",
                preferred_channel="telegram",
            )
            self.assertEqual(updated.organization_name, "Acme Corp")
            self.assertEqual(updated.telegram_chat_id, "99887766")
            self.assertEqual(updated.preferred_channel, "telegram")

            verified = store.mark_phone_verified(user.id, "+919876543210")
            self.assertTrue(verified.phone_verified)
            self.assertEqual(verified.phone_number, "+919876543210")



    def test_telegram_link_token_and_inline_payload(self):
        notifier = MobileNotifier()
        tok = notifier.generate_telegram_link_token(user_id=42)
        self.assertEqual(notifier.consume_telegram_link_token(tok), 42)
        # One-time use
        self.assertIsNone(notifier.consume_telegram_link_token(tok))

if __name__ == "__main__":
    unittest.main()
