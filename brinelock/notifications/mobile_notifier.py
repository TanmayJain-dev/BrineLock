"""
BrineLock: Mobile Number OTP Verification & Telegram/WhatsApp Notifier (v1.6)

Supports:
1. E.164 phone number validation & cryptographically secure 6-digit OTP verification
2. Real-time approval alerts via Telegram Bot API and WhatsApp (Meta Cloud API / Twilio)
3. Zero external dependencies (uses Python stdlib urllib, hmac, hashlib, secrets)
"""

from __future__ import annotations
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Optional


E164_REGEX = re.compile(r"^\+[1-9]\d{7,14}$")


class NotificationProviderNotConfiguredError(RuntimeError):
    """Raised when Telegram/WhatsApp/SMS credentials are not set in environment."""


@dataclass
class OTPRecord:
    phone_number: str
    otp_hash: str
    salt: str
    expires_at: float
    created_at: float
    attempts: int = 0
    verified: bool = False


class OTPManager:
    """
    Manages 6-digit mobile OTP generation, hashing, rate-limiting, and verification.
    """

    def __init__(self, ttl_seconds: float = 300.0, max_attempts: int = 5, resend_cooldown: float = 30.0):
        self.ttl_seconds = ttl_seconds
        self.max_attempts = max_attempts
        self.resend_cooldown = resend_cooldown
        self._records: dict[int, OTPRecord] = {}  # user_id -> OTPRecord

    @staticmethod
    def validate_phone(phone_number: str) -> str:
        cleaned = re.sub(r"[\s\-\(\)]", "", phone_number.strip())
        if not E164_REGEX.match(cleaned):
            raise ValueError(
                "Invalid phone number format. Use international E.164 format (e.g., +919876543210)."
            )
        return cleaned

    @staticmethod
    def _hash_code(code: str, salt: str) -> str:
        return hashlib.sha256(f"{salt}:{code}".encode("utf-8")).hexdigest()

    def create_otp(self, user_id: int, phone_number: str) -> tuple[str, str]:
        """
        Generates a 6-digit OTP for the user's phone number.
        Returns (normalized_phone, plaintext_code) for immediate dispatch.
        """
        normalized = self.validate_phone(phone_number)
        now = time.time()
        existing = self._records.get(user_id)
        if existing and (now - existing.created_at) < self.resend_cooldown and not existing.verified:
            wait_s = int(self.resend_cooldown - (now - existing.created_at)) + 1
            raise ValueError(f"Please wait {wait_s}s before requesting another OTP.")

        code = f"{secrets.randbelow(1_000_000):06d}"
        salt = secrets.token_hex(8)
        self._records[user_id] = OTPRecord(
            phone_number=normalized,
            otp_hash=self._hash_code(code, salt),
            salt=salt,
            expires_at=now + self.ttl_seconds,
            created_at=now,
        )
        return normalized, code

    def verify_otp(self, user_id: int, phone_number: str, code: str) -> str:
        """
        Verifies a 6-digit OTP. Returns normalized phone number on success, else raises ValueError.
        """
        normalized = self.validate_phone(phone_number)
        rec = self._records.get(user_id)
        if not rec or rec.phone_number != normalized:
            raise ValueError("No pending OTP found for this phone number. Request a new OTP.")
        if time.time() > rec.expires_at:
            del self._records[user_id]
            raise ValueError("OTP has expired. Request a new OTP.")
        if rec.attempts >= self.max_attempts:
            del self._records[user_id]
            raise ValueError("Too many invalid OTP attempts. Request a new OTP.")

        rec.attempts += 1
        candidate_hash = self._hash_code(code.strip(), rec.salt)
        if not hmac.compare_digest(candidate_hash, rec.otp_hash):
            remaining = self.max_attempts - rec.attempts
            raise ValueError(f"Invalid OTP code. {remaining} attempt(s) remaining.")

        rec.verified = True
        return normalized


class MobileNotifier:
    """
    Sends OTPs and real-time BrineLock approval alerts via Telegram & WhatsApp.
    """

    @staticmethod
    def provider_status() -> dict[str, bool]:
        telegram_ok = bool(os.environ.get("TELEGRAM_BOT_TOKEN", "").strip())
        whatsapp_cloud_ok = bool(
            os.environ.get("WHATSAPP_ACCESS_TOKEN", "").strip()
            and os.environ.get("WHATSAPP_PHONE_NUMBER_ID", "").strip()
        )
        twilio_ok = bool(
            os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
            and os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
            and (os.environ.get("TWILIO_WHATSAPP_FROM", "").strip() or os.environ.get("TWILIO_SMS_FROM", "").strip())
        )
        return {
            "telegram": telegram_ok,
            "whatsapp": whatsapp_cloud_ok or twilio_ok,
            "whatsapp_cloud": whatsapp_cloud_ok,
            "twilio": twilio_ok,
        }

    def send_telegram_message(self, chat_id: str, text: str) -> dict[str, Any]:
        bot_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        if not bot_token:
            raise NotificationProviderNotConfiguredError(
                "Telegram integration is not configured. Set TELEGRAM_BOT_TOKEN environment variable."
            )
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        payload = json.dumps({
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "Markdown",
        }).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def send_whatsapp_message(self, to_phone: str, text: str) -> dict[str, Any]:
        # Option 1: Meta WhatsApp Cloud API
        wa_token = os.environ.get("WHATSAPP_ACCESS_TOKEN", "").strip()
        wa_phone_id = os.environ.get("WHATSAPP_PHONE_NUMBER_ID", "").strip()
        if wa_token and wa_phone_id:
            url = f"https://graph.facebook.com/v20.0/{wa_phone_id}/messages"
            payload = json.dumps({
                "messaging_product": "whatsapp",
                "to": to_phone.lstrip("+"),
                "type": "text",
                "text": {"body": text},
            }).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=payload,
                headers={
                    "Authorization": f"Bearer {wa_token}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))

        # Option 2: Twilio WhatsApp / SMS
        tw_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
        tw_token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
        tw_wa_from = os.environ.get("TWILIO_WHATSAPP_FROM", "").strip()
        tw_sms_from = os.environ.get("TWILIO_SMS_FROM", "").strip()
        if tw_sid and tw_token and (tw_wa_from or tw_sms_from):
            use_wa = bool(tw_wa_from)
            from_addr = f"whatsapp:{tw_wa_from}" if use_wa and not tw_wa_from.startswith("whatsapp:") else (tw_wa_from or tw_sms_from)
            to_addr = f"whatsapp:{to_phone}" if use_wa else to_phone
            url = f"https://api.twilio.com/2010-04-01/Accounts/{tw_sid}/Messages.json"
            data = urllib.parse.urlencode({"From": from_addr, "To": to_addr, "Body": text}).encode("utf-8")
            creds = base64.b64encode(f"{tw_sid}:{tw_token}".encode("utf-8")).decode("ascii")
            req = urllib.request.Request(
                url,
                data=data,
                headers={
                    "Authorization": f"Basic {creds}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))

        raise NotificationProviderNotConfiguredError(
            "WhatsApp/SMS provider is not configured. Set WHATSAPP_ACCESS_TOKEN + WHATSAPP_PHONE_NUMBER_ID or TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN + TWILIO_WHATSAPP_FROM."
        )

    def send_otp(self, phone_number: str, code: str, channel: str = "whatsapp", telegram_chat_id: Optional[str] = None) -> dict[str, Any]:
        msg = f"Your BrineLock verification code is: {code}. It expires in 5 minutes."
        if channel == "telegram":
            if not telegram_chat_id:
                raise ValueError("Provide your Telegram Chat ID to receive OTP via Telegram.")
            return self.send_telegram_message(telegram_chat_id, msg)
        return self.send_whatsapp_message(phone_number, msg)

    def send_approval_alert(
        self,
        request_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        preferred_channel: str,
        phone_number: Optional[str] = None,
        phone_verified: bool = False,
        telegram_chat_id: Optional[str] = None,
    ) -> dict[str, Any]:
        args_preview = json.dumps(arguments)[:300]
        text = (
            f"BrineLock Approval Required\n"
            f"Request ID: {request_id}\n"
            f"Tool: {tool_name}\n"
            f"Arguments: {args_preview}\n\n"
            f"Reply `/approve {request_id}` or `/reject {request_id}` or review in your Dashboard."
        )
        if preferred_channel == "telegram" and telegram_chat_id:
            return self.send_telegram_message(telegram_chat_id, text)
        if phone_number and phone_verified:
            return self.send_whatsapp_message(phone_number, text)
        raise NotificationProviderNotConfiguredError(
            "No verified mobile number or linked Telegram chat configured for this user."
        )
