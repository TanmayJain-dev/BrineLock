"""
BrineLock: Mobile Number OTP Verification & Telegram/WhatsApp Notifier

Supports:
1. E.164 phone number validation & cryptographically secure 6-digit OTP verification
2. One-tap Telegram inline approval buttons (Approve / Reject) & 1-click bot deep-link
3. WhatsApp notifications via Meta WhatsApp Cloud API or Twilio WhatsApp/SMS
4. Zero external dependencies (uses Python stdlib urllib, hmac, hashlib, secrets)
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
        self._records: dict[int, OTPRecord] = {}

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

    def export_record(self, user_id: int) -> Optional[dict[str, Any]]:
        rec = self._records.get(user_id)
        if not rec:
            return None
        return {
            "phone_number": rec.phone_number,
            "otp_hash": rec.otp_hash,
            "salt": rec.salt,
            "expires_at": rec.expires_at,
            "created_at": rec.created_at,
            "attempts": rec.attempts,
            "verified": rec.verified,
        }

    def load_record(self, user_id: int, data: Optional[dict[str, Any]]) -> None:
        if not isinstance(data, dict):
            self._records.pop(user_id, None)
            return
        self._records[user_id] = OTPRecord(
            phone_number=str(data["phone_number"]),
            otp_hash=str(data["otp_hash"]),
            salt=str(data["salt"]),
            expires_at=float(data["expires_at"]),
            created_at=float(data["created_at"]),
            attempts=int(data.get("attempts", 0)),
            verified=bool(data.get("verified", False)),
        )


class MobileNotifier:
    """
    Sends OTPs and interactive approval alerts via Telegram & WhatsApp.
    """

    def __init__(self):
        self._telegram_link_tokens: dict[str, tuple[int, float]] = {}  # token -> (user_id, expires_at)

    @staticmethod
    def provider_status() -> dict[str, Any]:
        telegram_ok = bool(os.environ.get("TELEGRAM_BOT_TOKEN", "").strip())
        telegram_username = os.environ.get("TELEGRAM_BOT_USERNAME", "").strip().lstrip("@")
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
            "telegram_bot_username": telegram_username,
            "whatsapp": whatsapp_cloud_ok or twilio_ok,
            "whatsapp_cloud": whatsapp_cloud_ok,
            "twilio": twilio_ok,
        }

    def generate_telegram_link_token(self, user_id: int, ttl_seconds: float = 600.0) -> str:
        token = secrets.token_urlsafe(16)
        self._telegram_link_tokens[token] = (user_id, time.time() + ttl_seconds)
        return token

    def consume_telegram_link_token(self, token: str) -> Optional[int]:
        entry = self._telegram_link_tokens.pop(token, None)
        if not entry:
            return None
        user_id, expires_at = entry
        if time.time() > expires_at:
            return None
        return user_id

    @staticmethod
    def _https_json_request(req: urllib.request.Request, expected_host: str, timeout: int = 10) -> dict[str, Any]:
        parsed = urllib.parse.urlparse(req.full_url)
        if parsed.scheme != "https" or parsed.netloc != expected_host:
            raise ValueError(f"Disallowed notification endpoint: {req.full_url!r}")
        # Scheme=https and allowlisted host validated above.
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            return json.loads(resp.read().decode("utf-8"))

    def _telegram_api(self, method: str, payload: dict[str, Any]) -> dict[str, Any]:
        bot_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        if not bot_token:
            raise NotificationProviderNotConfiguredError(
                "Telegram integration is not configured. Set TELEGRAM_BOT_TOKEN environment variable."
            )
        if not re.fullmatch(r"[A-Za-z]+", method):
            raise ValueError(f"Invalid Telegram API method: {method!r}")
        if not re.fullmatch(r"[A-Za-z0-9:_-]+", bot_token):
            raise ValueError("Invalid TELEGRAM_BOT_TOKEN format.")
        url = f"https://api.telegram.org/bot{bot_token}/{method}"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return self._https_json_request(req, "api.telegram.org", timeout=10)

    def send_telegram_message(
        self,
        chat_id: str,
        text: str,
        reply_markup: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "Markdown",
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup
        return self._telegram_api("sendMessage", payload)

    def answer_telegram_callback(self, callback_query_id: str, text: str) -> dict[str, Any]:
        return self._telegram_api(
            "answerCallbackQuery",
            {"callback_query_id": callback_query_id, "text": text, "show_alert": False},
        )

    def edit_telegram_message(self, chat_id: str, message_id: int, text: str) -> dict[str, Any]:
        return self._telegram_api(
            "editMessageText",
            {"chat_id": chat_id, "message_id": message_id, "text": text, "parse_mode": "Markdown"},
        )

    def send_whatsapp_message(self, to_phone: str, text: str) -> dict[str, Any]:
        wa_token = os.environ.get("WHATSAPP_ACCESS_TOKEN", "").strip()
        wa_phone_id = os.environ.get("WHATSAPP_PHONE_NUMBER_ID", "").strip()
        if wa_token and wa_phone_id:
            if not re.fullmatch(r"[A-Za-z0-9_-]+", wa_phone_id):
                raise ValueError("Invalid WHATSAPP_PHONE_NUMBER_ID format.")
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
            return self._https_json_request(req, "graph.facebook.com", timeout=10)

        tw_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
        tw_token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
        tw_wa_from = os.environ.get("TWILIO_WHATSAPP_FROM", "").strip()
        tw_sms_from = os.environ.get("TWILIO_SMS_FROM", "").strip()
        if tw_sid and tw_token and (tw_wa_from or tw_sms_from):
            if not re.fullmatch(r"[A-Za-z0-9_-]+", tw_sid):
                raise ValueError("Invalid TWILIO_ACCOUNT_SID format.")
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
            return self._https_json_request(req, "api.twilio.com", timeout=10)

        raise NotificationProviderNotConfiguredError(
            "WhatsApp/SMS provider is not configured. Set WHATSAPP_ACCESS_TOKEN + WHATSAPP_PHONE_NUMBER_ID or TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN + TWILIO_WHATSAPP_FROM."
        )

    def send_otp(self, phone_number: str, code: str, channel: str = "whatsapp", telegram_chat_id: Optional[str] = None) -> dict[str, Any]:
        msg = f"Your BrineLock verification code is: *{code}*. It expires in 5 minutes."
        if channel == "telegram":
            if not telegram_chat_id:
                raise ValueError("Link your Telegram account or provide your Telegram Chat ID first.")
            return self.send_telegram_message(telegram_chat_id, msg)
        return self.send_whatsapp_message(phone_number, f"Your BrineLock verification code is: {code}. It expires in 5 minutes.")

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
        if preferred_channel == "telegram" and telegram_chat_id:
            text = (
                f"*BrineLock Approval Required*\n"
                f"• *Request:* `{request_id}`\n"
                f"• *Tool:* `{tool_name}`\n"
                f"• *Args:* `{args_preview}`\n\n"
                f"Tap a button below to approve or reject."
            )
            reply_markup = {
                "inline_keyboard": [[
                    {"text": "✅ Approve", "callback_data": f"approve:{request_id}"},
                    {"text": "❌ Reject", "callback_data": f"reject:{request_id}"},
                ]]
            }
            return self.send_telegram_message(telegram_chat_id, text, reply_markup=reply_markup)

        if phone_number and phone_verified:
            wa_text = (
                f"BrineLock Approval Required\n"
                f"Request ID: {request_id}\n"
                f"Tool: {tool_name}\n"
                f"Arguments: {args_preview}\n\n"
                f"Reply 'approve {request_id}' or 'reject {request_id}' or review in your Dashboard."
            )
            return self.send_whatsapp_message(phone_number, wa_text)

        raise NotificationProviderNotConfiguredError(
            "No verified mobile number or linked Telegram chat configured for this user."
        )
