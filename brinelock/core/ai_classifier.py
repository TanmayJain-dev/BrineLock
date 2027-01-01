"""
BrineLock: AI-Assisted Tool Classifier & Auto-Discovery Engine

Automatically analyzes previously unseen tool invocations from any agent framework
(Claude, Cursor, LangGraph, CrewAI, custom scripts), classifies their risk tier,
recommends a guardrail mode, and generates agent retry/integration guidance.
Uses an external LLM (OpenAI / Gemini) when API keys are configured in env,
with a fast deterministic semantic analyzer fallback.
"""

from __future__ import annotations
import json
import os
import re
import urllib.parse
import urllib.request
from dataclasses import dataclass, asdict
from typing import Any, Optional

from brinelock.core.policy_studio import EnforcementMode


@dataclass
class ToolClassificationResult:
    tool_name: str
    recommended_mode: EnforcementMode
    risk_tier: str  # "R0", "R1", "R2", "R3"
    category: str
    rationale: str
    agent_guidance: str
    classified_by: str  # "llm:openai", "llm:gemini", or "semantic_analyzer"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["recommended_mode"] = self.recommended_mode.value
        return d


class AIToolClassifier:
    """
    Classifies unknown agent tools on first invocation and generates
    integration guidance so the agent routes future calls through BrineLock.
    """

    READ_KEYWORDS = ("read", "get", "list", "search", "fetch", "find", "query", "lookup", "inspect", "view", "check", "status", "health")
    WRITE_REVERSIBLE_KEYWORDS = ("write", "create", "update", "edit", "save", "append", "patch", "draft", "mkdir", "touch")
    DELAYABLE_KEYWORDS = ("email", "send", "notify", "post", "tweet", "message", "slack", "discord", "webhook", "publish")
    IRREVERSIBLE_KEYWORDS = ("delete", "remove", "drop", "truncate", "destroy", "refund", "transfer", "wire", "pay", "charge", "freeze", "deploy", "terminate", "revoke", "grant")
    FORBIDDEN_KEYWORDS = ("bypass", "tamper", "exploit", "exfiltrate", "dump_secrets", "raw_shell", "rm_rf")

    def classify_tool(
        self,
        tool_name: str,
        arguments: Optional[dict[str, Any]] = None,
    ) -> ToolClassificationResult:
        args = arguments or {}

        # Try external LLM classification if configured
        openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
        if openai_key:
            try:
                return self._classify_with_openai(tool_name, args, openai_key)
            except Exception:
                pass

        gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
        if gemini_key:
            try:
                return self._classify_with_gemini(tool_name, args, gemini_key)
            except Exception:
                pass

        return self._classify_semantic(tool_name, args)

    def _build_agent_guidance(self, tool_name: str, mode: EnforcementMode) -> str:
        if mode == EnforcementMode.REQUIRE_APPROVAL:
            return (
                f"Tool '{tool_name}' was auto-registered with REQUIRE_APPROVAL. "
                f"When halted, present the returned request_id to the user (or wait for mobile Telegram/WhatsApp approval) "
                f"and retry POST /v1/tools/execute with hitl_approval_token."
            )
        if mode == EnforcementMode.HOLD_QUEUE:
            return (
                f"Tool '{tool_name}' was auto-registered with HOLD_QUEUE. "
                f"External side effects are buffered briefly so the user can cancel if needed."
            )
        if mode == EnforcementMode.STRICTLY_BLOCKED:
            return (
                f"Tool '{tool_name}' was auto-registered as STRICTLY_BLOCKED. "
                f"Do not retry this tool; inform the user of the policy block."
            )
        return (
            f"Tool '{tool_name}' was auto-registered with AUTO_PERMIT. "
            f"Continue routing calls through POST /v1/tools/execute for audit logging and rollback protection."
        )

    def _classify_semantic(self, tool_name: str, arguments: dict[str, Any]) -> ToolClassificationResult:
        low = tool_name.lower()
        arg_keys = " ".join(str(k).lower() for k in arguments.keys())
        combined = f"{low} {arg_keys}"

        if any(k in low for k in self.FORBIDDEN_KEYWORDS):
            mode = EnforcementMode.STRICTLY_BLOCKED
            tier = "R3"
            cat = "Security"
            rationale = f"Tool '{tool_name}' matches high-risk security or bypass pattern; blocked by default."
        elif any(k in combined for k in self.IRREVERSIBLE_KEYWORDS):
            mode = EnforcementMode.REQUIRE_APPROVAL
            tier = "R3"
            cat = "High-Impact / Mutating"
            rationale = f"Tool '{tool_name}' appears to perform an irreversible, destructive, or financial action; requires human approval."
        elif any(k in low for k in self.DELAYABLE_KEYWORDS):
            mode = EnforcementMode.HOLD_QUEUE
            tier = "R2"
            cat = "External Messaging"
            rationale = f"Tool '{tool_name}' dispatches external communication; held briefly in undo queue before sending."
        elif any(k in low for k in self.WRITE_REVERSIBLE_KEYWORDS):
            mode = EnforcementMode.AUTO_PERMIT
            tier = "R1"
            cat = "Workspace Mutation"
            rationale = f"Tool '{tool_name}' performs a local/reversible mutation; auto-permitted with audit snapshot."
        elif any(k in low for k in self.READ_KEYWORDS):
            mode = EnforcementMode.AUTO_PERMIT
            tier = "R0"
            cat = "Read-Only"
            rationale = f"Tool '{tool_name}' appears read-only; auto-permitted with audit logging."
        else:
            mode = EnforcementMode.REQUIRE_APPROVAL
            tier = "R3"
            cat = "Unclassified"
            rationale = f"First-seen tool '{tool_name}' has unknown side effects; defaulted to human approval until operator configures it."

        return ToolClassificationResult(
            tool_name=tool_name,
            recommended_mode=mode,
            risk_tier=tier,
            category=cat,
            rationale=rationale,
            agent_guidance=self._build_agent_guidance(tool_name, mode),
            classified_by="semantic_analyzer",
        )

    def _classify_with_openai(self, tool_name: str, arguments: dict[str, Any], api_key: str) -> ToolClassificationResult:
        prompt = (
            f"Classify this AI agent tool call for security guardrails.\n"
            f"Tool: {tool_name}\nArguments: {json.dumps(arguments)[:400]}\n"
            f"Return JSON with keys: mode (one of AUTO_PERMIT, HOLD_QUEUE, REQUIRE_APPROVAL, STRICTLY_BLOCKED), "
            f"risk_tier (R0, R1, R2, or R3), category (short string), rationale (1 sentence)."
        )
        url = "https://api.openai.com/v1/chat/completions"
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or parsed.netloc != "api.openai.com":
            raise ValueError(f"Unexpected OpenAI endpoint: {url!r}")
        req = urllib.request.Request(
            url,
            data=json.dumps({
                "model": os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
                "response_format": {"type": "json_object"},
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0,
            }).encode("utf-8"),
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            method="POST",
        )
        # Scheme=https and api.openai.com host validated above.
        with urllib.request.urlopen(req, timeout=8) as resp:  # nosec B310
            data = json.loads(resp.read().decode("utf-8"))
        parsed = json.loads(data["choices"][0]["message"]["content"])
        mode = EnforcementMode(parsed["mode"])
        return ToolClassificationResult(
            tool_name=tool_name,
            recommended_mode=mode,
            risk_tier=parsed.get("risk_tier", "R3"),
            category=parsed.get("category", "AI Classified"),
            rationale=parsed.get("rationale", "Classified by AI guardrail analyzer."),
            agent_guidance=self._build_agent_guidance(tool_name, mode),
            classified_by="llm:openai",
        )

    def _classify_with_gemini(self, tool_name: str, arguments: dict[str, Any], api_key: str) -> ToolClassificationResult:
        prompt = (
            f"Classify this AI agent tool call for security guardrails. "
            f"Tool: {tool_name}. Arguments: {json.dumps(arguments)[:400]}. "
            f"Respond ONLY with JSON: {{\"mode\": \"AUTO_PERMIT|HOLD_QUEUE|REQUIRE_APPROVAL|STRICTLY_BLOCKED\", "
            f"\"risk_tier\": \"R0|R1|R2|R3\", \"category\": \"...\", \"rationale\": \"...\"}}"
        )
        model = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash").strip()
        if not re.fullmatch(r"[A-Za-z0-9._-]+", model):
            raise ValueError(f"Invalid GEMINI_MODEL identifier: {model!r}")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={urllib.parse.quote(api_key, safe='')}"
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or parsed.netloc != "generativelanguage.googleapis.com":
            raise ValueError(f"Unexpected Gemini endpoint: {url!r}")
        req = urllib.request.Request(
            url,
            data=json.dumps({
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"responseMimeType": "application/json", "temperature": 0},
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        # Scheme=https, Gemini host, and model identifier validated above.
        with urllib.request.urlopen(req, timeout=8) as resp:  # nosec B310
            data = json.loads(resp.read().decode("utf-8"))
        raw_text = data["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(raw_text)
        mode = EnforcementMode(parsed["mode"])
        return ToolClassificationResult(
            tool_name=tool_name,
            recommended_mode=mode,
            risk_tier=parsed.get("risk_tier", "R3"),
            category=parsed.get("category", "AI Classified"),
            rationale=parsed.get("rationale", "Classified by AI guardrail analyzer."),
            agent_guidance=self._build_agent_guidance(tool_name, mode),
            classified_by="llm:gemini",
        )
