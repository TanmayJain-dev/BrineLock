"""
BrineLock Verifiable Compliance Evidence Bundle Exporter (SOC 2 / EU AI Act Article 12 / SARIF 2.1.0).

Packages hash-chained agent execution records, policy snapshots, and blocked security
violations into a local-first, offline-verifiable JSON evidence bundle + SARIF 2.1.0 report.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


@dataclass
class AuditRecord:
    timestamp: float
    session_id: str
    tool_name: str
    verdict: str  # "ALLOW" | "BLOCK" | "HOLD" | "DRY_RUN"
    rule_id: str
    reason: str
    arguments_digest: str
    cost_usd: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)


class ComplianceBundleExporter:
    """Builds and verifies tamper-evident SOC 2 / EU AI Act compliance bundles and SARIF 2.1.0 exports."""

    SCHEMA_VERSION = "brinelock.compliance.v1"

    def __init__(self, signing_key: Optional[bytes] = None, organization: str = "local") -> None:
        self._signing_key = signing_key
        self.organization = organization
        self._records: list[AuditRecord] = []

    @staticmethod
    def digest_arguments(arguments: dict[str, Any]) -> str:
        raw = json.dumps(arguments or {}, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def record(
        self,
        session_id: str,
        tool_name: str,
        verdict: str,
        rule_id: str,
        reason: str = "",
        arguments: Optional[dict[str, Any]] = None,
        cost_usd: float = 0.0,
        metadata: Optional[dict[str, Any]] = None,
        timestamp: Optional[float] = None,
    ) -> AuditRecord:
        rec = AuditRecord(
            timestamp=round(time.time() if timestamp is None else float(timestamp), 6),
            session_id=session_id,
            tool_name=tool_name,
            verdict=verdict.upper(),
            rule_id=rule_id,
            reason=reason,
            arguments_digest=self.digest_arguments(arguments or {}),
            cost_usd=round(float(cost_usd), 6),
            metadata=dict(metadata or {}),
        )
        self._records.append(rec)
        return rec

    @staticmethod
    def _hash_entry(prev_hash: str, entry_body: dict[str, Any]) -> str:
        payload = json.dumps(
            {"prev_hash": prev_hash, "entry": entry_body},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def _compute_merkle_root(hashes: list[str]) -> str:
        if not hashes:
            return hashlib.sha256(b"brinelock:empty").hexdigest()
        layer = list(hashes)
        while len(layer) > 1:
            nxt: list[str] = []
            for i in range(0, len(layer), 2):
                left = layer[i]
                right = layer[i + 1] if i + 1 < len(layer) else left
                nxt.append(hashlib.sha256(f"{left}:{right}".encode("utf-8")).hexdigest())
            layer = nxt
        return layer[0]

    def export_bundle(
        self,
        policy_snapshot: Optional[dict[str, Any]] = None,
        path: Optional[str | Path] = None,
    ) -> dict[str, Any]:
        prev = "0" * 64
        chained_entries: list[dict[str, Any]] = []
        entry_hashes: list[str] = []

        for idx, rec in enumerate(self._records):
            body = {
                "seq": idx,
                "timestamp": rec.timestamp,
                "session_id": rec.session_id,
                "tool_name": rec.tool_name,
                "verdict": rec.verdict,
                "rule_id": rec.rule_id,
                "reason": rec.reason,
                "arguments_digest": rec.arguments_digest,
                "cost_usd": rec.cost_usd,
                "metadata": rec.metadata,
            }
            eh = self._hash_entry(prev, body)
            chained_entries.append({"prev_hash": prev, "entry_hash": eh, "entry": body})
            entry_hashes.append(eh)
            prev = eh

        merkle_root = self._compute_merkle_root(entry_hashes)
        summary = {
            "total_events": len(chained_entries),
            "allowed": sum(1 for r in self._records if r.verdict == "ALLOW"),
            "blocked": sum(1 for r in self._records if r.verdict == "BLOCK"),
            "held": sum(1 for r in self._records if r.verdict == "HOLD"),
            "dry_run": sum(1 for r in self._records if r.verdict == "DRY_RUN"),
            "total_cost_usd": round(sum(r.cost_usd for r in self._records), 6),
        }

        envelope: dict[str, Any] = {
            "schema_version": self.SCHEMA_VERSION,
            "organization": self.organization,
            "exported_at": round(time.time(), 6),
            "compliance_mappings": ["SOC2-CC6.1", "SOC2-CC7.2", "EU-AI-ACT-ART12"],
            "merkle_root": merkle_root,
            "chain_head": prev,
            "summary": summary,
            "policy_snapshot": policy_snapshot or {},
            "entries": chained_entries,
        }

        signature: Optional[str] = None
        if self._signing_key is not None:
            canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
            signature = hmac.new(self._signing_key, canonical, hashlib.sha256).hexdigest()

        bundle = {"envelope": envelope, "hmac_sha256": signature}
        if path is not None:
            Path(path).write_text(json.dumps(bundle, indent=2, sort_keys=True), encoding="utf-8")
        return bundle

    @classmethod
    def verify_bundle(
        cls,
        bundle: dict[str, Any] | str | Path,
        signing_key: Optional[bytes] = None,
    ) -> tuple[bool, list[str]]:
        """Offline verification of hash chain, Merkle root, summary counts, and optional HMAC signature."""
        if isinstance(bundle, (str, Path)):
            data = json.loads(Path(bundle).read_text(encoding="utf-8"))
        else:
            data = bundle

        errors: list[str] = []
        envelope = data.get("envelope") if isinstance(data, dict) else None
        if not isinstance(envelope, dict):
            return False, ["Missing or invalid 'envelope' object."]

        # 1. Verify HMAC if signing_key provided
        if signing_key is not None:
            sig = data.get("hmac_sha256")
            if not sig:
                errors.append("Bundle is unsigned (missing hmac_sha256).")
            else:
                canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
                expected_sig = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected_sig, str(sig)):
                    errors.append("Bundle HMAC signature mismatch (tampered).")

        # 2. Verify hash chain
        entries = envelope.get("entries", [])
        expected_prev = "0" * 64
        hashes: list[str] = []
        for idx, item in enumerate(entries):
            prev_h = item.get("prev_hash")
            eh = item.get("entry_hash")
            body = item.get("entry")
            if prev_h != expected_prev:
                errors.append(f"Chain break at entry {idx}: prev_hash mismatch.")
            computed = cls._hash_entry(prev_h or "", body or {})
            if not hmac.compare_digest(computed, str(eh or "")):
                errors.append(f"Tampered entry at seq {idx}: entry_hash mismatch.")
            hashes.append(str(eh or ""))
            expected_prev = str(eh or "")

        if envelope.get("chain_head") != expected_prev:
            errors.append("chain_head does not match final entry hash.")

        # 3. Verify Merkle root
        computed_root = cls._compute_merkle_root(hashes)
        if not hmac.compare_digest(computed_root, str(envelope.get("merkle_root", ""))):
            errors.append("Merkle root mismatch.")

        # 4. Verify summary counts & totals against verified entries (catches unsigned summary tampering)
        summary = envelope.get("summary") or {}
        expected_summary = {
            "total_events": len(entries),
            "allowed": sum(1 for it in entries if (it.get("entry") or {}).get("verdict") == "ALLOW"),
            "blocked": sum(1 for it in entries if (it.get("entry") or {}).get("verdict") == "BLOCK"),
            "held": sum(1 for it in entries if (it.get("entry") or {}).get("verdict") == "HOLD"),
            "dry_run": sum(1 for it in entries if (it.get("entry") or {}).get("verdict") == "DRY_RUN"),
            "total_cost_usd": round(sum(float((it.get("entry") or {}).get("cost_usd", 0.0)) for it in entries), 6),
        }
        for k, exp_v in expected_summary.items():
            if summary.get(k) != exp_v:
                errors.append(f"Summary mismatch for '{k}': expected {exp_v}, got {summary.get(k)}.")

        return len(errors) == 0, errors

    def to_sarif(self) -> dict[str, Any]:
        """Export blocked/held findings in SARIF 2.1.0 format for GitHub Security / CI ingestion."""
        results = []
        for rec in self._records:
            if rec.verdict in ("BLOCK", "HOLD"):
                results.append({
                    "ruleId": rec.rule_id,
                    "level": "error" if rec.verdict == "BLOCK" else "warning",
                    "message": {"text": f"[{rec.tool_name}] {rec.reason} (session={rec.session_id})"},
                    "properties": {
                        "verdict": rec.verdict,
                        "arguments_digest": rec.arguments_digest,
                        "timestamp": rec.timestamp,
                    },
                })
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "BrineLock",
                            "informationUri": "https://brinelock.vercel.app",
                        }
                    },
                    "results": results,
                }
            ],
        }
