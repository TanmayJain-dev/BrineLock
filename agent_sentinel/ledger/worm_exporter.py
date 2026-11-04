"""
Agent-Sentinel: WORM (Write Once Read Many) Compliance Exporter

Exports cryptographically signed, immutable audit checkpoints for enterprise compliance
(SOC2 Type II CC6.1, ISO 27001). Generates Merkle-anchored JSON-L logs with Ed25519 seals.
"""

from __future__ import annotations
import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass, asdict
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

from agent_sentinel.ledger.action_ledger import LedgerEntry
from agent_sentinel.ledger.sparse_merkle_tree import SparseMerkleTree


@dataclass
class ComplianceCheckpoint:
    checkpoint_id: int
    timestamp: float
    start_entry_id: int
    end_entry_id: int
    entry_count: int
    merkle_root: str
    prev_checkpoint_hash: str
    checkpoint_hash: str
    signature_ed25519: str
    signer_public_key_b64: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class WormComplianceExporter:
    """
    Exports append-only action ledger entries into sealed compliance checkpoints.
    """

    GENESIS_PREV = "0" * 64

    def __init__(
        self,
        signing_key: Optional[ed25519.Ed25519PrivateKey] = None,
        export_dir: Optional[str] = None,
    ):
        self._private_key = signing_key or ed25519.Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self._public_key_b64 = base64.b64encode(
            self._public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("utf-8")
        self.export_dir = export_dir
        self._checkpoints: list[ComplianceCheckpoint] = []

    @property
    def public_key_b64(self) -> str:
        return self._public_key_b64

    def seal_checkpoint(self, entries: list[LedgerEntry]) -> ComplianceCheckpoint:
        """
        Takes a list of ledger entries, computes SMT root, and cryptographically seals a checkpoint.
        """
        if not entries:
            raise ValueError("Cannot seal an empty list of ledger entries")

        checkpoint_id = len(self._checkpoints) + 1
        now = time.time()
        prev_hash = self._checkpoints[-1].checkpoint_hash if self._checkpoints else self.GENESIS_PREV

        # Compute Merkle Root across the batch
        smt = SparseMerkleTree(depth=16)
        for i, entry in enumerate(entries):
            smt.insert(i, entry.to_dict())
        merkle_root = smt.get_root()

        start_id = entries[0].entry_id
        end_id = entries[-1].entry_id

        payload_bytes = json.dumps({
            "checkpoint_id": checkpoint_id,
            "timestamp": now,
            "start_entry_id": start_id,
            "end_entry_id": end_id,
            "entry_count": len(entries),
            "merkle_root": merkle_root,
            "prev_checkpoint_hash": prev_hash,
        }, sort_keys=True).encode("utf-8")

        checkpoint_hash = hashlib.sha256(payload_bytes).hexdigest()
        sig = base64.b64encode(self._private_key.sign(payload_bytes)).decode("utf-8")

        checkpoint = ComplianceCheckpoint(
            checkpoint_id=checkpoint_id,
            timestamp=now,
            start_entry_id=start_id,
            end_entry_id=end_id,
            entry_count=len(entries),
            merkle_root=merkle_root,
            prev_checkpoint_hash=prev_hash,
            checkpoint_hash=checkpoint_hash,
            signature_ed25519=sig,
            signer_public_key_b64=self._public_key_b64,
        )

        self._checkpoints.append(checkpoint)

        # Write to JSON-L if export directory configured
        if self.export_dir:
            os.makedirs(self.export_dir, exist_ok=True)
            log_file = os.path.join(self.export_dir, f"checkpoint_{checkpoint_id:06d}.jsonl")
            with open(log_file, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "CHECKPOINT_HEADER", "checkpoint": checkpoint.to_dict()}) + "\n")
                for e in entries:
                    f.write(json.dumps({"type": "LEDGER_ENTRY", "entry": e.to_dict()}) + "\n")

        return checkpoint

    @staticmethod
    def verify_checkpoint(checkpoint: ComplianceCheckpoint) -> bool:
        """
        Verifies Ed25519 signature and hash integrity of a compliance checkpoint.
        """
        try:
            payload_bytes = json.dumps({
                "checkpoint_id": checkpoint.checkpoint_id,
                "timestamp": checkpoint.timestamp,
                "start_entry_id": checkpoint.start_entry_id,
                "end_entry_id": checkpoint.end_entry_id,
                "entry_count": checkpoint.entry_count,
                "merkle_root": checkpoint.merkle_root,
                "prev_checkpoint_hash": checkpoint.prev_checkpoint_hash,
            }, sort_keys=True).encode("utf-8")

            calc_hash = hashlib.sha256(payload_bytes).hexdigest()
            if calc_hash != checkpoint.checkpoint_hash:
                return False

            pub_bytes = base64.b64decode(checkpoint.signer_public_key_b64)
            pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            sig_bytes = base64.b64decode(checkpoint.signature_ed25519)
            pub_key.verify(sig_bytes, payload_bytes)
            return True
        except (InvalidSignature, ValueError):
            return False
