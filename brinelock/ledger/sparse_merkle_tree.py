"""
Agent-Sentinel: Sparse Merkle Tree (SMT) for Cryptographic Audit Proofs

Implements a high-performance Sparse Merkle Tree for append-only action ledger states.
Provides logarithmic O(log N) cryptographic inclusion proofs and tamper verification.
"""

from __future__ import annotations
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Optional


def sha256_combine(left: str, right: str) -> str:
    combined = (left + right).encode("utf-8")
    return hashlib.sha256(combined).hexdigest()


@dataclass
class MerkleProof:
    leaf_key: str
    leaf_hash: str
    siblings: list[tuple[str, str]]  # list of (direction "L"|"R", sibling_hash)
    root_hash: str

    def verify(self) -> bool:
        """
        Verifies that leaf_hash leads to root_hash when combined with the sibling chain.
        """
        current = self.leaf_hash
        for direction, sibling in self.siblings:
            if direction == "L":
                current = sha256_combine(sibling, current)
            else:
                current = sha256_combine(current, sibling)
        return current == self.root_hash


class SparseMerkleTree:
    """
    Merkle Tree maintaining cryptographic state commitments for Sentinel ledger entries.
    """

    EMPTY_LEAF = "0" * 64

    def __init__(self, depth: int = 16):
        self.depth = depth
        self._leaves: dict[int, str] = {}
        self._cache: dict[tuple[int, int], str] = {}

    def _leaf_hash(self, data: Any) -> str:
        serialized = json.dumps(data, sort_keys=True).encode("utf-8")
        return hashlib.sha256(serialized).hexdigest()

    def insert(self, index: int, data: Any) -> str:
        """
        Inserts a new leaf at the specified index and invalidates branch cache.
        Returns the leaf hash.
        """
        leaf_h = self._leaf_hash(data)
        self._leaves[index] = leaf_h
        self._cache.clear()
        return leaf_h

    def get_root(self) -> str:
        """
        Computes the Merkle Root of the current tree state.
        """
        if not self._leaves:
            return self.EMPTY_LEAF
        return self._compute_node(0, 0)

    def _compute_node(self, depth: int, index: int) -> str:
        if (depth, index) in self._cache:
            return self._cache[(depth, index)]

        if depth == self.depth:
            res = self._leaves.get(index, self.EMPTY_LEAF)
            self._cache[(depth, index)] = res
            return res

        left_idx = index * 2
        right_idx = index * 2 + 1
        left_h = self._compute_node(depth + 1, left_idx)
        right_h = self._compute_node(depth + 1, right_idx)

        node_h = sha256_combine(left_h, right_h)
        self._cache[(depth, index)] = node_h
        return node_h

    def generate_proof(self, index: int) -> MerkleProof:
        """
        Generates an O(depth) logarithmic cryptographic inclusion proof.
        """
        if index not in self._leaves:
            raise KeyError(f"Index {index} not present in Merkle tree")

        leaf_hash = self._leaves[index]
        siblings: list[tuple[str, str]] = []
        curr_idx = index

        for d in range(self.depth, 0, -1):
            is_right_child = (curr_idx % 2 == 1)
            sibling_idx = curr_idx - 1 if is_right_child else curr_idx + 1

            sibling_hash = self._compute_node(d, sibling_idx)
            direction = "L" if is_right_child else "R"
            siblings.append((direction, sibling_hash))

            curr_idx = curr_idx // 2

        root_hash = self.get_root()
        return MerkleProof(
            leaf_key=str(index),
            leaf_hash=leaf_hash,
            siblings=siblings,
            root_hash=root_hash,
        )
