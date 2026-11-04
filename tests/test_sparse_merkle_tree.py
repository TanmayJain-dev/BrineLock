"""
Unit Tests for Sparse Merkle Tree & Logarithmic Inclusion Proofs
"""

import unittest
from agent_sentinel.ledger.sparse_merkle_tree import SparseMerkleTree


class TestSparseMerkleTree(unittest.TestCase):

    def setUp(self):
        self.tree = SparseMerkleTree(depth=8)

    def test_insert_and_root_computation(self):
        root_before = self.tree.get_root()
        leaf_hash = self.tree.insert(0, {"tool": "write_file", "status": "COMMITTED"})
        root_after = self.tree.get_root()

        self.assertNotEqual(root_before, root_after)
        self.assertEqual(len(root_after), 64)

    def test_inclusion_proof_verification(self):
        self.tree.insert(0, {"action": "create_user", "id": 1})
        self.tree.insert(1, {"action": "delete_user", "id": 2})

        proof = self.tree.generate_proof(0)
        self.assertTrue(proof.verify())

        proof_1 = self.tree.generate_proof(1)
        self.assertTrue(proof_1.verify())

    def test_tampered_proof_fails_verification(self):
        self.tree.insert(0, {"action": "update_balance", "balance": 100})
        proof = self.tree.generate_proof(0)

        # Tamper with leaf hash
        proof.leaf_hash = "0" * 64
        self.assertFalse(proof.verify())


if __name__ == "__main__":
    unittest.main()
