"""Offline r3 regression cases. No guest executables are loaded."""
import json
import unittest
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from sofia.integration import vm_candidate_review as review
from sofia.integration.protocol import ProtocolError
from sofia.integration.vm_guest_assets import canonical

PLAN = Path(__file__).resolve().parents[2] / "deployment/gentoo/v4-candidate.json"
PIN = "d409f7684437523a809c02c3a0f9dee4facebe5106f943aa9018c35f620a24cb"


class CandidateReview(unittest.TestCase):
    def setUp(self):
        self.raw = PLAN.read_bytes()
        self.plan = json.loads(self.raw)

    def rejected(self):
        raw = canonical(self.plan)
        with self.assertRaises(ProtocolError):
            review.check_lists(raw, sha256(raw).hexdigest())

    def test_inventory(self):
        result = review.check_lists(self.raw, PIN)
        self.assertEqual((len(result["files"]), len(result["packages"])), (641, 16))

    def test_bad_external_pin(self):
        with self.assertRaises(ProtocolError):
            review.check_lists(self.raw, "0"*64)

    def test_group_digest(self):
        self.plan["packages"]["bash"] = "0"*64
        self.rejected()

    def test_file_digest(self):
        self.plan["files"][0]["sha256"] = "1"*64
        self.rejected()

    def test_mode(self):
        self.plan["files"][0]["mode"] = 0o444
        self.rejected()

    def test_size(self):
        self.plan["files"][0]["bytes"] += 1
        self.rejected()

    def test_source(self):
        self.plan["files"][0]["source"] = "bin/alternate"
        self.rejected()

    def test_cross_package(self):
        self.plan["files"][100]["package"] = "bash"
        self.rejected()

    def test_fail_before_inbox(self):
        with patch.object(review, "review_stage") as stage:
            with self.assertRaises(ProtocolError):
                review.inspect_candidate(-1, self.raw, "f"*64)
            stage.assert_not_called()

    def test_receipt(self):
        flags = dict(package_provenance_verified=False, live_enabled=False,
                     execution_enabled=False, boot_verified=False)
        with patch.object(review, "review_stage", return_value=({}, b"", flags)):
            result = review.inspect_candidate(-1, self.raw, PIN)
        self.assertEqual(result["package_groups"], 16)
        self.assertFalse(any(result[k] for k in (*flags, "cpu_verified", "abi_verified")))
