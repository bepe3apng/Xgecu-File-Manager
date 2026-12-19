"""Offline regression tests; no driver import or USB."""
import contextlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import sd_cid_test as app


class OfflineTests(unittest.TestCase):
    def test_crc_known_sd_vectors(self):
        self.assertEqual(app.crc7_end(bytes.fromhex("4000000000")), 0x95)
        self.assertEqual(app.crc7_end(bytes.fromhex("48000001aa")), 0x87)

    def test_cid_roundtrip_and_serial(self):
        raw = "1b534d303030303010000000010100"
        cid = app.parse_cid(raw)
        self.assertEqual(len(cid), 16)
        self.assertEqual(app.parse_cid(cid.hex()), cid)
        changed = app.parse_cid(cid.hex(), "0x12345678")
        self.assertEqual(changed[9:13], bytes.fromhex("12345678"))
        self.assertEqual(changed[:9], cid[:9])
        self.assertEqual(changed[13:15], cid[13:15])
        self.assertEqual(changed[15], app.crc7_end(changed[:15]))

    def test_invalid_cid_rejected(self):
        for value in ("", "00", "z" * 30, "0x" + "0" * 30, "0" * 32):
            with self.subTest(value=value), self.assertRaises(ValueError):
                app.parse_cid(value)
        for serial in ("-1", "4294967296"):
            with self.assertRaises(ValueError):
                app.parse_cid("0" * 30, serial)

    def test_packets_match_native_fields(self):
        cid = app.parse_cid("0" * 30)
        plan = app.make_plan(cid)
        self.assertFalse(plan["hardware_verified"])
        self.assertEqual([x["sd_command"] for x in plan["commands"]], [62, 62, 62, 26])
        packets = [bytes.fromhex(x["usb_request"]) for x in plan["commands"]]
        self.assertEqual(packets[0], bytes.fromhex("273e0000ec62acef"))
        self.assertEqual(packets[1], bytes.fromhex("273e000050ef0000"))
        self.assertEqual(packets[2], bytes.fromhex("273e0000eeccde00"))
        self.assertEqual(len(packets[3]), 32)
        self.assertEqual(packets[3][0], 0x0A)
        self.assertEqual(struct.unpack_from("<HH", packets[3], 10), (16, 26))
        self.assertEqual(packets[3][16:], cid)

    def test_status_never_claims_transport_success(self):
        raw = bytes.fromhex("2700000000090000")
        hint = app.r1_hint(raw)
        self.assertEqual(hint["current_state"], 4)
        self.assertTrue(hint["ready_for_data"])
        self.assertFalse(hint["transport_status_trustworthy"])
        for raw in (b"", bytes(8), bytes(7), bytes(9)):
            with self.assertRaises(ValueError):
                app.r1_hint(raw)

    def test_probe_requires_preparation_before_driver_import(self):
        from argparse import Namespace
        with self.assertRaises(ValueError):
            app.probe(Namespace(prepared_sd=False))
        self.assertNotIn("vendor.t48_usb", sys.modules)

    def test_cli_plan_and_capture_without_driver(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "plan.json"
            with patch.object(sys, "argv", ["tool", "plan", "--cid", "0" * 30,
                                          "--output", str(output)]), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(app.main(), 0)
            self.assertEqual(json.loads(output.read_text())["kind"], "offline_candidate_only")
            cfg = bytearray(64)
            cfg[0], cfg[1], cfg[6] = 3, 0x31, 0xA3
            capture = Path(directory) / "capture.json"
            capture.write_text(json.dumps([{"request_hex": cfg.hex()}]))
            result = app.analyze_capture(capture)
            self.assertTrue(result["findings"][0]["sd_candidate"])
            self.assertFalse(result["replay_performed"])
            self.assertNotIn("vendor.t48_usb", sys.modules)


if __name__ == "__main__":
    unittest.main(verbosity=2)
