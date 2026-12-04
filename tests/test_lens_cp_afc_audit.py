"""Self-contained offline regression for the CP AF-C 15 fps / B2FE16 audit.

Validates the *machine-verified* offline CP audit that motivates Tier C1/C2:

* exact instruction slices for ``B2FE16`` (reader), ``B2FDD4`` (classifier writer),
  ``B2887C`` (Sony-range gate), ``453820`` (extended-command mask) and the two
  ``554D54`` 33-ms floor sites;
* the 13-caller ``B2FE16`` census and the ``0x1BD1328`` materialisation facts;
* the archived ``0x300AF`` cadence-table invariants (Hi+ 8 / Hi 33 / Mid 66 /
  Lo 200; 66 only as the Mid default);
* a byte-derived Python model of the ``B2887C`` tail that reproduces the
  Unicorn-measured accept/reject set for both the stock (0xC0) and Tier-C2 (0xE0)
  high-byte compares;
* explicit open-residual and non-claim boundaries.

No ``tmp/`` dependency, no unpacked firmware, no camera/SSH/network, no skips.
Capstone is required; a missing dependency fails rather than skips.
"""
from __future__ import annotations

import hashlib
import json
import struct
import unittest
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

FIXTURE = Path(__file__).with_name("lens_cp_afc_audit_fixture.json")
FIXTURE_SHA256 = "a61b46861bc43e3d6fe7d8fae51eacddc2d009b3a9a1e2e4cdaca9adeb2a9bbe"
BASE = 0x00108000
CP_SIZE = 20_872_312
BUILD_ID = "8297acd13001a7bcc79b83b643d14a11"


class CpAfcAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw_bytes = FIXTURE.read_bytes()
        cls.f = json.loads(cls.raw_bytes)
        cls.win = {k: (int(v["va"], 16), bytes.fromhex(v["hex"])) for k, v in cls.f["windows"].items()}
        cls.cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)

    # -- helpers -----------------------------------------------------------
    def raw(self, va, size):
        for base, data in self.win.values():
            if base <= va and va + size <= base + len(data):
                return data[va - base:va - base + size]
        self.fail(f"missing embedded bytes at {va:#x}, size {size}")

    def ins(self, va):
        for base, data in self.win.values():
            if base <= va < base + len(data):
                decoded = list(self.cs.disasm(data[va - base:], va))
                self.assertTrue(decoded, f"no instruction at {va:#x}")
                return decoded[0]
        self.fail(f"address {va:#x} not in any embedded window")

    def decode(self, key):
        base, data = self.win[key]
        return list(self.cs.disasm(data, base))

    # -- fixture integrity -------------------------------------------------
    def test_00_fixture_digest_and_shape(self):
        self.assertEqual(hashlib.sha256(self.raw_bytes).hexdigest(), FIXTURE_SHA256)
        self.assertEqual(self.f["schema"], 1)
        self.assertEqual(self.f["architecture"],
                         "ARMv7-A Thumb-2 little-endian (Cortex-A, CP supervisor)")
        self.assertEqual(self.f["provenance"]["custom_lut_diff_total_bytes"], 23662)
        for key in ("b2fe16_reader", "b2fdd4_writer", "b2887c_gate",
                    "f453820_mask", "f554d54_floor_a", "f554d54_floor_b"):
            self.assertIn(key, self.win)
        # no overlapping conflicting bytes across windows
        seen = {}
        for base, data in self.win.values():
            for off, byte in enumerate(data):
                va = base + off
                self.assertEqual(seen.setdefault(va, byte), byte, f"overlap {va:#x}")

    def test_01_expected_instruction_slices_decode(self):
        for row in self.f["instruction_checks"]:
            va = int(row["va"], 16)
            i = self.ins(va)
            self.assertEqual(row["bytes"], i.bytes.hex(), row["va"])
            self.assertEqual(row["mnemonic"], i.mnemonic, row["va"])
            self.assertEqual(row["op_str"], i.op_str, row["va"])

    # -- B2FE16 reader / B2FDD4 writer ------------------------------------
    def test_02_b2fe16_reader_is_movw_movt_ldrb_bx(self):
        got = [(i.address, i.mnemonic, i.op_str) for i in self.decode("b2fe16_reader")]
        self.assertEqual(got[:4], [
            (0xB2FE16, "movw", "r0, #0x1328"),
            (0xB2FE1A, "movt", "r0, #0x1bd"),
            (0xB2FE1E, "ldrb", "r0, [r0]"),
            (0xB2FE20, "bx", "lr"),
        ])
        # the 4-byte Tier-C1 patch site holds the anticipated stock bytes
        self.assertEqual(self.raw(0xB2FE16, 4).hex(), "41f22830")
        self.assertEqual(self.f["patch_sites"]["c1_b2fe16"]["patched"], "00207047")

    def test_03_b2fdd4_writer_materialises_classifier_ram(self):
        got = self.ins(0xB2FDD4)
        self.assertEqual((got.mnemonic, got.op_str), ("movw", "r1, #0x1328"))
        self.assertEqual(self.ins(0xB2FDF0).mnemonic, "lsrs")  # id >> 14
        self.assertEqual(self.ins(0xB2FDF6).op_str, "ip, #0xfff")
        self.assertEqual(self.ins(0xB2FE10).op_str, "r0, #1")  # debug override path
        self.assertEqual(self.f["b2fe16_census"]["classifier_ram"], "0x1BD1328")
        self.assertEqual(self.f["b2fe16_census"]["literal_pool_words_referencing_0x1BD1328"], [])

    # -- census ------------------------------------------------------------
    def test_04_b2fe16_census_is_complete_thirteen(self):
        cen = self.f["b2fe16_census"]
        self.assertEqual(cen["direct_caller_count"], 13)
        self.assertEqual(len(set(cen["direct_callers"])), 13)
        self.assertEqual(cen["extras_beyond_known"], [])
        expected = {"0x450A2E", "0x4512EA", "0x4513A2", "0x45382E", "0x456B00",
                    "0x456D9E", "0x4577F4", "0x4578FA", "0xB1D49C", "0xB1D614",
                    "0xB28B5C", "0xB28CE8", "0xB2FC96"}
        self.assertEqual(set(cen["direct_callers"]), expected)
        self.assertEqual(cen["b2fdd4_direct_caller_count"], 2)
        self.assertEqual(set(cen["b2fdd4_callers"]), {"0x455B4A", "0x4577F0"})

    # -- B2887C gate -------------------------------------------------------
    def test_05_b2887c_high_byte_compare_site(self):
        self.assertEqual(self.ins(0xB288B6).mnemonic, "cmp")
        self.assertEqual(self.ins(0xB288B6).op_str, "r2, #0xc0")
        self.assertEqual(self.raw(0xB288B6, 2).hex(), "c02a")
        self.assertEqual(self.f["patch_sites"]["c2_b288b6"]["patched"], "e02a")
        # tail tst + shift + pl logic are present exactly as modelled
        self.assertEqual(self.ins(0xB288D6).mnemonic, "tst.w")
        self.assertEqual(self.ins(0xB288D6).op_str, "r1, #0xc000")
        self.assertEqual(self.ins(0xB288BA).op_str, "lo")
        self.assertEqual(self.ins(0xB288BC).op_str, "r5, #1")

    def _model(self, imm, b5d, b5c=0, b5e=0, b5f=0):
        """Pure re-derivation of B2887C for id 0xC932 from the decoded semantics."""
        high, low12 = 0xC9, 0x932
        r3 = 1 if low12 != 0xFFF else 0                      # cmp r3,#0xFFF ; movne
        r5 = 1 if high < imm else 0                          # cmp r2,#imm ; it lo ; movlo
        r0 = 1 if high >= 0x80 else 0                        # sxtb ; cmp #0 ; it lt ; movlt
        r0 = r0 & r5 & r3                                     # ands r0,r5 ; ands r0,r3
        word = b5c | (b5d << 8) | (b5e << 16) | (b5f << 24)   # lif[0x5C..0x5F]
        if (word & 0xC000) == 0:                              # tst #0xC000 ; beq accept
            return r0
        return r0 & (1 if ((word >> 13) & 1) == 0 else 0)     # lsls#0x12; it pl; movpl; ands

    def test_06_b2887c_stock_and_c1_reject_c932_by_high_byte(self):
        stock_imm = struct.unpack("<H", self.raw(0xB288B6, 2))[0] & 0xFF
        self.assertEqual(stock_imm, self.f["b2887c"]["stock_imm"])
        derived = [v for v in range(256) if self._model(stock_imm, v) == 0]
        self.assertEqual(derived, list(range(256)))
        self.assertEqual(self.f["b2887c"]["c932_stock_reject_set"], derived)
        self.assertEqual(self.f["b2887c"]["c932_c1_reject_set"], derived)

    def test_07_b2887c_c2_tail_truth_is_reproducible(self):
        c2_imm = struct.unpack("<H", bytes.fromhex("e02a"))[0] & 0xFF
        self.assertEqual(c2_imm, self.f["b2887c"]["c2_imm"])
        derived = [v for v in range(256) if self._model(c2_imm, v) == 0]
        self.assertEqual(derived, self.f["b2887c"]["c932_c2_reject_set"])
        self.assertEqual(256 - len(derived), self.f["b2887c"]["c932_c2_accept_count"])
        # exact character of the tail: reject iff bit5 set AND (bit6 or bit7) set
        expected = [v for v in range(256) if (v & 0x20) and (v & 0xC0)]
        self.assertEqual(derived, expected)
        # documented residual, not an absolute capability gate
        self.assertIn("bypass", self.f["b2887c"]["note"].lower())

    def test_08_b2887c_native_controls(self):
        self.assertEqual(self.f["b2887c"]["native_0x8051_zero_tail_c2"], 1)
        self.assertEqual(self.f["b2887c"]["native_0x1f73_zero_tail_c2"], 0)

    # -- 453820 extended-command mask -------------------------------------
    def test_09_453820_uses_declared_bits_and_stock_strip_table(self):
        self.assertEqual(self.ins(0x453820).mnemonic, "push")
        self.assertEqual(self.ins(0x453820).op_str, "{r4, r6, r7, lr}")
        self.assertEqual(self.ins(0x45382A).mnemonic, "cmp")
        self.assertEqual(self.ins(0x45382A).op_str, "r0, #2")
        self.assertEqual(self.ins(0x45382E).mnemonic, "bl")
        self.assertEqual(self.ins(0x45382E).op_str, "#0xb2fe16")
        self.assertEqual(self.ins(0x453852).mnemonic, "adr")  # mask table reference
        # mask table at 0x45386C is 01 00 00 ... -> flag==1 strips all but bit0 of byte0
        self.assertEqual(self.raw(0x45386C, 4).hex(), "01000000")

    # -- 554D54 floor flags + 0x300AF table -------------------------------
    def test_10_554d54_floor_flags_read_0x30_0x31_and_clamp_0x21(self):
        for key in ("f554d54_floor_a", "f554d54_floor_b"):
            joined = " | ".join(f"{i.mnemonic} {i.op_str}" for i in self.decode(key))
            self.assertIn("ldrb.w r0, [r4, #0x30]", joined)
            self.assertIn("[r4, #0x31]", joined)
            self.assertIn("#0x21", joined)  # 33-ms clamp constant
        self.assertEqual(self.f["floor_flags"]["at"], "0x554D54")
        self.assertIn("never 66", self.f["floor_flags"]["clamp"])

    def test_11_archived_table_invariants(self):
        t = self.f["table_0x300af"]
        self.assertEqual(t["record_sha256"],
                         "1af82f60b217e2756413ac44c9a5f0b2c90c2754d1199e878f4acf998508b112")
        self.assertEqual(t["row0"], {"Hi+_ms": [8, 8], "Hi_ms": [33, 33],
                                     "Mid_ms": [66, 66], "Lo_ms": [200, 200]})
        # 66 ms appears ONLY in the Mid pointer table (13C1280), never Hi+/Hi/Lo
        ptr = t["pointer_tables"]
        def table66(name):
            return [r for r in ptr[name] if r["byte"] == 66]
        self.assertEqual(len(table66("13C1280")), 2)
        for other in ("13C1260", "13C12A0", "13C1240"):
            self.assertEqual(table66(other), [])
        # Hi+ min-floor table is 8 ms for the live columns
        self.assertEqual([r["byte"] for r in ptr["13C1240"][:2]], [8, 8])

    # -- patch sites / provenance / residuals ----------------------------
    def test_12_patch_site_offsets_and_raw_bytes(self):
        c1 = self.f["patch_sites"]["c1_b2fe16"]
        self.assertEqual(c1["cp_offset"], f"0x{0xB2FE16 - BASE:08X}")
        self.assertEqual(c1["dirty_nor_sector"], "0x00C27000")
        self.assertEqual(c1["nor_raw_offsets"],
                         ["0x00C27E17", "0x00C27E16", "0x00C27E19", "0x00C27E18"])
        c2 = self.f["patch_sites"]["c2_b288b6"]
        self.assertEqual(c2["cp_offset"], f"0x{0xB288B6 - BASE:08X}")
        self.assertEqual(c2["dirty_nor_sector"], "0x00C20000")

    def test_13_sony_id_gates_do_not_feed_cadence(self):
        g = self.f["sony_id_gates"]
        self.assertFalse(g["feeds_554d54_directly"])
        self.assertEqual(set(g["B2887C"]["callers"]), {"0xB2E7B8", "0xB2E90E"})
        self.assertEqual(g["B28810"]["fn"], "0xB2E636")

    def test_14_explicit_open_residuals_and_nonclaims(self):
        res = " ".join(self.f["open_residuals"]).lower()
        self.assertIn("not imposed by 554d54", res)
        self.assertIn("b2887c tail bypass", res)
        non = " ".join(self.f["nonclaims"]).lower()
        self.assertIn("no hardware measurement", non)
        self.assertIn("does not prove", non)
        # provenance pins the exact read-only inputs
        self.assertEqual(self.f["provenance"]["custom_lut_sha256"],
                         "32d4395e125b421913316fadd834719fbc13016cc2bdbd9e0c15f32790b55a1c")
        self.assertEqual(self.f["provenance"]["stock_sha256"],
                         "5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe")


if __name__ == "__main__":
    unittest.main(verbosity=2)
