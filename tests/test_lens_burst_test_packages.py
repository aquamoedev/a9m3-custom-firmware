"""Offline regression for the Tier A / Tier B lens-burst test packages.

Covers the clean overlay builder in ``tools/build_lens_burst_test_packages.py``:
input validation, zero-overlap proof against the Custom-LUT CP diff, embedded
BUILD_ID preservation, exact Tier A/B patch bytes, bswap16 + 4 KiB dirty-sector
round-trip, protected-path guardrails, and the full Unicorn ARMv7 Thumb-2 gate
replay on the ACTUAL generated ``cpapp-b.bin`` images.

No camera, fastboot, SSH, network, or hardware access. All synthetic state.
The real ``output/lens-burst-test-packages/`` tree is never required: builds are
exercised through ``tempfile`` workspaces so the suite passes whether or not the
packages have been generated on disk.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent       # .../tests
ROOT = HERE.parent                            # repo root
for _p in (str(ROOT), str(ROOT / "tools"), str(HERE)):
    if _p not in __import__("sys").path:
        __import__("sys").path.insert(0, _p)

import build_lens_burst_test_packages as b  # noqa: E402

# Workspace-local scratch (the sandbox denies the interpreter writes to %TEMP%).
SCRATCH = ROOT / "build"
SCRATCH.mkdir(parents=True, exist_ok=True)

TIER_A = "tier-a-custom-lut-cadence-only"
TIER_B = "tier-b-custom-lut-cadence-plus-mask"
TIER_C1 = "tier-c1-custom-lut-b2fe16-native"
TIER_C2 = "tier-c2-custom-lut-b2fe16-plus-b2887c"
ALL_TIERS = (TIER_A, TIER_B, TIER_C1, TIER_C2)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tmpdir() -> tempfile.TemporaryDirectory:
    return tempfile.TemporaryDirectory(dir=str(SCRATCH), prefix="lb_test_")


# ============================================================================
# Pure, fast unit tests (no full build)
# ============================================================================
class BuilderPrimitiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = b.CUSTOM_LUT_CP.read_bytes()
        cls.stock = b.STOCK_CP.read_bytes()

    def test_geometry_constants(self):
        self.assertEqual(b.CP_LOAD_BASE, 0x108000)
        self.assertEqual(b.CP_SIZE, 20_872_312)
        self.assertEqual(b.OSPI_CP_OFFSET, 0x00200000)
        self.assertEqual(b.OSPI_SIZE, 0x04000000)
        self.assertEqual(b.SECTOR_SIZE, 0x1000)

    def test_bswap16_involution_and_known_vector(self):
        self.assertEqual(b.bswap16(bytes.fromhex("0ed1")), bytes.fromhex("d10e"))
        self.assertEqual(b.bswap16(b.bswap16(self.base)), self.base)
        with self.assertRaises(ValueError):
            b.bswap16(b"\x00\x01\x02")

    def test_input_validation_accepts_verified_and_rejects_tampered(self):
        b.validate_custom_lut(self.base)
        b.validate_stock(self.stock)
        self.assertEqual(_sha(self.base), b.EXPECTED_CUSTOM_SHA256)
        self.assertEqual(_sha(self.stock), b.EXPECTED_STOCK_SHA256)
        tampered = bytearray(self.base)
        tampered[0] ^= 0xFF
        with self.assertRaises(ValueError):
            b.validate_custom_lut(bytes(tampered))
        with self.assertRaises(ValueError):
            b.validate_stock(bytes(tampered))

    def test_embedded_build_id_offsets(self):
        self.assertEqual(b.build_id_offsets(self.base), [b.BUILD_ID_OFFSET])
        self.assertEqual(b.BUILD_ID_OFFSET, 0x10100)
        self.assertEqual(b.build_id_offsets(self.stock), [])  # absent in stock

    def test_patch_offsets_are_exact(self):
        self.assertEqual(b.patch_offsets(TIER_A), {0xA27C9C - 0x0, 0xA27C9D})
        self.assertEqual(b.patch_offsets(TIER_B),
                         {0xA27C9C, 0xA27C9D, 0x348A3E, 0x348A3F})

    def test_expected_stock_bytes_verbatim_in_base(self):
        off_a = 0xB2FC9C - b.CP_LOAD_BASE
        off_b = 0x450A3E - b.CP_LOAD_BASE
        self.assertEqual(self.base[off_a:off_a + 2], bytes.fromhex("0ed1"))
        self.assertEqual(self.base[off_b:off_b + 2], bytes.fromhex("10b1"))
        self.assertEqual(self.stock[off_a:off_a + 2], bytes.fromhex("0ed1"))
        self.assertEqual(self.stock[off_b:off_b + 2], bytes.fromhex("10b1"))
        b.assert_expected_bytes_present(self.base, b.TIERS[TIER_A]["patches"])
        b.assert_expected_bytes_present(self.base, b.TIERS[TIER_B]["patches"])

    def test_zero_overlap_proof_against_custom_lut_diff(self):
        custom_diff = set(b.diff_offsets(self.stock, self.base))
        # sanity: the Custom-LUT image really differs from stock
        self.assertGreater(len(custom_diff), 1000)
        b.assert_zero_overlap(custom_diff, b.patch_offsets(TIER_A))
        b.assert_zero_overlap(custom_diff, b.patch_offsets(TIER_B))
        self.assertEqual(custom_diff & b.patch_offsets(TIER_A), set())
        self.assertEqual(custom_diff & b.patch_offsets(TIER_B), set())

    def test_zero_overlap_guard_fails_closed_on_fake_collision(self):
        fake = set(b.diff_offsets(self.stock, self.base))
        fake.add(0xA27C9D)  # pretend this byte were a Custom-LUT diff
        with self.assertRaises(AssertionError):
            b.assert_zero_overlap(fake, b.patch_offsets(TIER_A))

    def test_apply_tier_a_changes_one_byte_only(self):
        tier_a = b.apply_patches(self.base, b.TIERS[TIER_A]["patches"])
        diff = b.diff_offsets(self.base, tier_a)
        self.assertEqual(diff, [0xA27C9D])
        off = 0xB2FC9C - b.CP_LOAD_BASE
        self.assertEqual(tier_a[off:off + 2], bytes.fromhex("0ee0"))
        self.assertEqual(tier_a[:off], self.base[:off])
        self.assertEqual(tier_a[off + 2:], self.base[off + 2:])

    def test_apply_tier_b_changes_three_bytes_and_build_id_preserved(self):
        tier_b = b.apply_patches(self.base, b.TIERS[TIER_B]["patches"])
        self.assertEqual(b.diff_offsets(self.base, tier_b), [0x348A3E, 0x348A3F, 0xA27C9D])
        off_b = 0x450A3E - b.CP_LOAD_BASE
        self.assertEqual(tier_b[off_b:off_b + 2], bytes.fromhex("02e0"))
        # Gate 2 instruction at 0x450A46 (cbz r2) must be untouched.
        g2 = 0x450A46 - b.CP_LOAD_BASE
        self.assertEqual(tier_b[g2:g2 + 2], self.base[g2:g2 + 2])
        # BUILD_ID identical at the same offset in base and both tiers.
        for img in (self.base, tier_b):
            self.assertEqual(img[0x10100:0x10110], bytes.fromhex(b.EXPECTED_BUILD_ID))
        self.assertEqual(b.build_id_offsets(tier_b), [0x10100])

    def test_apply_patches_rejects_wrong_expected_bytes(self):
        bad = [{"name": "bad", "va": 0xB2FC9C,
                "expected": "ffff", "patched": "0000"}]
        with self.assertRaises(ValueError):
            b.apply_patches(self.base, bad)

    # -- Tier C primitives -------------------------------------------------
    def test_patch_offsets_tier_c_are_exact(self):
        self.assertEqual(b.patch_offsets(TIER_C1), set(range(0xA27E16, 0xA27E16 + 4)))
        self.assertEqual(b.patch_offsets(TIER_C2),
                         set(range(0xA27E16, 0xA27E16 + 4)) | {0xA208B6, 0xA208B7})

    def test_expected_stock_bytes_tier_c_verbatim_in_base(self):
        off = 0xB2FE16 - b.CP_LOAD_BASE
        self.assertEqual(self.base[off:off + 4], bytes.fromhex("41f22830"))
        self.assertEqual(self.stock[off:off + 4], bytes.fromhex("41f22830"))
        off2 = 0xB288B6 - b.CP_LOAD_BASE
        self.assertEqual(self.base[off2:off2 + 2], bytes.fromhex("c02a"))
        self.assertEqual(self.stock[off2:off2 + 2], bytes.fromhex("c02a"))
        b.assert_expected_bytes_present(self.base, b.TIERS[TIER_C1]["patches"])
        b.assert_expected_bytes_present(self.base, b.TIERS[TIER_C2]["patches"])

    def test_zero_overlap_proof_tier_c(self):
        custom_diff = set(b.diff_offsets(self.stock, self.base))
        for tier in (TIER_C1, TIER_C2):
            self.assertEqual(custom_diff & b.patch_offsets(tier), set())
            b.assert_zero_overlap(custom_diff, b.patch_offsets(tier))

    def test_apply_tier_c1_changes_four_bytes_one_sector(self):
        img = b.apply_patches(self.base, b.TIERS[TIER_C1]["patches"])
        self.assertEqual(b.diff_offsets(self.base, img),
                         [0xA27E16, 0xA27E17, 0xA27E18, 0xA27E19])
        off = 0xB2FE16 - b.CP_LOAD_BASE
        self.assertEqual(img[off:off + 4], bytes.fromhex("00207047"))
        self.assertEqual(b.build_id_offsets(img), [0x10100])
        self.assertEqual(b.diff_summary(self.base, img)["nor_sector_files"],
                         ["nor_00c27000.bin"])

    def test_apply_tier_c2_changes_five_bytes_two_sectors(self):
        img = b.apply_patches(self.base, b.TIERS[TIER_C2]["patches"])
        self.assertEqual(sorted(b.diff_offsets(self.base, img)),
                         [0xA208B6, 0xA27E16, 0xA27E17, 0xA27E18, 0xA27E19])
        off2 = 0xB288B6 - b.CP_LOAD_BASE
        self.assertEqual(img[off2:off2 + 2], bytes.fromhex("e02a"))
        self.assertEqual(b.diff_summary(self.base, img)["nor_sector_files"],
                         ["nor_00c20000.bin", "nor_00c27000.bin"])
        # C2 is C1 plus exactly the single B288B6 high-byte widen.
        c1 = b.apply_patches(self.base, b.TIERS[TIER_C1]["patches"])
        self.assertEqual(b.diff_offsets(c1, img), [0xA208B6])



# ============================================================================
# Build + on-disk round-trip (tempfile workspace, no replay)
# ============================================================================
class PackageBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = _tmpdir()
        cls.root = Path(cls.td.name) / "pkgs"
        cls.result = b.build_all(cls.root, force=True, verify_replay=False)
        cls.manifests = {
            tier: json.loads((cls.root / tier / "manifest.json").read_text())
            for tier in ALL_TIERS
        }

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_expected_files_exist_with_sizes(self):
        for tier in (TIER_A, TIER_B):
            d = self.root / tier
            self.assertEqual((d / "cpapp-b.bin").stat().st_size, b.CP_SIZE)
            self.assertEqual((d / "cpapp-b.ospi-bswap16.bin").stat().st_size, b.CP_SIZE)
            self.assertTrue((d / "manifest.json").is_file())
            self.assertTrue((d / "SHA256SUMS.txt").is_file())
            self.assertTrue((d / "nor-delta-vs-custom-lut").is_dir())
            self.assertTrue((d / "nor-delta-vs-stock").is_dir())

    def test_bswap16_and_sector_roundtrip_from_disk(self):
        for tier in (TIER_A, TIER_B):
            d = self.root / tier
            cp = (d / "cpapp-b.bin").read_bytes()
            ospi = (d / "cpapp-b.ospi-bswap16.bin").read_bytes()
            self.assertEqual(b.bswap16(cp), ospi)
            for sub in ("nor-delta-vs-custom-lut", "nor-delta-vs-stock"):
                files = sorted((d / sub).glob("nor_*.bin"))
                self.assertTrue(files)
                for f in files:
                    data = f.read_bytes()
                    self.assertEqual(len(data), b.SECTOR_SIZE)
                    nor_off = int(f.stem[4:], 16)
                    cp_off = nor_off - b.OSPI_CP_OFFSET
                    self.assertEqual(data, ospi[cp_off:cp_off + b.SECTOR_SIZE], f.name)

    def test_dirty_sector_sets_match_recomputed_diff(self):
        base = b.CUSTOM_LUT_CP.read_bytes()
        stock = b.STOCK_CP.read_bytes()
        for tier in (TIER_A, TIER_B):
            d = self.root / tier
            cp = (d / "cpapp-b.bin").read_bytes()
            exp_custom = set(b.diff_summary(base, cp)["nor_sector_files"])
            got_custom = {f.name for f in (d / "nor-delta-vs-custom-lut").glob("nor_*.bin")}
            self.assertEqual(exp_custom, got_custom)
            exp_stock = set(b.diff_summary(stock, cp)["nor_sector_files"])
            got_stock = {f.name for f in (d / "nor-delta-vs-stock").glob("nor_*.bin")}
            self.assertEqual(exp_stock, got_stock)

    def test_sha256sums_entries_all_match(self):
        for tier in (TIER_A, TIER_B):
            d = self.root / tier
            listed = {}
            for line in (d / "SHA256SUMS.txt").read_text().splitlines():
                if line.strip():
                    digest, rel = line.split("  ", 1)
                    listed[rel] = digest
            self.assertIn("cpapp-b.bin", listed)
            self.assertIn("cpapp-b.ospi-bswap16.bin", listed)
            for rel, digest in listed.items():
                self.assertEqual(_sha((d / rel).read_bytes()), digest, rel)
            # every nor_*.bin on disk must be covered
            for sub in ("nor-delta-vs-custom-lut", "nor-delta-vs-stock"):
                for f in (d / sub).glob("nor_*.bin"):
                    self.assertIn(f"{sub}/{f.name}", listed)

    def test_manifest_core_claims(self):
        for tier in (TIER_A, TIER_B):
            man = self.manifests[tier]
            self.assertIs(man["hardware_ready"], False)
            self.assertTrue(man["experimental"])
            self.assertEqual(man["embedded_build_id"]["value"], b.EXPECTED_BUILD_ID)
            self.assertTrue(man["embedded_build_id"]["preserved_identical"])
            self.assertEqual(man["zero_overlap_proof"]["intersection"], [])
            self.assertTrue(man["zero_overlap_proof"]["passed"])
            self.assertEqual(man["inputs"]["custom_lut_base"]["sha256"],
                             b.EXPECTED_CUSTOM_SHA256)
            self.assertEqual(man["inputs"]["stock_reference"]["sha256"],
                             b.EXPECTED_STOCK_SHA256)
        # Tier A: 1 changed byte vs base, 1 dirty sector vs base.
        self.assertEqual(self.manifests[TIER_A]["diff_vs_custom_lut"]["changed_byte_count"], 1)
        self.assertEqual(self.manifests[TIER_A]["diff_vs_custom_lut"]["nor_sector_files"],
                         ["nor-delta-vs-custom-lut/nor_00c27000.bin"])
        # Tier B: 3 changed bytes vs base, 2 dirty sectors vs base.
        self.assertEqual(self.manifests[TIER_B]["diff_vs_custom_lut"]["changed_byte_count"], 3)
        self.assertEqual(self.manifests[TIER_B]["diff_vs_custom_lut"]["nor_sector_files"],
                         ["nor-delta-vs-custom-lut/nor_00548000.bin",
                          "nor-delta-vs-custom-lut/nor_00c27000.bin"])

    def test_tier_b_is_tier_a_plus_gate1_edit_only(self):
        a = (self.root / TIER_A / "cpapp-b.bin").read_bytes()
        bb = (self.root / TIER_B / "cpapp-b.bin").read_bytes()
        # Only difference between A and B is the 0x450A3E Gate-1 instruction.
        self.assertEqual(b.diff_offsets(a, bb), [0x348A3E, 0x348A3F])
        # Both share the Tier A cadence edit.
        off = 0xB2FC9C - b.CP_LOAD_BASE
        self.assertEqual(a[off:off + 2], bytes.fromhex("0ee0"))
        self.assertEqual(bb[off:off + 2], bytes.fromhex("0ee0"))

    def test_tier_c_end_to_end_files_and_bswap16(self):
        for tier in (TIER_C1, TIER_C2):
            d = self.root / tier
            self.assertEqual((d / "cpapp-b.bin").stat().st_size, b.CP_SIZE)
            self.assertEqual((d / "cpapp-b.ospi-bswap16.bin").stat().st_size, b.CP_SIZE)
            cp = (d / "cpapp-b.bin").read_bytes()
            ospi = (d / "cpapp-b.ospi-bswap16.bin").read_bytes()
            self.assertEqual(b.bswap16(cp), ospi)
            # BUILD_ID preserved in the actual on-disk image
            self.assertEqual(cp[0x10100:0x10110], bytes.fromhex(b.EXPECTED_BUILD_ID))
            for sub in ("nor-delta-vs-custom-lut", "nor-delta-vs-stock"):
                files = sorted((d / sub).glob("nor_*.bin"))
                self.assertTrue(files, f"{tier}/{sub} empty")
                for f in files:
                    data = f.read_bytes()
                    self.assertEqual(len(data), b.SECTOR_SIZE)
                    nor_off = int(f.stem[4:], 16)
                    cp_off = nor_off - b.OSPI_CP_OFFSET
                    self.assertEqual(data, ospi[cp_off:cp_off + b.SECTOR_SIZE], f.name)

    def test_tier_c_manifest_counts_and_sectors(self):
        self.assertEqual(self.manifests[TIER_C1]["diff_vs_custom_lut"]["changed_byte_count"], 4)
        self.assertEqual(self.manifests[TIER_C1]["diff_vs_custom_lut"]["nor_sector_files"],
                         ["nor-delta-vs-custom-lut/nor_00c27000.bin"])
        self.assertEqual(self.manifests[TIER_C2]["diff_vs_custom_lut"]["changed_byte_count"], 5)
        self.assertEqual(self.manifests[TIER_C2]["diff_vs_custom_lut"]["nor_sector_files"],
                         ["nor-delta-vs-custom-lut/nor_00c20000.bin",
                          "nor-delta-vs-custom-lut/nor_00c27000.bin"])
        for tier in (TIER_C1, TIER_C2):
            man = self.manifests[tier]
            self.assertIs(man["hardware_ready"], False)
            self.assertTrue(man["tier_c1_included"])
            self.assertTrue(man["embedded_build_id"]["preserved_identical"])
            self.assertEqual(man["zero_overlap_proof"]["intersection"], [])
            self.assertTrue(man["zero_overlap_proof"]["passed"])
            self.assertEqual(man["b2fe16_native_path"]["direct_caller_count"], 13)

    def test_tier_c_dirty_sector_sets_match_recomputed(self):
        base = b.CUSTOM_LUT_CP.read_bytes()
        stock = b.STOCK_CP.read_bytes()
        for tier in (TIER_C1, TIER_C2):
            d = self.root / tier
            cp = (d / "cpapp-b.bin").read_bytes()
            exp_custom = set(b.diff_summary(base, cp)["nor_sector_files"])
            got_custom = {f.name for f in (d / "nor-delta-vs-custom-lut").glob("nor_*.bin")}
            self.assertEqual(exp_custom, got_custom)
            exp_stock = set(b.diff_summary(stock, cp)["nor_sector_files"])
            got_stock = {f.name for f in (d / "nor-delta-vs-stock").glob("nor_*.bin")}
            self.assertEqual(exp_stock, got_stock)

    def test_tier_c_sha256sums_entries_all_match(self):
        for tier in (TIER_C1, TIER_C2):
            d = self.root / tier
            listed = {}
            for line in (d / "SHA256SUMS.txt").read_text().splitlines():
                if line.strip():
                    digest, rel = line.split("  ", 1)
                    listed[rel] = digest
            for rel, digest in listed.items():
                self.assertEqual(_sha((d / rel).read_bytes()), digest, rel)
            for sub in ("nor-delta-vs-custom-lut", "nor-delta-vs-stock"):
                for f in (d / sub).glob("nor_*.bin"):
                    self.assertIn(f"{sub}/{f.name}", listed)

    def test_tier_c2_is_c1_plus_one_byte(self):
        c1 = (self.root / TIER_C1 / "cpapp-b.bin").read_bytes()
        c2 = (self.root / TIER_C2 / "cpapp-b.bin").read_bytes()
        self.assertEqual(b.diff_offsets(c1, c2), [0xA208B6])
        self.assertEqual(c2[0xA208B6:0xA208B8], bytes.fromhex("e02a"))
        self.assertEqual(c1[0xA208B6:0xA208B8], bytes.fromhex("c02a"))

    def test_verify_package_detects_corruption(self):
        td = _tmpdir()
        try:
            dst = Path(td.name) / ("copy_" + TIER_A)
            shutil.copytree(self.root / TIER_A, dst)
            # Corrupt one exported sector; verify_package must fail closed.
            sector = sorted((dst / "nor-delta-vs-stock").glob("nor_*.bin"))[0]
            data = bytearray(sector.read_bytes())
            data[0] ^= 0xFF
            sector.write_bytes(bytes(data))
            with self.assertRaises(AssertionError):
                b.verify_package(dst)
        finally:
            td.cleanup()


# ============================================================================
# Protected-path / existing-dir guardrails (fast)
# ============================================================================
class BuildGuardTests(unittest.TestCase):
    def test_refuse_outside_allowed_root(self):
        with _tmpdir() as tmp:
            outside = Path(tmp) / "outside"
            # default allowed_root = output/lens-burst-test-packages
            with self.assertRaises(ValueError):
                b.build(outside / TIER_A, TIER_A)

    def test_refuse_protected_directories(self):
        protected = [
            ROOT / "output/pre-clut-backup/_lb_probe",
            ROOT / "output/research/_lb_probe",
            ROOT / "output/live-backup/_lb_probe",
            ROOT / "output/photo-look-experimental/_lb_probe",
            ROOT / "output/fastboot-flash/_lb_probe",
            ROOT / "tmp/_lb_probe",
            ROOT / "ssh-channel/_lb_probe",
        ]
        for path in protected:
            with self.subTest(path=str(path)):
                with self.assertRaises(ValueError):
                    b.build(path / TIER_A, TIER_A, allowed_root=ROOT)
        # nothing was created
        for path in protected:
            self.assertFalse(path.exists())

    def test_refuse_existing_dir_without_force_then_allow_force(self):
        with _tmpdir() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            pkg = root / TIER_A
            pkg.mkdir()
            with self.assertRaises(FileExistsError):
                b.build(pkg, TIER_A, allowed_root=root)
            man = b.build(pkg, TIER_A, force=True, allowed_root=root)
            self.assertEqual(man["package"], TIER_A)
            self.assertTrue((pkg / "cpapp-b.bin").is_file())

    def test_build_all_refuses_protected_root(self):
        with self.assertRaises(ValueError):
            b.build_all(ROOT / "output/research/_lb_probe", force=True, verify_replay=False)


# ============================================================================
# Full Unicorn gate replay on the ACTUAL generated package images
# ============================================================================
class ReplayGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = _tmpdir()
        cls.root = Path(cls.td.name) / "replay_pkgs"
        # Build real packages to disk, then replay the exact bytes read back.
        b.build_all(cls.root, force=True, verify_replay=False)
        cls.base = b.CUSTOM_LUT_CP.read_bytes()
        cls.tier_a = (cls.root / TIER_A / "cpapp-b.bin").read_bytes()
        cls.tier_b = (cls.root / TIER_B / "cpapp-b.bin").read_bytes()
        cls.tier_c1 = (cls.root / TIER_C1 / "cpapp-b.bin").read_bytes()
        cls.tier_c2 = (cls.root / TIER_C2 / "cpapp-b.bin").read_bytes()
        cls.report = b.replay_gates({
            "custom_lut_base": cls.base,
            "tierA": cls.tier_a,
            "tierB": cls.tier_b,
        })
        cls.replay_c = b.replay_tier_c({
            "custom_lut_base": cls.base,
            "tierC1": cls.tier_c1,
            "tierC2": cls.tier_c2,
        })

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_build_id_preserved_in_actual_images(self):
        bid = bytes.fromhex(b.EXPECTED_BUILD_ID)
        for img in (self.base, self.tier_a, self.tier_b):
            self.assertEqual(img[0x10100:0x10110], bid)

    def test_classifier_cadence_gate(self):
        rep = self.report
        self.assertEqual(rep["custom_lut_base"]["classifier"], {"flag": 1, "predicate": 0})
        self.assertEqual(rep["tierA"]["classifier"], {"flag": 1, "predicate": 1})
        self.assertEqual(rep["tierB"]["classifier"], {"flag": 1, "predicate": 1})

    def test_cadence_hiplus_interval_and_mode(self):
        rep = self.report
        self.assertEqual(rep["custom_lut_base"]["cadence_hiplus"],
                         {"interval_ms": 33, "queued_sequencer_mode": 1})
        self.assertEqual(rep["tierA"]["cadence_hiplus"],
                         {"interval_ms": 8, "queued_sequencer_mode": 2})
        self.assertEqual(rep["tierB"]["cadence_hiplus"],
                         {"interval_ms": 8, "queued_sequencer_mode": 2})

    def test_stock_flagged_command_mask_preserved_in_base_and_tier_a(self):
        rep = self.report
        for name in ("custom_lut_base", "tierA"):
            self.assertEqual(rep[name]["commands_c932"]["count"], 66)
            self.assertFalse(rep[name]["commands_c932"]["has_0x4a"])
        # Tier B admits 99 with a full declared vector, including 0x4A.
        self.assertEqual(rep["tierB"]["commands_c932"]["count"], 99)
        self.assertTrue(rep["tierB"]["commands_c932"]["has_0x4a"])

    def test_hypothesis_a_and_b_support_vectors(self):
        rep = self.report
        # Custom-LUT base and Tier A keep the flagged strip: 0x4A is not admitted
        # even when the lens declares it.
        for name in ("custom_lut_base", "tierA"):
            self.assertEqual(rep[name]["hypothesis_a_declares_4a"]["support_0x4a"], 0)
            self.assertEqual(rep[name]["hypothesis_b_lacks_4a"]["support_0x4a"], 0)
        # Tier B: Hyp A admits 0x4A (support==1) but Hyp B does not (support==0).
        self.assertEqual(rep["tierB"]["hypothesis_a_declares_4a"]["support_0x4a"], 1)
        self.assertEqual(rep["tierB"]["hypothesis_b_lacks_4a"]["support_0x4a"], 0)

    def test_hypothesis_a_models_fast_non_stripped_wait_path(self):
        a = self.report["tierB"]["wait_c932"]["A_declares_4a"]
        self.assertEqual(a["supported_4a"], 1)
        self.assertEqual(a["opcode"], 0x4A)
        self.assertEqual(a["exclusion_q8"], 0)  # no strip delay

    def test_hypothesis_b_matches_low_capability_sony_control(self):
        b_row = self.report["tierB"]["wait_c932"]["B_lacks_4a"]
        control = self.report["custom_lut_base"]["native_sony_0x1f73"]["wait"]
        self.assertEqual(b_row["supported_4a"], 0)
        self.assertEqual(b_row["opcode"], 0x34)
        self.assertEqual(b_row["exclusion_q8"], 8448)
        self.assertEqual(b_row["opcode"], control["opcode"])
        self.assertEqual(b_row["exclusion_q8"], control["exclusion_q8"])

    def test_empty_lif_declaration_admits_no_capability_commands(self):
        # Only command 1 is the fixed invariant identity slot (`cmp r4,#1`);
        # every capability-derived slot (2..255) is rejected => zero fabrication.
        for name in ("custom_lut_base", "tierA", "tierB"):
            admitted = self.report[name]["empty_lif_admitted"]
            self.assertEqual(admitted, [1], name)
            self.assertEqual([c for c in admitted if c != 1], [], name)

    def test_native_sony_unflagged_lens_unchanged(self):
        rep = self.report
        baseline = rep["custom_lut_base"]["native_sony_0x1f73"]
        self.assertEqual(baseline["command_count"], 99)
        self.assertEqual(baseline["wait"]["opcode"], 0x34)
        self.assertEqual(baseline["wait"]["exclusion_q8"], 8448)
        for name in ("tierA", "tierB"):
            self.assertEqual(rep[name]["native_sony_0x1f73"], baseline, name)

    # -- Tier C Unicorn replay (on the actual generated images) -----------
    @staticmethod
    def _b2887c_model(imm, b5d):
        high, low12 = 0xC9, 0x932
        r3 = 1 if low12 != 0xFFF else 0
        r5 = 1 if high < imm else 0
        r0 = 1 if high >= 0x80 else 0
        r0 = r0 & r5 & r3
        word = b5d << 8
        if (word & 0xC000) == 0:
            return r0
        return r0 & (1 if ((word >> 13) & 1) == 0 else 0)

    def test_tier_c_build_id_preserved(self):
        bid = bytes.fromhex(b.EXPECTED_BUILD_ID)
        for img in (self.tier_c1, self.tier_c2):
            self.assertEqual(img[0x10100:0x10110], bid)

    def test_tier_c_b2fe16_returns_zero_even_with_cached_flag_one(self):
        # base (stock reader) sees flag=1; both C tiers force 0 regardless.
        self.assertEqual(self.replay_c["custom_lut_base"]["b2fe16_result_with_cached_flag_1"], 1)
        for name in ("tierC1", "tierC2"):
            self.assertEqual(self.replay_c[name]["b2fe16_result_with_cached_flag_1"], 0, name)
            self.assertEqual(self.replay_c[name]["classifier"]["predicate"], 1, name)

    def test_tier_c_cadence_and_commands(self):
        for name in ("tierC1", "tierC2"):
            r = self.replay_c[name]
            self.assertEqual(r["cadence_hiplus"],
                             {"interval_ms": 8, "queued_sequencer_mode": 2}, name)
            self.assertEqual(r["commands_c932"]["count"], 99, name)
            self.assertTrue(r["commands_c932"]["has_0x4a"], name)
            self.assertEqual(r["hypothesis_a_declares_4a"]["support_0x4a"], 1, name)
            self.assertEqual(r["hypothesis_b_lacks_4a"]["support_0x4a"], 0, name)
            self.assertEqual(r["empty_lif_admitted"], [1], name)
        # base keeps the stock flagged strip
        base = self.replay_c["custom_lut_base"]
        self.assertEqual(base["commands_c932"]["count"], 66)
        self.assertFalse(base["commands_c932"]["has_0x4a"])

    def test_tier_c_453820_uses_declared_bits_not_strip(self):
        base = self.replay_c["custom_lut_base"]
        c1 = self.replay_c["tierC1"]
        # idx64 declared 0xFF: stock flag=1 strips via 0x45386C -> 0; flag=0 -> 1.
        self.assertEqual(base["ext453820_idx64_declared_0xff"], 0)
        self.assertEqual(c1["ext453820_idx64_declared_0xff"], 1)
        self.assertEqual(c1["ext453820_idx0_declared_0x01"], 1)

    def test_tier_c_packet_preserves_capability_bits(self):
        pkt = self.replay_c["tierC1"]["packet_with_flag1"]
        self.assertEqual(len(pkt), 17)
        self.assertEqual(pkt[3] & 0x1C, 0x1C)   # byte3 capability bits retained
        self.assertEqual(pkt[4] & 0x01, 0x01)   # byte4 bit0 retained
        self.assertEqual(pkt[10] & 0x06, 0x06)  # byte10 bits retained
        self.assertEqual(self.replay_c["tierC2"]["packet_with_flag1"], pkt)

    def test_tier_c_b2887c_c1_rejects_c2_evaluates_tail(self):
        # C1 keeps the 0xC0 high-byte compare -> 0xC932 always rejected.
        self.assertEqual(self.replay_c["tierC1"]["b2887c_c932_zero_tail"], 0)
        self.assertEqual(len(self.replay_c["tierC1"]["b2887c_c932_lif_5d_reject_set"]), 256)
        # C2 widens to 0xE0; result is a real function of lif[0x5D] bits 5/6/7.
        c2 = self.replay_c["tierC2"]
        self.assertEqual(c2["b2887c_c932_zero_tail"], 1)
        derived = [v for v in range(256) if self._b2887c_model(0xE0, v) == 0]
        self.assertEqual(derived, c2["b2887c_c932_lif_5d_reject_set"])
        self.assertEqual(derived, [v for v in range(256) if (v & 0x20) and (v & 0xC0)])
        self.assertEqual(c2["b2887c_c932_lif_5d_accept_count"], 256 - len(derived))

    def test_tier_c_native_sony_controls_unchanged(self):
        for name in ("custom_lut_base", "tierC1", "tierC2"):
            r = self.replay_c[name]
            self.assertEqual(r["b2887c_native_0x8051_zero_tail"], 1, name)
            self.assertEqual(r["b2887c_native_0x1f73_zero_tail"], 0, name)
            self.assertEqual(r["native_sony_0x1f73"]["command_count"], 99, name)
            self.assertEqual(r["native_sony_0x1f73"]["wait"]["opcode"], 0x34, name)
            self.assertEqual(r["native_sony_0x1f73"]["wait"]["exclusion_q8"], 8448, name)



if __name__ == "__main__":
    unittest.main(verbosity=2)
