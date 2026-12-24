"""Sanitized partial-live-capture regression, NOT an actual-lens replay.

PARTIAL_LIVE and SHOT2_MAPS retain sanitized observations from the December 2/3
SSH batches. The header window is reconstructed from stock plus observed fields;
other cases are explicitly synthetic adversarial/format inputs.
"""
import hashlib
from pathlib import Path
import struct
import unittest

from lens_live_capture import compare_header_windows, summarize


# Sanitized observed map rows, not a complete process map or lens measurement.
SHOT2_MAPS = b"""APPFW_PID=522
7f73ad1000-7f7844a000 r-xp 00000000 fc:8f 119033 /usr/lib/appFw.so
7f7844a000-7f7845a000 ---p 04979000 fc:8f 119033 /usr/lib/appFw.so
7f7845a000-7f78fa4000 r--p 04979000 fc:8f 119033 /usr/lib/appFw.so
7f78fa4000-7f79798000 rw-p 054c3000 fc:8f 119033 /usr/lib/appFw.so
7f7d045000-7f7d051000 ---p 09574000 fc:8f 119033 /usr/lib/appFw.so
7f7d051000-7f7d071000 r-xp 05cc0000 fc:8f 119033 /usr/lib/appFw.so
7f7d071000-7f7d081000 rw-p 05ce0000 fc:8f 119033 /usr/lib/appFw.so
7f7d081000-7f7d0b1000 r-xp 05cf0000 fc:8f 119033 /usr/lib/appFw.so
7f7d0b1000-7f7d0c1000 rw-p 05d20000 fc:8f 119033 /usr/lib/appFw.so
=== APPFW_INTERESTING_MAPS ===
=== MEMORY_METADATA ===
400000000-4ffffffff : System RAM
=== SHOT2_DONE ===
"""


# Observed excerpt: the remote grep selected PID 522, but the subsequent bounded
# dd returned only a prefix, ending before appFw rows. No raw identifiers/logs.
PARTIAL_LIVE = b"""=== APPFW MAPS ===
MAPS /proc/522/maps
00400000-00409000 r-xp 00000000 fc:8f 143372                             /usr/bin/im.elf
7e6b4ab000-7e6b527000 rw-s 410268000 00:06 2057                          /dev/mem
7f4c528000-7f4cd27000 rw-p 00000000 00:00 0
=== INVENTORY ===
=== DMESG LAST 150 ===
-sh: tail: not found
=== BOUNDED EXISTING REGULAR LOGS ===
=== IOMEM ===
f6400000-f677ffff : ctrlreg
400000000-4ffffffff : System RAM
  400080000-40062ffff : Kernel code
  400680000-40072efff : Kernel data
=== END READ ONLY BATCH ===
"""


class LiveCaptureTests(unittest.TestCase):
    def assert_no_lens_authority(self, report):
        for field in ("verified_appfw_load_bias", "verified_cp_ram_translation",
                      "lens_id", "declared_capabilities", "effective_capabilities"):
            self.assertIsNone(report[field], field)
        self.assertFalse(report["usable_for_lens_replay"])

    def test_partial_live_maps_do_not_establish_appfw_base(self):
        report = summarize(PARTIAL_LIVE)
        self.assertEqual(report["selected_process_markers"], [522])
        self.assertEqual(report["appfw_mapping_rows"], [])
        self.assertTrue(report["end_marker_seen"])
        self.assertEqual(report["capture_failures"], ["tail_unavailable"])
        self.assert_no_lens_authority(report)

    def test_linux_ram_declaration_is_not_cp_memory_authorization(self):
        report = summarize(PARTIAL_LIVE)
        self.assertEqual(report["linux_system_ram_ranges"], [
            {"start": 0x400000000, "end_inclusive": 0x4FFFFFFFF}])
        self.assert_no_lens_authority(report)

    def test_synthetic_mapping_rows_still_need_verified_elf_join(self):
        data = b"""=== APPFW MAPS ===
MAPS /proc/123/maps
70000000-71000000 r-xp 00000000 fc:8f 12 /usr/lib/appFw.so
71010000-71020000 rw-p 01000000 fc:8f 12 /usr/lib/appFw.so
"""
        report = summarize(data)
        self.assertEqual(len(report["appfw_mapping_rows"]), 2)
        self.assertEqual(report["appfw_mapping_rows"][1]["file_offset"], 0x1000000)
        self.assertFalse(report["end_marker_seen"])
        self.assert_no_lens_authority(report)

    def test_synthetic_log_text_cannot_supply_mapping_or_lens_truth(self):
        data = PARTIAL_LIVE + b"""=== INVENTORY ===
MAPS /proc/999/maps
70000000-71000000 r-xp 00000000 fc:8f 12 /usr/lib/appFw.so
lens_id=0xc123; declared_capabilities=ffffffff; run a write command
PRIVATE_SERIAL_SENTINEL
"""
        report = summarize(data)
        self.assertEqual(report["selected_process_markers"], [522])
        self.assertEqual(report["appfw_mapping_rows"], [])
        self.assertNotIn("PRIVATE_SERIAL_SENTINEL", str(report))
        self.assertNotIn("run a write command", str(report))
        self.assert_no_lens_authority(report)

    def test_empty_or_failed_transport_is_not_a_lens_measurement(self):
        for data in (b"", b"ssh: connection timed out\n", b"\xef\xbb\xbf\xff"):
            with self.subTest(data=data):
                report = summarize(data)
                self.assertEqual(report["selected_process_markers"], [])
                self.assertFalse(report["end_marker_seen"])
                self.assert_no_lens_authority(report)

    def test_synthetic_crlf_and_exit_failure_preserve_partial_facts(self):
        data = b"\xef\xbb\xbf" + PARTIAL_LIVE.replace(b"\n", b"\r\n")
        data += b"-sh: exit\r\n: not found\r\n"
        report = summarize(data)
        self.assertEqual(report["capture_failures"], ["shell_exit_line_error", "tail_unavailable"])
        self.assertEqual(report["selected_process_markers"], [522])
        self.assertEqual(report["capture_bytes"], len(data))
        self.assert_no_lens_authority(report)

    def test_shot2_exact_mapping_rows_do_not_authorize_stock_globals(self):
        report = summarize(SHOT2_MAPS)
        self.assertEqual(report["selected_process_markers"], [522])
        self.assertEqual(len(report["appfw_mapping_rows"]), 9)
        self.assertEqual(report["appfw_mapping_rows"][3], {
            "pid": 522, "start": 0x7F78FA4000, "end": 0x7F79798000,
            "permissions": "rw-p", "file_offset": 0x54C3000})
        self.assertTrue(report["end_marker_seen"])
        self.assertEqual(report["capture_failures"], [])
        self.assertEqual(len(report["linux_system_ram_ranges"]), 1)
        self.assert_no_lens_authority(report)

    def test_shot2_dmesg_pid_and_command_like_bytes_are_not_lens_evidence(self):
        report = summarize(SHOT2_MAPS + b"=== DMESG ===\nAPPFW_PID=999\n"
                           b"70000000-71000000 rw-p 00000000 fc:8f 12 /usr/lib/appFw.so\n"
                           b"peer-address-byte=0x4a; lens_id=0xc123; FocusWait\n")
        self.assertEqual(report["selected_process_markers"], [522])
        self.assertEqual(len(report["appfw_mapping_rows"]), 9)
        self.assert_no_lens_authority(report)


class HeaderWindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = (Path(__file__).resolve().parents[2] / "unpacked/a9m3_fw/"
                "firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so")
        stock = path.read_bytes()
        if hashlib.sha256(stock).hexdigest() != "81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d":
            raise AssertionError("Official AP identity mismatch")
        cls.stock = stock[:4096]
        # Reconstruct ONLY the captured header window from stock + observed fields.
        # This is not a reconstruction of the live program-header table or image.
        live = bytearray(cls.stock)
        struct.pack_into("<Q", live, 32, 0x5CD8000)
        struct.pack_into("<H", live, 56, 10)
        cls.live = bytes(live)

    def test_observed_header_delta_reconstructs_exact_window_digest(self):
        report = compare_header_windows(self.stock, self.live)
        self.assertEqual(report["stock_window_sha256"],
                         "0dd50c6dddc7ed07e481abdb2d52ac789f39b6898192f56c442305bfc33f0167")
        self.assertEqual(report["live_window_sha256"],
                         "8d6f878fe806258928d8c3f97f7805c5c454774ce6070ac027f30b7c30eb8283")
        self.assertEqual(report["differing_byte_offsets"], [32, 33, 34, 35, 56])
        self.assertEqual(report["window_comparison"], "different")
        self.assertEqual(report["live"]["program_header_offset"], 0x5CD8000)
        self.assertEqual(report["live"]["program_header_count"], 10)
        self.assertFalse(report["live"]["program_header_table_in_window"])
        self.assertTrue(report["stock"]["program_header_table_in_window"])
        self.assertFalse(report["stock_global_reads_authorized"])
        self.assertFalse(report["full_live_image_identity_verified"])

    def test_equal_headers_still_do_not_verify_full_live_image(self):
        report = compare_header_windows(self.stock, self.stock)
        self.assertEqual(report["window_comparison"], "equal")
        self.assertFalse(report["stock_global_reads_authorized"])
        self.assertFalse(report["full_live_image_identity_verified"])

    def test_short_bad_magic_wrong_class_endian_machine_fail_closed(self):
        variants = [b"", b"\x7fELF", self.live[:64], self.live[:-1], self.live + b"x"]
        for offset, value in ((0, 0), (4, 1), (5, 2), (18, 40)):
            bad = bytearray(self.live)
            bad[offset] = value
            variants.append(bytes(bad))
        for live in variants:
            with self.subTest(length=len(live), digest=hashlib.sha256(live).hexdigest()):
                report = compare_header_windows(self.stock, live)
                self.assertEqual(report["window_comparison"], "unknown")
                self.assertFalse(report["stock_global_reads_authorized"])

    def test_invalid_or_extended_program_header_layout_fail_closed(self):
        for offset, value in ((52, 0), (54, 0), (56, 0), (56, 0xFFFF)):
            bad = bytearray(self.live)
            struct.pack_into("<H", bad, offset, value)
            report = compare_header_windows(self.stock, bytes(bad))
            self.assertEqual(report["live"]["status"], "invalid_or_extended_program_headers")
            self.assertEqual(report["window_comparison"], "unknown")
            self.assertFalse(report["stock_global_reads_authorized"])


if __name__ == "__main__":
    unittest.main()
