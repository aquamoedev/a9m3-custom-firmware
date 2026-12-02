"""Sanitized partial-live-capture regression, NOT an actual-lens replay.

The first fixture retains only selected observed lines from the 2026-12-02 SSH
batch. Other fixtures are explicitly synthetic adversarial/format cases.
"""
import unittest

from lens_live_capture import summarize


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


if __name__ == "__main__":
    unittest.main()
