"""ARMv7-A Unicorn replay tests for A9M3 CP UIPC v4 patch handler in a9clut_cp.elf."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import test_a9clut_cp_unicorn as cp  # noqa: E402

STATUS_VA = 0x00111FC0
UIPC_MAGIC = 0x50544348
UIPC_TYPE = 5
UIPC_CMD = 0x7E
UIPC_VER = 4
SRC_AP = 0x80020002
SRC_CP = 0x90030001

RES_OK = 0
RES_BAD_LENGTH = 1
RES_BAD_HEADER = 2
RES_BAD_TARGET = 3
RES_BAD_SEQUENCE = 6
RES_BAD_WIDTH = 7


def build_cp_elf_with_pilot_record(tmpdir: Path) -> Path:
    """Compile & link a9clut_cp.elf with -DA9CLUT_PILOT_RECORD=1 matching build_a9m3_combined.py."""
    cp_dir = ROOT / "native" / "a9clut" / "cp"
    common = ROOT / "native" / "a9clut" / "common"
    c_flags = [
        "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_r5",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-ffunction-sections", "-fdata-sections",
        "-Wall", "-Wextra", "-Werror", "-std=c11",
        "-DA9CLUT_PILOT_RECORD=1",
        f"-I{common}", f"-I{cp_dir}",
        f"-I{ROOT / 'sdk'}", f"-I{ROOT / 'native' / 'pilot'}", "-c",
    ]
    objs = []
    for src in [
        cp_dir / "color_engine.c",
        cp_dir / "unified_color.c",
        cp_dir / "evf_gamma.c",
        cp_dir / "evf_runtime.c",
        cp_dir / "live_origin.c",
        cp_dir / "evf_grid.c",
        cp_dir / "evf_direct.c",
        cp_dir / "rpc_handler.c",
        cp_dir / "pilot_uipc_v4.c",
        cp_dir / "st_reference.c",
        common / "cache_core.c",
        common / "p6_blend.c",
    ]:
        o = tmpdir / (src.stem + ".o")
        cp.run_zig(c_flags + [str(src), "-o", str(o)])
        objs.append(str(o))

    for asm, target in [
        (cp_dir / "boot_wrapper.S", "arm-freestanding-eabi"),
        (cp_dir / "cp_gates.S", "thumb-freestanding-eabi"),
        (cp_dir / "evf_runtime.S", "thumb-freestanding-eabi"),
        (cp_dir / "live_origin.S", "thumb-freestanding-eabi"),
    ]:
        o = tmpdir / (asm.stem + "_asm.o")
        cp.run_zig(["cc", "-target", target, "-mcpu=cortex_r5", "-c", str(asm), "-o", str(o)])
        objs.append(str(o))

    elf_path = tmpdir / "a9clut_cp.elf"
    cp.run_zig([
        "cc", "-target", "arm-freestanding-eabi", "-mcpu=cortex_r5",
        "-nostdlib", "-Wl,--gc-sections", f"-T{cp_dir / 'cp_layout.ld'}",
        "-o", str(elf_path),
    ] + objs)
    return elf_path


def make_v4_frame(seq: int, entries: list[tuple[int, bytes]],
                  *, msg_type: int = UIPC_TYPE, cmd: int = UIPC_CMD,
                  ver: int = UIPC_VER, flags: int = 0) -> bytes:
    buf = bytearray(struct.pack("<BBBBI", msg_type, cmd, ver, flags, seq))
    for dst, data in entries:
        buf += struct.pack("<IH", dst, len(data))
        buf += data
    return bytes(buf)


def make_probe_frame(seq: int, target: int = 0x00700000) -> bytes:
    return struct.pack("<BBBBIIHHI", UIPC_TYPE, UIPC_CMD, UIPC_VER, 0, seq, target, 0, 0, seq)


class PilotCpUipcV4Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.elf = build_cp_elf_with_pilot_record(Path(cls._td.name))
        cls.secs, cls.syms = cp.inspect_elf(cls.elf)

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def _new_harness(self):
        h = cp.CpUnicornHarness(self.secs, self.syms, synthetic_gamma=True)
        # Map additional CP target pages for CODE, RO, old csnd, DATA, BSS
        for base, size in [
            (0x00700000, 0x10000),  # CODE test window
            (0x00B2F000, 0x1000),   # reserved lens-unlock page (0xB2FC9C)
            (0x00CD0000, 0x40000),  # RO + old csnd (0xD006A4)
            (0x01370000, 0x10000),  # DATA start (0x1374000)
            (0x014B0000, 0x10000),  # BSS start (0x14B1000)
        ]:
            h.mu.mem_map(base, size)
        h.call(self.syms["a9clut_cp_boot_init"])
        return h

    def _read_status(self, h):
        return struct.unpack("<4I", h.mu.mem_read(STATUS_VA, 16))

    def test_layout_pins_status_page_and_fits_pilot_record(self):
        self.assertEqual(self.syms["a9m3_cp_uipc_v4_status"], STATUS_VA)
        self.assertLessEqual(self.syms["__a9clut_bss_end"], STATUS_VA)
        with self.elf.open("rb") as f:
            ef = ELFFile(f)
            sec = ef.get_section_by_name(".pilot_status")
            self.assertIsNotNone(sec)
            self.assertEqual(sec["sh_addr"], STATUS_VA)
            self.assertGreaterEqual(sec["sh_size"], 16)
            self.assertLessEqual(sec["sh_addr"] + sec["sh_size"], 0x00112000)

    def test_boot_init_and_probe_handshake(self):
        h = self._new_harness()
        self.assertEqual(self._read_status(h), (0, 0, 0, 0))

        probe = make_probe_frame(1, 0x00700000)
        self.assertEqual(len(probe), 20)
        h.stock_fallthroughs.clear()
        h.receive_ipc(probe, source=SRC_AP)
        self.assertEqual(h.stock_fallthroughs, [])
        self.assertEqual(h.replies, [])
        self.assertEqual(self._read_status(h), (UIPC_MAGIC, 1, RES_BAD_WIDTH, 0x00700000))

    def test_code_and_data_writes_and_2048_inline_limit(self):
        h = self._new_harness()

        # 16-byte CODE write from AP source
        payload = bytes(range(0x10, 0x20))
        h.mu.mem_write(0x00700000, b"\xAA" * 32)
        h.stock_fallthroughs.clear()
        h.receive_ipc(make_v4_frame(2, [(0x00700000, payload)]), source=SRC_AP)
        self.assertEqual(h.stock_fallthroughs, [])
        self.assertEqual(self._read_status(h), (UIPC_MAGIC, 2, RES_OK, 0x00700000))
        self.assertEqual(bytes(h.mu.mem_read(0x00700000, 32)), payload + b"\xAA" * 16)

        # Max 2048-byte inline CODE write from 0x90030001 source
        big = bytes((i * 37 + 11) & 0xFF for i in range(2048))
        h.mu.mem_write(0x00701000, b"\x55" * 2064)
        h.stock_fallthroughs.clear()
        h.receive_ipc(make_v4_frame(3, [(0x00701000, big)]), source=SRC_CP)
        self.assertEqual(h.stock_fallthroughs, [])
        self.assertEqual(self._read_status(h), (UIPC_MAGIC, 3, RES_OK, 0x00701000))
        self.assertEqual(bytes(h.mu.mem_read(0x00701000, 2064)), big + b"\x55" * 16)

        # Multi-entry frame touching both CODE and DATA atomically
        code_b = b"\xDE\xAD\xBE\xEF"
        data_b = b"\x11\x22\x33\x44\x55\x66\x77\x88"
        h.receive_ipc(make_v4_frame(4, [(0x00702000, code_b), (0x01374000, data_b)]), source=SRC_AP)
        self.assertEqual(self._read_status(h), (UIPC_MAGIC, 4, RES_OK, 0x00702000))
        self.assertEqual(bytes(h.mu.mem_read(0x00702000, 4)), code_b)
        self.assertEqual(bytes(h.mu.mem_read(0x01374000, 8)), data_b)

    def test_atomic_rejection_and_excluded_ranges(self):
        h = self._new_harness()
        h.mu.mem_write(0x00703000, b"\xCC" * 8)

        # Entry 1 valid CODE, Entry 2 RO (0x00CCC000) -> must reject whole frame
        h.receive_ipc(make_v4_frame(10, [(0x00703000, b"\x11\x22\x33\x44"), (0x00CCC000, b"\x99")]), source=SRC_AP)
        self.assertEqual(self._read_status(h), (UIPC_MAGIC, 10, RES_BAD_TARGET, 0x00703000))
        self.assertEqual(bytes(h.mu.mem_read(0x00703000, 8)), b"\xCC" * 8)

        # All protected/excluded/RO targets must return BAD_TARGET without mutating memory
        seq = 11
        for addr in [
            0x00108000,  # BOOT (RO)
            0x00108F20,  # SLACK
            STATUS_VA,   # status page itself
            0x00112000,  # CLUT_RX
            0x0038E2AC,  # IPC hook page
            0x00B2FC9C,  # reserved lens-unlock page
            0x00CCC000,  # RO start
            0x00D006A4,  # reserved old a9csnd
            0x014B1000,  # BSS
        ]:
            before = bytes(h.mu.mem_read(addr, 4))
            h.receive_ipc(make_v4_frame(seq, [(addr, b"\xFE\xED\xFA\xCE")]), source=SRC_AP)
            self.assertEqual(self._read_status(h), (UIPC_MAGIC, seq, RES_BAD_TARGET, addr),
                             f"target {addr:#x} should be rejected")
            if addr != STATUS_VA:
                self.assertEqual(bytes(h.mu.mem_read(addr, 4)), before)
            seq += 1

    def test_header_and_length_error_codes(self):
        h = self._new_harness()

        # Bad version
        h.receive_ipc(make_v4_frame(20, [(0x00700000, b"\x01")], ver=3), source=SRC_AP)
        self.assertEqual(self._read_status(h), (UIPC_MAGIC, 20, RES_BAD_HEADER, 0x00700000))

        # Bad flags
        h.receive_ipc(make_v4_frame(21, [(0x00700000, b"\x01")], flags=1), source=SRC_AP)
        self.assertEqual(self._read_status(h), (UIPC_MAGIC, 21, RES_BAD_HEADER, 0x00700000))

        # Zero sequence
        h.receive_ipc(make_v4_frame(0, [(0x00700000, b"\x01")]), source=SRC_AP)
        self.assertEqual(self._read_status(h), (UIPC_MAGIC, 0, RES_BAD_SEQUENCE, 0x00700000))

        # Payload > 2048 bytes
        h.receive_ipc(make_v4_frame(22, [(0x00700000, b"\x01" * 2049)]), source=SRC_AP)
        self.assertEqual(self._read_status(h), (UIPC_MAGIC, 22, RES_BAD_LENGTH, 0x00700000))

        # Truncated entry payload
        bad_len = struct.pack("<BBBBIIH", UIPC_TYPE, UIPC_CMD, UIPC_VER, 0, 23, 0x00700000, 16) + b"\x01\x02"
        h.receive_ipc(bad_len, source=SRC_AP)
        self.assertEqual(self._read_status(h), (UIPC_MAGIC, 23, RES_BAD_LENGTH, 0x00700000))

        # Short frame (< 8 bytes)
        h.receive_ipc(bytes([UIPC_TYPE, UIPC_CMD, UIPC_VER, 0]), source=SRC_AP)
        self.assertEqual(self._read_status(h), (UIPC_MAGIC, 0, RES_BAD_LENGTH, 0))

    def test_coexistence_with_a9clut_and_stock_ipc(self):
        h = self._new_harness()
        h.receive_ipc(make_probe_frame(30, 0x00700000), source=SRC_AP)
        saved = self._read_status(h)
        self.assertEqual(saved, (UIPC_MAGIC, 30, RES_BAD_WIDTH, 0x00700000))

        # Normal a9clut 0x41F0 PING must still succeed and leave status page intact
        st, _bank, _marker, _gen = h.send_rpc(cp.OP_PING, 1001)
        self.assertEqual(st, 0)
        self.assertEqual(self._read_status(h), saved)

        # Stock message must fall through to stock_ipc and leave status page intact
        h.stock_fallthroughs.clear()
        h.receive_ipc(b"\x01\x02\x03\x04\x05\x06\x07\x08", source=SRC_AP)
        self.assertEqual(h.stock_fallthroughs, ["stock_ipc"])
        self.assertEqual(self._read_status(h), saved)

        # Non-matching source must not invoke UIPC v4 handler
        h.stock_fallthroughs.clear()
        h.receive_ipc(make_probe_frame(31, 0x00700000), source=0x12345678)
        self.assertEqual(h.stock_fallthroughs, ["stock_ipc"])
        self.assertEqual(self._read_status(h), saved)


if __name__ == "__main__":
    unittest.main()
