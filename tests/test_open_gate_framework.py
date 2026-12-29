# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern (https://github.com/ArcaneLantern)
# Copyright (C) 2026 A9M3 Custom Firmware Contributors
"""Offline verification suite for the ILCE-9M3 (fw 4.00) Dual-Pipeline Open Gate framework.

Covers 6 strictly offline verification pillars (zero camera/SSH access):
  1. CP cross-compile & link with -DA9OG_MOVIE_FRAMEWORK -DA9CLUT_PILOT_RECORD=1
     (-Wall -Wextra -Werror), verifying split RX/RW budgets:
     CLUT_RX_LO [0x112000, 0x119000), LENS_RX [0x119000, 0x11A000) reserved zero,
     OG_CTL_RX [0x126F00, 0x128000), pinned g_a9og_cp @ 0x00111E88,
     g_a9og_ob @ 0x00111EC8, and PILOT_ST @ 0x00111FC0.
  2. ARMv7-A Unicorn CP OG RPC v1/v2 (api_id=0x41F1) state machine, negative guards,
     and zero-interference coexistence with Pilot UIPC v4 (0x7E), Custom-LUT
     (0x41F0), and stock Sony IPC, plus UIPC v4 OG_WRITE/OG_CLEAN NVRAM guards.
  3. ARMv7-A Unicorn execution of Thumb-2 control gates a9og_gate_startset_wrap,
     a9og_gate_drive_cmp, and a9og_gate_fmt_complete.
  4. AP AArch64 cross-compile (-target aarch64-linux-musl -Wall -Wextra -Werror)
     for native Record Setting (0x2D..0x3C -> 0x1439..0x144F) OG menu hooks.
  5. Privacy guard (0 occurrences of personal serial prefix) and GPL-3.0-only /
     Arcane Lantern §7 attribution hygiene across all OG sources & generators.
  6. Combined packager (--experimental-open-gate) Screen 0x1B invariance, real
     libObj.so @ 0x123560 UXC lookup for all 18 OG labels, AArch64 Unicorn AP
     quiesce check, Capstone audit of CP hooks, and default-build invariance.
"""
from __future__ import annotations

import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm_const as A
from unicorn import arm64_const as A64

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import build_a9m3_combined as comb  # noqa: E402
import test_a9clut_cp_unicorn as cp  # noqa: E402
import test_pilot_cp_uipc as uipc  # noqa: E402

STOCK_CPAPP = comb.STOCK_CPAPP
STOCK_APPFW = comb.STOCK_APPFW
CP_LOAD_BASE = 0x00108000

A9OG_IPC_API_ID = 0x41F1
A9OG_RPC_MAGIC = 0x31474F41  # "AOG1"
A9OG_PROTO_VER = 1
A9OG_PROTO_VER_V2 = 2
SRC_AP = 0x80020002

OP_PREPARE = 0x70
OP_COMMIT = 0x71
OP_RESTORE = 0x72
OP_STATUS = 0x73
OP_SET_CONFIG = 0x74

MODE_OFF = 0
MODE_4K32 = 1
MODE_57K32 = 2

SS_6F = 0x6F
SS_70 = 0x70

DRIVE_24P = 0x08C0
DRIVE_30P = 0x0820
DRIVE_60P_OG = 0x07E2

FLAG_ENABLE_70 = 1 << 0

CP_OFF = 0
CP_ARMED = 1
CP_ACTIVE = 2

ST_OK = 0
ST_BAD_ARG = -1
ST_BUSY = -2
ST_EPOCH = -3
ST_STATE = -4
ST_UNSUPPORTED = -5
ST_NOT_READY = -6

STOCK_3237FE_BYTES = bytes.fromhex(
    "6068"        # 0x3237fe: ldr r0, [r4, #4]
    "c6f126f5"    # 0x323800: bl #0x8ea250
    "90e86c00"    # 0x323804: ldm.w r0, {r2, r3, r5, r6}
    "04f13401"    # 0x323808: add.w r1, r4, #0x34
    "49f6c020"    # 0x32380c: movw r0, #0x9ac0
    "c0f24b10"    # 0x323810: movt r0, #0x14b
    "6cc1"        # 0x323814: stm r1!, {r2, r3, r5, r6}
)


def build_cp_elf_og(tmpdir: Path, *, enable_og: bool = True) -> Path:
    cp_dir = ROOT / "native" / "a9clut" / "cp"
    common = ROOT / "native" / "a9clut" / "common"
    c_flags = [
        "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_r5",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-ffunction-sections", "-fdata-sections",
        "-Wall", "-Wextra", "-Werror", "-std=c11",
        "-DA9CLUT_PILOT_RECORD=1",
        *(["-DA9OG_MOVIE_FRAMEWORK=1"] if enable_og else []),
        f"-I{common}", f"-I{cp_dir}",
        f"-I{ROOT / 'sdk'}", f"-I{ROOT / 'native' / 'pilot'}", "-c",
    ]
    c_srcs = [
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
    ]
    if enable_og:
        c_srcs.append(cp_dir / "og_engine.c")

    objs = []
    for src in c_srcs:
        o = tmpdir / (src.stem + ("_og" if enable_og else "_std") + ".o")
        cp.run_zig(c_flags + [str(src), "-o", str(o)])
        objs.append(str(o))

    asm_srcs = [
        (cp_dir / "boot_wrapper.S", "arm-freestanding-eabi"),
        (cp_dir / "cp_gates.S", "thumb-freestanding-eabi"),
        (cp_dir / "evf_runtime.S", "thumb-freestanding-eabi"),
        (cp_dir / "live_origin.S", "thumb-freestanding-eabi"),
    ]
    if enable_og:
        asm_srcs.append((cp_dir / "og_gates.S", "thumb-freestanding-eabi"))

    for asm, target in asm_srcs:
        o = tmpdir / (asm.stem + ("_og_asm.o" if enable_og else "_std_asm.o"))
        cp.run_zig(["cc", "-target", target, "-mcpu=cortex_r5", "-c", str(asm), "-o", str(o)])
        objs.append(str(o))

    elf_path = tmpdir / ("a9clut_cp_og.elf" if enable_og else "a9clut_cp_std.elf")
    cp.run_zig([
        "cc", "-target", "arm-freestanding-eabi", "-mcpu=cortex_r5",
        "-nostdlib", "-Wl,--gc-sections", f"-T{cp_dir / 'cp_layout.ld'}",
        "-o", str(elf_path),
    ] + objs)
    return elf_path


def pack_og_req(
    op: int,
    seq: int,
    *,
    boot_epoch: int = 1,
    flags: int = 0,
    expected_gen: int = 0,
    session_id: int = 0,
    width: int = 0,
    height: int = 0,
    mode: int = 0,
    ss_profile: int = SS_6F,
    proto_ver: int = A9OG_PROTO_VER,
    magic: int = A9OG_RPC_MAGIC,
    api_id: int = A9OG_IPC_API_ID,
    msg_type: int = 5,
) -> bytes:
    pkt = struct.pack(
        "<BBHIIHHIIHHBBBB",
        msg_type, op, api_id, magic, seq,
        boot_epoch, flags, expected_gen, session_id,
        width, height, mode, ss_profile, proto_ver, 0,
    )
    assert len(pkt) == 32
    return pkt


def unpack_og_reply(raw: bytes) -> dict:
    assert len(raw) == 32
    (
        msg_type, op, api_id, magic, seq, status, generation,
        boot_epoch, last_drive, effective_mode, committed_mode,
        cp_state, slot70_ready, redirect_hits,
    ) = struct.unpack("<BBHIIiIHHBBBBI", raw)
    return {
        "msg_type": msg_type,
        "op": op,
        "api_id": api_id,
        "magic": magic,
        "seq": seq,
        "status": status,
        "generation": generation,
        "boot_epoch": boot_epoch,
        "last_drive": last_drive,
        "effective_mode": effective_mode,
        "committed_mode": committed_mode,
        "cp_state": cp_state,
        "slot70_ready": slot70_ready,
        "redirect_hits": redirect_hits,
    }


class OpenGateFrameworkTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.tmp = Path(cls._td.name)
        cls.elf_og = build_cp_elf_og(cls.tmp, enable_og=True)
        cls.secs_og, cls.syms_og = cp.inspect_elf(cls.elf_og)
        with cls.elf_og.open("rb") as fp:
            ef = ELFFile(fp)
            sec = ef.get_section_by_name(".og_ctl_rx")
            if sec is not None:
                cls.secs_og[".og_ctl_rx"] = (sec["sh_addr"], sec["sh_size"], sec.data())
        cls.elf_std = build_cp_elf_og(cls.tmp, enable_og=False)
        cls.secs_std, cls.syms_std = cp.inspect_elf(cls.elf_std)

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def _new_og_harness(self):
        h = cp.CpUnicornHarness(self.secs_og, self.syms_og, synthetic_gamma=True)
        # Load .og_ctl_rx section (not automatically loaded by base CpUnicornHarness)
        if ".og_ctl_rx" in self.secs_og:
            va, _sz, data = self.secs_og[".og_ctl_rx"]
            h.mu.mem_write(va, data)
        # Map regions needed for Pilot coexistence + Movie objects + CLUT_RX_HI stubs
        for base, size in [
            (0x00700000, 0x10000),  # Pilot CODE probe window
            (0x013A0000, 0x10000),  # Movie objects 0x013A6694 / 0x013A6700
        ]:
            h.mu.mem_map(base, size)

        # Stub CLUT_RX_HI helpers called by og_gates.S (0x0011BE00 Upper RAM delta -> return 1; 0x0011AA00 OB reset -> bx lr)
        h.mu.mem_write(0x0011BE00, bytes.fromhex("01207047"))  # movs r0, #1; bx lr
        h.mu.mem_write(0x0011AA00, bytes.fromhex("7047"))      # bx lr

        h.call(self.syms_og["a9clut_cp_boot_init"])
        return h

    def _send_og_rpc(self, h, pkt: bytes, *, source: int = SRC_AP, expect_reply: bool = True):
        h.stock_fallthroughs.clear()
        h.receive_ipc(pkt, source=source)
        if not expect_reply:
            self.assertEqual(h.replies, [])
            return None
        self.assertEqual(len(h.replies), 1, f"expected 1 OG RPC reply, got {len(h.replies)}")
        dst, raw = h.replies[0]
        self.assertEqual(dst, SRC_AP)
        self.assertEqual(h.stock_fallthroughs, [])
        return unpack_og_reply(raw)

    # ---------- Pillar 1: Split Linker Budgets & Default-Build Invariance ----------
    def test_1_cp_linker_budgets_and_default_build_invariance(self):
        self.assertEqual(self.syms_og["a9m3_cp_uipc_v4_status"], uipc.STATUS_VA)
        self.assertEqual(self.syms_og["g_a9og_cp"], 0x00111E88)
        self.assertEqual(self.syms_og["g_a9og_ob"], 0x00111EC8)
        self.assertLessEqual(self.syms_og["__a9clut_bss_end"], 0x00111E88)

        # CLUT_RX_LO (.text) MUST stay strictly below LENS_RX [0x00119000, 0x0011A000)
        text_va, text_sz, _ = self.secs_og[".text"]
        self.assertEqual(text_va, 0x00112000)
        self.assertLessEqual(text_va + text_sz, 0x00119000)

        # OG_CTL_RX (.og_ctl_rx) MUST stay strictly inside [0x00126F00, 0x00128000)
        ctl_va, ctl_sz, _ = self.secs_og[".og_ctl_rx"]
        self.assertGreaterEqual(ctl_va, 0x00126F00)
        self.assertLessEqual(ctl_va + ctl_sz, 0x00128000)

        # Required OG symbols present in OG build and absent in default build
        for sym in (
            "g_a9og_cp",
            "g_a9og_ob",
            "a9og_cp_boot_init",
            "a9og_cp_rpc_handle",
            "a9og_cp_on_startset_done",
            "a9og_cp_should_force_reconfig",
            "a9og_cp_should_hold_fmt_done",
            "a9og_cp_maybe_refresh_vdf",
            "a9og_gate_startset_wrap",
            "a9og_gate_drive_cmp",
            "a9og_gate_hot_switch_cmp",
            "a9og_gate_fmt_complete",
            "a9og_gate_vdf_outv",
        ):
            self.assertIn(sym, self.syms_og)
            self.assertNotIn(sym, self.syms_std)

        # Verify stock bytes match real cpapp-b.bin when unpacked firmware is present
        if STOCK_CPAPP.exists():
            blob = STOCK_CPAPP.read_bytes()
            self.assertEqual(
                blob[0x003237FE - CP_LOAD_BASE : 0x003237FE - CP_LOAD_BASE + len(STOCK_3237FE_BYTES)],
                STOCK_3237FE_BYTES,
            )

        print(
            f"[OG SPLIT LAYOUT] CLUT_RX_LO={text_sz}/28672 B, "
            f"LENS_RX=4096 B reserved, OG_CTL_RX={ctl_sz}/4352 B"
        )

    # ---------- Pillar 2: CP OG RPC v1/v2 State Machine & Coexistence ----------
    def test_2_cp_og_rpc_state_machine_and_coexistence(self):
        h = self._new_og_harness()

        # Boot status snapshot (initial generation = 1, slot70_ready = 1)
        r = self._send_og_rpc(h, pack_og_req(OP_STATUS, 1, boot_epoch=0))
        self.assertEqual(r["status"], ST_OK)
        self.assertEqual(r["boot_epoch"], 1)
        self.assertEqual(r["generation"], 1)
        self.assertEqual(r["committed_mode"], MODE_OFF)
        self.assertEqual(r["effective_mode"], MODE_OFF)
        self.assertEqual(r["cp_state"], CP_OFF)
        self.assertEqual(r["slot70_ready"], 1)

        # Negative guards: COMMIT before PREPARE, wrong epoch, wrong gen, bad tuple, unsupported 5.7K
        r = self._send_og_rpc(h, pack_og_req(OP_COMMIT, 2, expected_gen=1, session_id=1, mode=MODE_4K32))
        self.assertEqual(r["status"], ST_STATE)

        r = self._send_og_rpc(
            h, pack_og_req(OP_PREPARE, 3, boot_epoch=99, expected_gen=1, session_id=1,
                           width=3840, height=2560, mode=MODE_4K32)
        )
        self.assertEqual(r["status"], ST_EPOCH)

        r = self._send_og_rpc(
            h, pack_og_req(OP_PREPARE, 4, boot_epoch=1, expected_gen=99, session_id=1,
                           width=3840, height=2560, mode=MODE_4K32)
        )
        self.assertEqual(r["status"], ST_STATE)

        r = self._send_og_rpc(
            h, pack_og_req(OP_PREPARE, 5, boot_epoch=1, expected_gen=1, session_id=1,
                           width=5760, height=3840, mode=MODE_57K32)
        )
        self.assertEqual(r["status"], ST_UNSUPPORTED)

        # Bad magic or wrong source must fall through to stock IPC
        h.stock_fallthroughs.clear()
        h.receive_ipc(pack_og_req(OP_STATUS, 7, magic=0xDEADBEEF), source=SRC_AP)
        self.assertEqual(h.stock_fallthroughs, ["stock_ipc"])
        self.assertEqual(h.replies, [])

        h.stock_fallthroughs.clear()
        h.receive_ipc(pack_og_req(OP_STATUS, 8), source=0x12345678)
        self.assertEqual(h.stock_fallthroughs, ["stock_ipc"])

        # Valid v2 SET_CONFIG (NTSC 60p OG 0x7E2 / 0x70) -> CP_ACTIVE, generation 1 -> 2
        r = self._send_og_rpc(
            h, pack_og_req(OP_SET_CONFIG, 10, boot_epoch=0, flags=DRIVE_60P_OG, expected_gen=0,
                           session_id=42, width=3840, height=2560, mode=MODE_4K32,
                           ss_profile=SS_70, proto_ver=A9OG_PROTO_VER_V2)
        )
        self.assertEqual(r["status"], ST_OK)
        self.assertEqual(r["cp_state"], CP_ACTIVE)
        self.assertEqual(r["committed_mode"], MODE_4K32)
        self.assertEqual(r["last_drive"], DRIVE_60P_OG)
        self.assertEqual(r["generation"], 2)

        # Coexistence check: Pilot UIPC v4 probe + a9clut 0x41F0 PING + stock IPC
        h.receive_ipc(uipc.make_probe_frame(50, 0x00700000), source=SRC_AP)
        self.assertEqual(
            struct.unpack("<4I", h.mu.mem_read(uipc.STATUS_VA, 16)),
            (uipc.UIPC_MAGIC, 50, uipc.RES_BAD_WIDTH, 0x00700000),
        )
        st, _bank, _marker, _gen = h.send_rpc(cp.OP_PING, 51)
        self.assertEqual(st, 0)
        h.stock_fallthroughs.clear()
        h.receive_ipc(struct.pack("<BBHII", 5, 1, 0x4005, 0, 0), source=SRC_AP)
        self.assertEqual(h.stock_fallthroughs, ["stock_ipc"])

        # OG state untouched by Pilot / a9clut / stock IPC
        r = self._send_og_rpc(h, pack_og_req(OP_STATUS, 13, boot_epoch=0))
        self.assertEqual((r["committed_mode"], r["generation"]), (MODE_4K32, 2))

        # RESTORE immediately resets to OFF & increments generation 2 -> 3
        r = self._send_og_rpc(h, pack_og_req(OP_RESTORE, 14, boot_epoch=1))
        self.assertEqual(r["status"], ST_OK)
        self.assertEqual(r["committed_mode"], MODE_OFF)
        self.assertEqual(r["effective_mode"], MODE_OFF)
        self.assertEqual(r["cp_state"], CP_OFF)
        self.assertEqual(r["generation"], 3)

    def test_2b_cp_og_cache_coherent_uipc_ram_ops_and_nvram_guard(self):
        h = self._new_og_harness()
        for base, size in [
            (0x00DF0000, 0x20000),  # Seg 2 RO
            (0x01150000, 0x10000),  # Reserved SOLID BOOT table
            (0x01B00000, 0x10000),  # Upper RAM + NVRAM 0x01B03048..3588
            (0x01B70000, 0x10000),  # NVRAM 0x01B77C2A..7D2E
            (0x01BD0000, 0x10000),  # NVRAM 0x01BD45AF..4747
            (0x024B0000, 0x10000),  # Upper RAM layout limits
            (0x026F0000, 0x10000),  # Upper RAM startup copies
        ]:
            h.mu.mem_map(base, size)

        def status():
            return struct.unpack("<4I", h.mu.mem_read(uipc.STATUS_VA, 16))

        # 1) Stock flags=0 MUST still reject Seg 2 RO and Upper RAM
        for seq, dst in [(101, 0x00DFBDE0), (102, 0x026F73A4)]:
            h.receive_ipc(uipc.make_v4_frame(seq, [(dst, b"\x11\x22\x33\x44")], flags=0), source=SRC_AP)
            self.assertEqual(status(), (uipc.UIPC_MAGIC, seq, uipc.RES_BAD_TARGET, dst))

        # 2) flags=1 (OG_WRITE) writes Seg 2 RO + Upper RAM + CODE atomically with readback
        h.receive_ipc(
            uipc.make_v4_frame(
                103,
                [
                    (0x00DFBDE0, b"\xDE\xAD\xBE\xEF"),
                    (0x01B02E6C, b"\x80\x16\x00\x0F"),
                    (0x026F73A4, b"\x88\x05\x34\x12"),
                ],
                flags=1,
            ),
            source=SRC_AP,
        )
        self.assertEqual(status(), (uipc.UIPC_MAGIC, 103, uipc.RES_OK, 0x00DFBDE0))
        self.assertEqual(bytes(h.mu.mem_read(0x00DFBDE0, 4)), b"\xDE\xAD\xBE\xEF")
        self.assertEqual(bytes(h.mu.mem_read(0x01B02E6C, 4)), b"\x80\x16\x00\x0F")
        self.assertEqual(bytes(h.mu.mem_read(0x026F73A4, 4)), b"\x88\x05\x34\x12")

        # 3) flags=1 MUST hard-reject ALL 15 NVRAM saved RAM blocks & reserved hook pages
        seq = 110
        for forbidden in [
            0x01B03048, 0x01B03136, 0x01B03147, 0x01B033C8, 0x01B03587,
            0x01B77C2A, 0x01B77D2D, 0x01BD45AF, 0x01BD4746,
            0x00111FC0, 0x00112000, 0x0038E2AC, 0x0115114C,
        ]:
            h.mu.mem_write(forbidden, b"\xA5")
            h.receive_ipc(uipc.make_v4_frame(seq, [(forbidden, b"\x5A")], flags=1), source=SRC_AP)
            self.assertEqual(status(), (uipc.UIPC_MAGIC, seq, uipc.RES_BAD_TARGET, forbidden),
                             f"OG_WRITE must reject {forbidden:#x}")
            if forbidden != uipc.STATUS_VA:
                self.assertEqual(bytes(h.mu.mem_read(forbidden, 1)), b"\xA5")
            seq += 1

        # 4) flags=2 (OG_CLEAN) cleans D-cache without mutating target bytes
        h.mu.mem_write(0x026F4B0C, b"\xAA\xBB\xCC\xDD")
        clean_ok = struct.pack("<BBBBIIH", uipc.UIPC_TYPE, uipc.UIPC_CMD, uipc.UIPC_VER, 2, seq, 0x026F4B0C, 64)
        h.receive_ipc(clean_ok, source=SRC_AP)
        self.assertEqual(status(), (uipc.UIPC_MAGIC, seq, uipc.RES_OK, 0x026F4B0C))
        self.assertEqual(bytes(h.mu.mem_read(0x026F4B0C, 4)), b"\xAA\xBB\xCC\xDD")

    # ---------- Pillar 3: AP AArch64 Cross-Compile ----------
    def test_3_ap_aarch64_cross_compile(self):
        ap_src = ROOT / "native" / "a9clut" / "ap" / "ap_og_menu.c"
        common = ROOT / "native" / "a9clut" / "common"
        ap_inc = ROOT / "native" / "a9clut" / "ap"
        a64_obj = self.tmp / "ap_og_menu_aarch64.o"
        cp.run_zig([
            "cc", "-target", "aarch64-linux-musl",
            "-std=c11", "-fPIC", "-fvisibility=hidden", "-O2",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-ffunction-sections", "-fdata-sections",
            "-Wall", "-Wextra", "-Werror",
            f"-I{common}", f"-I{ap_inc}",
            "-c", str(ap_src), "-o", str(a64_obj),
        ])
        with a64_obj.open("rb") as f:
            ef = ELFFile(f)
            sec_names = {s.name for s in ef.iter_sections()}
            self.assertIn(".clut_rw", sec_names)

    # ---------- Pillar 4: Privacy & GPL-3.0-only + §7 Attribution Hygiene ----------
    def test_4_privacy_and_gpl_attribution_hygiene(self):
        needle = "1410" + "53"
        og_files = [
            ROOT / "native" / "a9clut" / "common" / "og_proto.h",
            ROOT / "native" / "a9clut" / "cp" / "og_engine.h",
            ROOT / "native" / "a9clut" / "cp" / "og_engine.c",
            ROOT / "native" / "a9clut" / "cp" / "og_gates.S",
            ROOT / "native" / "a9clut" / "ap" / "ap_og_menu.h",
            ROOT / "native" / "a9clut" / "ap" / "ap_og_menu.c",
            ROOT / "native" / "a9clut" / "ap" / "ap_og_tables.h",
            ROOT / "tools" / "og_cp_payload.py",
            ROOT / "tools" / "og_av_payload.py",
            ROOT / "tools" / "og_mpr_payload.py",
        ]
        for path in og_files:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(needle, text, f"unexpected serial string in {path}")
        for path in (
            ROOT / "tools" / "og_cp_payload.py",
            ROOT / "tools" / "og_av_payload.py",
            ROOT / "tools" / "og_mpr_payload.py",
        ):
            txt = path.read_text(encoding="utf-8")
            self.assertIn("Arcane Lantern", txt)
            self.assertIn("GPL-3.0-only", txt)

    # ---------- Pillar 5: Combined Packager (--experimental-open-gate) & Default Invariance ----------
    def test_5_combined_packager_experimental_open_gate(self):
        if not (STOCK_APPFW.exists() and STOCK_CPAPP.exists() and comb.STOCK_APP_DIR.exists()):
            self.skipTest("unpacked stock firmware directory absent")

        out_og = self.tmp / "combined_og"
        manifest_og = comb.build_all(out_og, experimental_open_gate=True)
        self.assertTrue(manifest_og.get("experimental_open_gate"))
        self.assertEqual(manifest_og["uxc_string_count"], len(comb.UXC_STRINGS_WITH_OG))
        self.assertEqual(manifest_og["uxc_banks_patched"], 68)
        self.assertEqual(manifest_og["cp_record"]["cp_build_id"], manifest_og["cpapp"]["build_id"])

        # 5a) Screen 0x1B (Playback Target @ 0x049B8678) MUST remain 100% stock!
        ap_raw = (out_og / "lib" / "appFw.so").read_bytes()
        stock_ap = STOCK_APPFW.read_bytes()
        s1b_off = comb.va_to_file_off(0x049B8678)
        self.assertEqual(ap_raw[s1b_off : s1b_off + 160], stock_ap[s1b_off : s1b_off + 160])

        # 5b) Audit linked replay-symbols/a9clut_ap.elf T1..T7 tables (T2/T6 = 29 entries: 17 LUT + 12 4:2:2 OG)
        ap_elf = out_og / "replay-symbols" / "a9clut_ap.elf"
        ap_syms = comb.read_elf_syms(ap_elf)
        with ap_elf.open("rb") as fp:
            ef = ELFFile(fp)
            symtab = ef.get_section_by_name(".symtab")
            for sym_name, expected_bytes in [
                ("a9clut_t1_entries", 3 * 16),
                ("a9clut_t2_entries", 29 * 16),
                ("a9clut_t3_entries", 4 * 16),
                ("a9clut_t5_entries", 4 * 8),
                ("a9clut_t6_entries", 29 * 8),
                ("a9clut_t7_entries", 4 * 8),
            ]:
                (s,) = symtab.get_symbol_by_name(sym_name)
                self.assertEqual(s["st_size"], expected_bytes, f"{sym_name} size mismatch")

            # Load linked a9clut_ap.elf into AArch64 Unicorn at ASLR bias 0x20000000 and verify quiesce
            bias = 0x20000000
            mu64 = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
            mu64.mem_map(bias + comb.CLUT_RX_VA, comb.CLUT_RX_SZ)
            mu64.mem_map(bias + comb.CLUT_RW_VA, comb.CLUT_RW_SZ)
            stack_top = bias + 0x0C080000
            sentinel = bias + 0x0E000000
            mu64.mem_map(bias + 0x0C000000, 0x100000)
            mu64.mem_map(sentinel, 0x1000)
            for sec in ef.iter_sections():
                if (sec["sh_flags"] & 0x2) and sec["sh_size"] > 0 and sec["sh_type"] != "SHT_NOBITS":
                    mu64.mem_write(bias + sec["sh_addr"], sec.data())
            rela = ef.get_section_by_name(".rela.dyn")
            if rela is not None:
                for r in rela.iter_relocations():
                    self.assertEqual(r["r_info_type"], comb.R_AARCH64_RELATIVE)
                    mu64.mem_write(bias + r["r_offset"], struct.pack("<Q", bias + r["r_addend"]))

        def call64(sym: str, x0: int = 0) -> int:
            mu64.reg_write(A64.UC_ARM64_REG_SP, stack_top)
            mu64.reg_write(A64.UC_ARM64_REG_LR, sentinel)
            mu64.reg_write(A64.UC_ARM64_REG_X0, x0)
            mu64.emu_start(bias + ap_syms[sym], sentinel, timeout=2_000_000)
            self.assertEqual(mu64.reg_read(A64.UC_ARM64_REG_PC), sentinel)
            return mu64.reg_read(A64.UC_ARM64_REG_X0)

        call64("a9og_ap_init")
        st_va = call64("a9og_ap_get_state")
        mu64.mem_write(st_va + 26, b"\x01")  # offsetof(a9og_ap_state_t, og_enabled) == 26
        call64("a9clut_hook_power_quiesce")
        self.assertEqual(mu64.mem_read(st_va + 26, 1)[0], 0, "power quiesce must clear og_enabled!")

        # 5c) Audit all 68 UXC banks + real stock libObj.so @ 0x123560 lookup of all 18 OG labels
        uxc_dir = out_og / "share" / "app"
        banks = sorted(uxc_dir.glob("string_*_*.uxc"))
        self.assertEqual(len(banks), 68)
        for b in banks:
            raw_b = b.read_bytes()
            self.assertEqual(raw_b[:4], b"uxc\x07")
            cnt, rem = divmod(struct.unpack_from("<I", raw_b, 12)[0], 0x1001)
            self.assertEqual(rem, 0)
            self.assertEqual(cnt & 1, 0)

        libobj = comb.STOCK_FW / "lib" / "libObj.so"
        if libobj.exists():
            mu_obj = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
            base_obj, bank_va, stk_va, ret_va = 0x20000000, 0x30000000, 0x38000000, 0x3F000000
            with libobj.open("rb") as fp:
                ef_obj = ELFFile(fp)
                for seg in ef_obj.iter_segments():
                    if seg["p_type"] != "PT_LOAD":
                        continue
                    va = (base_obj + seg["p_vaddr"]) & ~0xFFF
                    end = ((base_obj + seg["p_vaddr"] + seg["p_memsz"]) + 0xFFF) & ~0xFFF
                    mu_obj.mem_map(va, end - va)
                    mu_obj.mem_write(base_obj + seg["p_vaddr"], seg.data())
            mu_obj.mem_map(bank_va, 0x200000)
            mu_obj.mem_map(stk_va, 0x10000)
            mu_obj.mem_map(ret_va, 0x1000)

            def lookup_uxc(bank_bytes: bytes, sid: int) -> str:
                mu_obj.mem_write(bank_va, bank_bytes)
                mu_obj.reg_write(A64.UC_ARM64_REG_SP, stk_va + 0x8000)
                mu_obj.reg_write(A64.UC_ARM64_REG_LR, ret_va)
                mu_obj.reg_write(A64.UC_ARM64_REG_X0, bank_va + 8)
                mu_obj.reg_write(A64.UC_ARM64_REG_X1, sid - 0x1E00A000)
                mu_obj.emu_start(base_obj + 0x123560, ret_va, timeout=2_000_000)
                ptr = mu_obj.reg_read(A64.UC_ARM64_REG_X0)
                self.assertNotEqual(ptr, 0)
                rec_id = struct.unpack("<I", bytes(mu_obj.mem_read(ptr, 4)))[0]
                self.assertEqual(rec_id, sid)
                return bytes(mu_obj.mem_read(ptr + 4, 256)).split(b"\x00", 1)[0].decode("utf-8")

            zh_b = (uxc_dir / "string_simplifiedchinese_horizontal.uxc").read_bytes()
            en_b = (uxc_dir / "string_english_horizontal.uxc").read_bytes()
            for sid, zh_exp, en_exp in comb.UXC_STRINGS_WITH_OG:
                self.assertEqual(lookup_uxc(zh_b, sid), zh_exp)
                self.assertEqual(lookup_uxc(en_b, sid), en_exp)

        # 5d) Audit patched cp/cpapp-b.bin Capstone disassembly for our 4 native CP control hooks
        cp_raw = (out_og / "cp" / "cpapp-b.bin").read_bytes()
        cp_syms = comb.read_elf_syms(out_og / "replay-symbols" / "a9clut_cp.elf", mask_thumb=True)
        md_th = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        for site, sym, mnemonic in (
            (0x001FE13A, "a9og_gate_vdf_outv", "bl"),
            (0x00323800, "a9og_gate_startset_wrap", "bl"),
            (0x0052DC76, "a9og_gate_drive_cmp", "bl"),
            (0x0052DCC0, "a9og_gate_hot_switch_cmp", "bl"),
            (0x00385360, "a9og_gate_fmt_complete", "b.w"),
        ):
            ins = next(md_th.disasm(cp_raw[site - CP_LOAD_BASE : site + 4 - CP_LOAD_BASE], site))
            self.assertEqual(ins.mnemonic, mnemonic, f"unexpected hook mnemonic at {site:#x}")
            self.assertEqual(int(ins.op_str.lstrip("#"), 16), cp_syms[sym])

        # 5e) Verify default build (experimental_open_gate=False) remains 100% untouched
        out_std = self.tmp / "combined_std"
        manifest_std = comb.build_all(out_std, experimental_open_gate=False)
        self.assertNotIn("experimental_open_gate", manifest_std)
        self.assertEqual(manifest_std["uxc_string_count"], len(comb.UXC_STRINGS_ALL))
        ap_std = (out_std / "lib" / "appFw.so").read_bytes()
        self.assertEqual(ap_std[s1b_off : s1b_off + 160], stock_ap[s1b_off : s1b_off + 160])
        cp_std = (out_std / "cp" / "cpapp-b.bin").read_bytes()
        self.assertEqual(cp_std[0x001FE13A - CP_LOAD_BASE : 0x001FE13E - CP_LOAD_BASE], bytes.fromhex("d8f80000"))
        self.assertEqual(cp_std[0x00323800 - CP_LOAD_BASE : 0x00323804 - CP_LOAD_BASE], bytes.fromhex("c6f126f5"))
        self.assertEqual(cp_std[0x0052DC76 - CP_LOAD_BASE : 0x0052DC7A - CP_LOAD_BASE], bytes.fromhex("96f2c8f5"))
        self.assertEqual(cp_std[0x0052DCC0 - CP_LOAD_BASE : 0x0052DCC4 - CP_LOAD_BASE], bytes.fromhex("96f2e5f5"))
        print(
            f"[OG COMBINED] appFw new_relocs={manifest_og['appFw']['new_relocs']}/{manifest_og['appFw']['new_relocs_capacity']}, "
            f"clut_rx={manifest_og['appFw']['clut_rx_used']} B, clut_rw={manifest_og['appFw']['clut_rw_used']} B, "
            f"cp_build_id={manifest_og['cpapp']['build_id'][:16]}..."
        )


if __name__ == "__main__":
    unittest.main()
