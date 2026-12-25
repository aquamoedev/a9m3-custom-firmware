"""Offline verification suite for the ILCE-9M3 (fw 4.00) Movie-Mode 3-State Open Gate framework.

Covers 5 strictly offline verification pillars (zero camera/SSH access):
  1. CP cross-compile & link with -DA9OG_MOVIE_FRAMEWORK -DA9CLUT_PILOT_RECORD=1
     (-Wall -Wextra -Werror), verifying SLACK/CLUT_RW/PILOT_ST/CLUT_RX budgets
     and pinned PILOT_ST @ 0x00111FC0.
  2. ARMv7-A Unicorn CP OG RPC v1 (api_id=0x41F1) state machine, negative guards,
     and zero-interference coexistence with Pilot UIPC v4 (0x7E), Custom-LUT
     (0x41F0), and stock Sony IPC.
  3. ARMv7-A Unicorn execution of Thumb-2 hooks a9og_gate_startset (patched into
     real stock 0x003237FE..0x00323816 code) and a9og_gate_split_rule (patched
     into real stock 0x005131E6..0x0051320E code), verifying Start-Set descriptors,
     stock suffix parity (0xfccc34 / 0xfcccf4), drive-mode filtering, and exact
     CPSR/r1 preservation.
  4. AP AArch64 cross-compile (-target aarch64-linux-musl -Wall -Wextra -Werror)
     plus host C executable (-DA9OG_HOST_TEST) verifying Screen 0x1B 6->7 cloning
     (against real stock appFw.so Screen 0x1B when present), eligibility matrix,
     session lifecycle FSM (never restoring at RecStop before AllMovieWriteFinished),
     setter lock during REC/DRAIN, and OG RPC v1 wire builders/reply ingestion.
  5. Privacy guard (0 occurrences of personal serial prefix) and default-build
     invariance (a9clut_cp.elf without -DA9OG_MOVIE_FRAMEWORK omits all OG symbols).
"""
from __future__ import annotations

import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_ARCH_ARM64, CS_MODE_ARM, CS_MODE_THUMB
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
SRC_AP = 0x80020002

OP_PREPARE = 0x70
OP_COMMIT = 0x71
OP_RESTORE = 0x72
OP_STATUS = 0x73

MODE_OFF = 0
MODE_4K32 = 1
MODE_57K32 = 2

SS_6F = 0x6F
SS_70 = 0x70

DRIVE_24P = 0x08C0
DRIVE_30P = 0x0820
DRIVE_60P = 0x07E0
DRIVE_ACTIVE_24P = 0x28C0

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

STOCK_6F_BUNDLE = 0x00FCC0C0
STOCK_70_BUNDLE = 0x00FCC0D0
STOCK_6F_DESCS = (0x00FCC764, 0x00FCC770, 0x00FCC77C, 0x00FCC788)
STOCK_70_DESCS = (0x00FCCDB4, 0x00FCCDC0, 0x00FCCDCC, 0x00FCCDD8)

# Exact stock Screen 0x1B bytes (160 B) from ILCE-9M3 fw 4.00 appFw.so @ 0x049B8678
STOCK_SCREEN_1B_FIXTURE = struct.pack(
    "<4I" + "3Q" * 6,
    0x1B, 0x02006069, 6, 0,
    0x200, 0x052E1568, 0,
    0x201, 0x053A3940, 0,
    0x202, 0x05353610, 0,
    0x203, 0x052CD3D8, 0,
    0x204, 0, 0x05368478,
    0x210, 0x052E0BA8, 0,
)

# Stock Thumb-2 bytes @ 0x003237FE..0x00323816 and 0x005131E6..0x005131F4
STOCK_3237FE_BYTES = bytes.fromhex(
    "6068"        # 0x3237fe: ldr r0, [r4, #4]
    "c6f126f5"    # 0x323800: bl #0x8ea250
    "90e86c00"    # 0x323804: ldm.w r0, {r2, r3, r5, r6}
    "04f13401"    # 0x323808: add.w r1, r4, #0x34
    "49f6c020"    # 0x32380c: movw r0, #0x9ac0
    "c0f24b10"    # 0x323810: movt r0, #0x14b
    "6cc1"        # 0x323814: stm r1!, {r2, r3, r5, r6}
)
STOCK_5131E6_BYTES = bytes.fromhex(
    "0221"        # 0x5131e6: movs r1, #2
    "0028"        # 0x5131e8: cmp r0, #0
    "18bf"        # 0x5131ea: it ne
    "0421"        # 0x5131ec: movne r1, #4
    "032c"        # 0x5131ee: cmp r4, #3
    "18bf"        # 0x5131f0: it ne
    "0221"        # 0x5131f2: movne r1, #2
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
        c_srcs.extend([cp_dir / "og_engine.c", cp_dir / "og_tables.c"])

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


HOST_TEST_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ap_og_menu.h"

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK FAILED at line %d: %s\n", __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static void run_screen_1b_test(const uint8_t *stock_1b) {
    a9og_screen_1b_cloned_t cloned;
    CHECK(a9og_ap_clone_screen_1b(NULL, &cloned) == 0);
    CHECK(a9og_ap_clone_screen_1b(stock_1b, NULL) == 0);

    uint8_t bad_hdr[160];
    memcpy(bad_hdr, stock_1b, sizeof(bad_hdr));
    bad_hdr[0] = 0x1C;
    CHECK(a9og_ap_clone_screen_1b(bad_hdr, &cloned) == 0);

    CHECK(a9og_ap_clone_screen_1b(stock_1b, &cloned) == 1);
    CHECK(cloned.screen_id == A9OG_AP_SCREEN_1B_ID);
    CHECK(cloned.title_id == A9OG_AP_SCREEN_1B_TITLE);
    CHECK(cloned.slot_count == A9OG_AP_CLONED_SLOTS);
    CHECK(cloned.flags == 0u);

    /* Slots 0..4 preserved verbatim (0x200..0x204) */
    CHECK(cloned.slots[0].slot_id == 0x200ULL && cloned.slots[0].leaf_ptr == 0x052E1568ULL);
    CHECK(cloned.slots[1].slot_id == 0x201ULL && cloned.slots[1].leaf_ptr == 0x053A3940ULL);
    CHECK(cloned.slots[2].slot_id == 0x202ULL && cloned.slots[2].leaf_ptr == 0x05353610ULL);
    CHECK(cloned.slots[3].slot_id == 0x203ULL && cloned.slots[3].leaf_ptr == 0x052CD3D8ULL);
    CHECK(cloned.slots[4].slot_id == 0x204ULL && cloned.slots[4].leaf_ptr == 0ULL &&
          cloned.slots[4].aux_ptr == 0x05368478ULL);

    /* Slot 5 inserted Open Gate leaf */
    CHECK(cloned.slots[5].slot_id == A9OG_MENU_MOVIE_SPEC);
    CHECK(cloned.slots[5].leaf_ptr == (uint64_t)(uintptr_t)&a9og_movie_spec_leaf);
    CHECK(cloned.slots[5].aux_ptr == 0ULL);

    /* Slot 6 shifted stock 0x210 */
    CHECK(cloned.slots[6].slot_id == 0x210ULL && cloned.slots[6].leaf_ptr == 0x052E0BA8ULL &&
          cloned.slots[6].aux_ptr == 0ULL);

    /* Leaf & option descriptors sanity */
    CHECK(a9og_movie_spec_leaf.title_id == A9OG_TXT_TITLE);
    CHECK(a9og_movie_spec_leaf.scene1 == A9OG_SCENE_SETTING_LIST);
    CHECK(a9og_movie_spec_leaf.scene2 == A9OG_SCENE_INVALID);
    CHECK(a9og_movie_spec_leaf.opt_count == A9OG_OPT_COUNT);
    CHECK(a9og_movie_spec_leaf.opt_array == (uintptr_t)a9og_menu_options);
    CHECK(a9og_movie_spec_profile.id == A9OG_MENU_MOVIE_SPEC);
    CHECK(a9og_menu_options[0].option_id == A9OG_OPT_OFF && a9og_menu_options[0].raw_val == 0u);
    CHECK(a9og_menu_options[1].option_id == A9OG_OPT_4K32 && a9og_menu_options[1].raw_val == 1u);
    CHECK(a9og_menu_options[2].option_id == A9OG_OPT_57K32 && a9og_menu_options[2].raw_val == 2u);
}

static void run_eligibility_and_lifecycle_test(void) {
    a9og_ap_init();
    CHECK(a9og_menu_avail_cb() == 1u);
    CHECK(a9og_menu_enable_cb() == 0u);
    CHECK(a9og_menu_getter() == A9OG_MODE_OFF);

    a9og_ap_env_t env = {0};
    env.in_movie_mode = 1u;
    env.is_ntsc = 1u;
    env.fps_code = 24u;
    env.codec_kind = 0u; /* HS */

    uint8_t prof = 0;
    /* Stock Off always eligible */
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_OFF, &env, &prof) == 1 && prof == A9OG_SS_CODE_6F_24P);
    /* 4K 3:2 23.98p HS/S/S-I eligible on 0x6f */
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_4K32, &env, &prof) == 1 && prof == A9OG_SS_CODE_6F_24P);
    env.codec_kind = 2u; /* S-I */
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_4K32, &env, &prof) == 1 && prof == A9OG_SS_CODE_6F_24P);
    /* 5.7K 3:2 rejects S-I and HDMI, accepts HS/S without HDMI */
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_57K32, &env, &prof) == 0);
    env.codec_kind = 1u; /* S */
    env.hdmi_connected = 1u;
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_57K32, &env, &prof) == 0);
    env.hdmi_connected = 0u;
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_57K32, &env, &prof) == 1 && prof == A9OG_SS_CODE_6F_24P);

    /* Excluded modes: still dial, APS-C, Active SteadyShot, Proxy, 120p */
    env.in_movie_mode = 0u;
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_4K32, &env, &prof) == 0);
    env.in_movie_mode = 1u;
    env.apsc_s35_on = 1u;
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_4K32, &env, &prof) == 0);
    env.apsc_s35_on = 0u;
    env.steadyshot_active = 1u;
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_4K32, &env, &prof) == 0);
    env.steadyshot_active = 0u;
    env.proxy_on = 1u;
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_4K32, &env, &prof) == 0);
    env.proxy_on = 0u;

    /* Reserved 0x70 slot (50p PAL / 59.94p NTSC) gated off by default */
    env.fps_code = 60u;
    env.allow_70_slot = 1u;
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_4K32, &env, &prof) == 0); /* cp_slot70_ready == 0 */
    a9og_ap_get_state()->cp_slot70_ready = 1u;
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_4K32, &env, &prof) == 1 && prof == A9OG_SS_CODE_70_50_60P);
    env.is_ntsc = 0u;
    env.fps_code = 50u;
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_4K32, &env, &prof) == 1 && prof == A9OG_SS_CODE_70_50_60P);
    /* S-I excluded on 0x70 */
    env.codec_kind = 2u;
    CHECK(a9og_ap_check_eligibility(A9OG_MODE_4K32, &env, &prof) == 0);
    /* Restore baseline 24p NTSC HS and reset cp_slot70_ready */
    a9og_ap_get_state()->cp_slot70_ready = 0u;
    env.is_ntsc = 1u;
    env.fps_code = 24u;
    env.codec_kind = 0u;
    env.allow_70_slot = 0u;

    /* Full recording lifecycle + setter lock + RecStop != restore */
    a9og_menu_setter(A9OG_MODE_57K32);
    CHECK(a9og_menu_getter() == A9OG_MODE_57K32);
    CHECK(a9og_ap_get_state()->session_state == A9OG_SES_ARMED);
    CHECK(a9og_menu_enable_cb() == 0u);

    a9og_rpc_req req;
    CHECK(a9og_ap_build_status(&req) == 1 && req.op == A9OG_OP_STATUS && req.api_id == A9OG_IPC_API_ID);
    CHECK(a9og_ap_build_prepare(&req) == 0); /* not PREPARING yet */

    CHECK(a9og_ap_on_prepare_rec(&env) == 1);
    CHECK(a9og_ap_get_state()->session_state == A9OG_SES_PREPARING);
    CHECK(a9og_menu_enable_cb() == 1u); /* menu locked during PREPARING */

    /* Setter MUST ignore attempts to mutate selection while locked */
    a9og_menu_setter(A9OG_MODE_OFF);
    CHECK(a9og_menu_getter() == A9OG_MODE_57K32);

    CHECK(a9og_ap_build_prepare(&req) == 1);
    CHECK(req.op == A9OG_OP_PREPARE && req.mode == A9OG_MODE_57K32 &&
          req.width == 5760u && req.height == 3840u && req.ss_profile == A9OG_SS_CODE_6F_24P);

    CHECK(a9og_ap_build_commit(&req) == 1);
    CHECK(req.op == A9OG_OP_COMMIT && req.mode == A9OG_MODE_57K32 &&
          req.session_id == a9og_ap_get_state()->session_id);

    a9og_rpc_reply rep = {0};
    rep.msg_type = 1u;
    rep.op = A9OG_OP_COMMIT;
    rep.api_id = A9OG_IPC_API_ID;
    rep.magic = A9OG_RPC_MAGIC;
    rep.seq = req.seq;
    rep.status = A9OG_ST_OK;
    rep.generation = 1u;
    rep.boot_epoch = 1u;
    rep.committed_mode = A9OG_MODE_57K32;
    rep.cp_state = A9OG_CP_ACTIVE;
    CHECK(a9og_ap_ingest_reply(&rep) == 1);
    CHECK(a9og_ap_get_state()->cp_generation == 1u);

    CHECK(a9og_ap_on_cp_committed() == 1);
    CHECK(a9og_ap_get_state()->session_state == A9OG_SES_READY);
    CHECK(a9og_ap_on_rec_start() == 1);
    CHECK(a9og_ap_get_state()->session_state == A9OG_SES_ACTIVE);
    /* File split while recording keeps ACTIVE */
    CHECK(a9og_ap_on_rec_start() == 1);
    CHECK(a9og_ap_get_state()->session_state == A9OG_SES_ACTIVE);

    /* RecStop enters DRAINING; CANNOT call on_cp_restored yet and menu stays locked! */
    CHECK(a9og_ap_on_rec_stop() == 1);
    CHECK(a9og_ap_get_state()->session_state == A9OG_SES_DRAINING);
    CHECK(a9og_ap_on_cp_restored() == 0);
    CHECK(a9og_menu_enable_cb() == 1u);
    a9og_menu_setter(A9OG_MODE_4K32);
    CHECK(a9og_menu_getter() == A9OG_MODE_57K32);

    /* AllMovieWriteFinished unlocks RESTORING */
    CHECK(a9og_ap_on_all_movie_write_finished() == 1);
    CHECK(a9og_ap_get_state()->session_state == A9OG_SES_RESTORING);
    CHECK(a9og_ap_build_restore(&req) == 1 && req.op == A9OG_OP_RESTORE && req.mode == A9OG_MODE_OFF);
    CHECK(a9og_ap_on_cp_restored() == 1);
    CHECK(a9og_ap_get_state()->session_state == A9OG_SES_ARMED);
    CHECK(a9og_ap_get_state()->latched_mode == A9OG_MODE_OFF);
    CHECK(a9og_menu_enable_cb() == 0u);

    /* Now menu unlocked and user can switch back to Off */
    a9og_menu_setter(A9OG_MODE_OFF);
    CHECK(a9og_menu_getter() == A9OG_MODE_OFF);
    CHECK(a9og_ap_get_state()->session_state == A9OG_SES_OFF);
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    FILE *fp = fopen(argv[1], "rb");
    CHECK(fp != NULL);
    uint8_t stock_1b[160];
    CHECK(fread(stock_1b, 1, sizeof(stock_1b), fp) == sizeof(stock_1b));
    fclose(fp);

    run_screen_1b_test(stock_1b);
    run_eligibility_and_lifecycle_test();
    puts("HOST_AP_OG_PASS");
    return 0;
}
"""


class OpenGateFrameworkTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.tmp = Path(cls._td.name)
        cls.elf_og = build_cp_elf_og(cls.tmp, enable_og=True)
        cls.secs_og, cls.syms_og = cp.inspect_elf(cls.elf_og)
        cls.elf_std = build_cp_elf_og(cls.tmp, enable_og=False)
        cls.secs_std, cls.syms_std = cp.inspect_elf(cls.elf_std)

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def _new_og_harness(self):
        h = cp.CpUnicornHarness(self.secs_og, self.syms_og, synthetic_gamma=True)
        # Map regions needed for Pilot coexistence + stock Start-Set / Movie hooks
        for base, size in [
            (0x00320000, 0x10000),  # 0x003237FE..0x00323816 patched Movie Start-Set site
            (0x00510000, 0x10000),  # 0x005131E6..0x005131F4 patched 4-scaler split site
            (0x00700000, 0x10000),  # Pilot CODE probe window
            (0x008E0000, 0x10000),  # Stock 0x008EA250 lookup stub
            (0x00FC0000, 0x10000),  # Stock 0x00FCC0C0 / 0x00FCC0D0 Start-Set bundles
            (0x013A0000, 0x10000),  # Movie object @ 0x013A6694
        ]:
            h.mu.mem_map(base, size)

        # Populate stock Start-Set bundle structs @ 0xfcc0c0 & 0xfcc0d0
        h.mu.mem_write(STOCK_6F_BUNDLE, struct.pack("<4I", *STOCK_6F_DESCS))
        h.mu.mem_write(STOCK_70_BUNDLE, struct.pack("<4I", *STOCK_70_DESCS))

        # Place mock stock 0x008EA250 (`bx lr` + code hook returning 0xfcc0c0 for 0x6f, 0xfcc0d0 for 0x70)
        h.mu.mem_write(0x008EA250, bytes.fromhex("7047"))
        h.stock_8ea250_calls = []

        def on_8ea250(mu, _addr, _sz, _ud):
            code = mu.reg_read(A.UC_ARM_REG_R0)
            h.stock_8ea250_calls.append(code)
            if code == SS_6F:
                mu.reg_write(A.UC_ARM_REG_R0, STOCK_6F_BUNDLE)
            elif code == SS_70:
                mu.reg_write(A.UC_ARM_REG_R0, STOCK_70_BUNDLE)
            else:
                mu.reg_write(A.UC_ARM_REG_R0, 0x00FCC000)

        h.mu.hook_add(uc.UC_HOOK_CODE, on_8ea250, begin=0x008EA250, end=0x008EA250)

        # Patch stock 0x003237FE..0x00323816 with real 4-byte BL to a9og_gate_startset.
        # Wrap with 8-byte aligned Thumb prologue/epilogue (`push {r4-r6, lr}` @ 0x3237FC /
        # `pop {r4-r6, pc}` @ 0x323816) so the in-site BL doesn't clobber our harness LR.
        patched_3237fe = bytearray(STOCK_3237FE_BYTES)
        bl_ss = comb.encode_thumb_bw(0x00323800, self.syms_og["a9og_gate_startset"] & ~1, link=True)
        patched_3237fe[2:6] = bl_ss
        h.mu.mem_write(
            0x003237FC,
            bytes.fromhex("70b5") + bytes(patched_3237fe) + bytes.fromhex("70bd"),
        )

        # Patch stock 0x005131E6..0x005131F4 with real 6-byte BL+NOP to a9og_gate_split_rule.
        # Wrap with `push {r3, lr}` @ 0x5131E4 and `mrs r0, apsr; pop {r3, pc}` @ 0x5131F4.
        patched_5131e6 = bytearray(STOCK_5131E6_BYTES)
        bl_sp = comb.encode_thumb_bw(0x005131EE, self.syms_og["a9og_gate_split_rule"] & ~1, link=True)
        patched_5131e6[8:14] = bl_sp + bytes.fromhex("00bf")
        h.mu.mem_write(
            0x005131E4,
            bytes.fromhex("08b5") + bytes(patched_5131e6) + bytes.fromhex("eff3008008bd"),
        )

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

    # ---------- Pillar 1: Linker Budgets & Default-Build Invariance ----------
    def test_1_cp_linker_budgets_and_default_build_invariance(self):
        # Verify OG-enabled ELF fits strict CP memory budgets with PILOT_ST pinned
        self.assertEqual(self.syms_og["a9m3_cp_uipc_v4_status"], uipc.STATUS_VA)
        self.assertLessEqual(self.syms_og["__a9clut_bss_end"], uipc.STATUS_VA)

        rw_og = self.secs_og.get(".data", (0, 0, b""))[1] + self.secs_og.get(".bss", (0, 0, b""))[1]
        rx_og = self.secs_og[".text"][1]
        rw_std = self.secs_std.get(".data", (0, 0, b""))[1] + self.secs_std.get(".bss", (0, 0, b""))[1]
        rx_std = self.secs_std[".text"][1]

        # g_a9og_cp must stay strictly <= 64 B delta in CLUT_RW (budget 32,704 B)
        self.assertEqual(rw_og - rw_std, 64, f"expected +64 B CLUT_RW delta, got +{rw_og - rw_std} B")
        self.assertLessEqual(rw_og, 0x7FC0)
        self.assertLessEqual(rx_og, 0x16000)

        # Required OG symbols present in OG build and absent in default build
        for sym in (
            "g_a9og_cp",
            "a9og_cp_boot_init",
            "a9og_cp_rpc_handle",
            "a9og_cp_select_startset",
            "a9og_cp_want_4_scalers",
            "a9og_gate_startset",
            "a9og_gate_split_rule",
            "a9og_ss_6f_114_bundle",
            "a9og_ss_70_reserved_bundle",
            "a9og_ss_70_ready",
        ):
            self.assertIn(sym, self.syms_og)
            self.assertNotIn(sym, self.syms_std)

        # All OG code/tables must reside inside CLUT_RX; g_a9og_cp inside CLUT_RW
        self.assertGreaterEqual(self.syms_og["g_a9og_cp"], 0x0010A000)
        self.assertLess(self.syms_og["g_a9og_cp"] + 64, uipc.STATUS_VA)
        for sym in ("a9og_gate_startset", "a9og_gate_split_rule", "a9og_ss_6f_114_bundle"):
            va = self.syms_og[sym] & ~1
            self.assertGreaterEqual(va, 0x00112000)
            self.assertLess(va, 0x00128000)

        # Verify stock bytes match real cpapp-b.bin when unpacked firmware is present
        if STOCK_CPAPP.exists():
            blob = STOCK_CPAPP.read_bytes()
            self.assertEqual(
                blob[0x003237FE - CP_LOAD_BASE : 0x003237FE - CP_LOAD_BASE + len(STOCK_3237FE_BYTES)],
                STOCK_3237FE_BYTES,
            )
            self.assertEqual(
                blob[0x005131E6 - CP_LOAD_BASE : 0x005131E6 - CP_LOAD_BASE + len(STOCK_5131E6_BYTES)],
                STOCK_5131E6_BYTES,
            )

        print(
            f"[OG BUDGET] CLUT_RW={rw_og}/32704 B (+{rw_og - rw_std} B, {32704 - rw_og} B free), "
            f"CLUT_RX={rx_og}/90112 B (+{rx_og - rx_std} B, {90112 - rx_og} B free)"
        )

    # ---------- Pillar 2: CP OG RPC v1 State Machine & Coexistence ----------
    def test_2_cp_og_rpc_state_machine_and_coexistence(self):
        h = self._new_og_harness()

        # Boot status snapshot
        r = self._send_og_rpc(h, pack_og_req(OP_STATUS, 1, boot_epoch=0))
        self.assertEqual(r["status"], ST_OK)
        self.assertEqual(r["boot_epoch"], 1)
        self.assertEqual(r["generation"], 0)
        self.assertEqual(r["committed_mode"], MODE_OFF)
        self.assertEqual(r["effective_mode"], MODE_OFF)
        self.assertEqual(r["cp_state"], CP_OFF)
        self.assertEqual(r["slot70_ready"], 0)

        # Negative guards: COMMIT before PREPARE, wrong epoch, wrong gen, bad tuple, unsupported 0x70
        r = self._send_og_rpc(h, pack_og_req(OP_COMMIT, 2, expected_gen=0, session_id=1, mode=MODE_4K32))
        self.assertEqual(r["status"], ST_STATE)

        r = self._send_og_rpc(
            h, pack_og_req(OP_PREPARE, 3, boot_epoch=99, expected_gen=0, session_id=1,
                           width=3840, height=2560, mode=MODE_4K32)
        )
        self.assertEqual(r["status"], ST_EPOCH)

        r = self._send_og_rpc(
            h, pack_og_req(OP_PREPARE, 4, boot_epoch=1, expected_gen=5, session_id=1,
                           width=3840, height=2560, mode=MODE_4K32)
        )
        self.assertEqual(r["status"], ST_STATE)

        # Mismatched raster (5760x3840 with MODE_4K32) -> BAD_ARG
        r = self._send_og_rpc(
            h, pack_og_req(OP_PREPARE, 5, boot_epoch=1, expected_gen=0, session_id=1,
                           width=5760, height=3840, mode=MODE_4K32)
        )
        self.assertEqual(r["status"], ST_BAD_ARG)

        # Reserved 0x70 (50p/60p) rejected cleanly with ST_UNSUPPORTED while slot70_ready==0
        r = self._send_og_rpc(
            h, pack_og_req(OP_PREPARE, 6, boot_epoch=1, expected_gen=0, session_id=1,
                           width=3840, height=2560, mode=MODE_4K32, ss_profile=SS_70, flags=FLAG_ENABLE_70)
        )
        self.assertEqual(r["status"], ST_UNSUPPORTED)

        # Bad magic or wrong source must fall through to stock IPC (not consumed by OG handler)
        h.stock_fallthroughs.clear()
        h.receive_ipc(pack_og_req(OP_STATUS, 7, magic=0xDEADBEEF), source=SRC_AP)
        self.assertEqual(h.stock_fallthroughs, ["stock_ipc"])
        self.assertEqual(h.replies, [])

        h.stock_fallthroughs.clear()
        h.receive_ipc(pack_og_req(OP_STATUS, 8), source=0x12345678)
        self.assertEqual(h.stock_fallthroughs, ["stock_ipc"])

        # Valid PREPARE -> COMMIT -> RESTORE cycle
        r = self._send_og_rpc(
            h, pack_og_req(OP_PREPARE, 10, boot_epoch=1, expected_gen=0, session_id=42,
                           width=3840, height=2560, mode=MODE_4K32, ss_profile=SS_6F)
        )
        self.assertEqual(r["status"], ST_OK)
        self.assertEqual(r["cp_state"], CP_ARMED)
        self.assertEqual(r["committed_mode"], MODE_OFF)
        self.assertEqual(r["generation"], 0)

        # Mismatched session_id on COMMIT -> ST_STATE
        r = self._send_og_rpc(
            h, pack_og_req(OP_COMMIT, 11, boot_epoch=1, expected_gen=0, session_id=99,
                           width=3840, height=2560, mode=MODE_4K32, ss_profile=SS_6F)
        )
        self.assertEqual(r["status"], ST_STATE)

        # Matching COMMIT -> CP_ACTIVE, generation 0 -> 1
        r = self._send_og_rpc(
            h, pack_og_req(OP_COMMIT, 12, boot_epoch=1, expected_gen=0, session_id=42,
                           width=3840, height=2560, mode=MODE_4K32, ss_profile=SS_6F)
        )
        self.assertEqual(r["status"], ST_OK)
        self.assertEqual(r["cp_state"], CP_ACTIVE)
        self.assertEqual(r["committed_mode"], MODE_4K32)
        self.assertEqual(r["generation"], 1)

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
        self.assertEqual((r["committed_mode"], r["generation"]), (MODE_4K32, 1))

        # RESTORE immediately resets to OFF & increments generation 1 -> 2
        r = self._send_og_rpc(h, pack_og_req(OP_RESTORE, 14, boot_epoch=1))
        self.assertEqual(r["status"], ST_OK)
        self.assertEqual(r["committed_mode"], MODE_OFF)
        self.assertEqual(r["effective_mode"], MODE_OFF)
        self.assertEqual(r["cp_state"], CP_OFF)
        self.assertEqual(r["generation"], 2)

    def test_2b_cp_og_cache_coherent_uipc_ram_ops_and_nvram_guard(self):
        h = self._new_og_harness()
        # Map Seg 2 RO + Upper RAM test windows
        for base, size in [
            (0x00DF0000, 0x20000),  # Seg 2 RO (Picture 0x00DFBDE0)
            (0x01150000, 0x10000),  # Reserved SOLID BOOT table (0x0115114C) + lcdfill
            (0x01B00000, 0x10000),  # Upper RAM (0x01B02E6C + NVRAM 0x01B03048..3588)
            (0x01B70000, 0x10000),  # NVRAM 0x01B77C2A..7D2E
            (0x01BD0000, 0x10000),  # NVRAM 0x01BD45AF..4747 + 0x01BD4754
            (0x024B0000, 0x10000),  # Upper RAM layout limits (0x024BF6B0)
            (0x026F0000, 0x10000),  # Upper RAM startup copies (0x026F4B0C / 0x026F73A4)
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
            0x01B03048,  # NVRAM 0x30072 start
            0x01B03136,  # NVRAM 0x30072 old K16 byte
            0x01B03147,  # NVRAM 0x30072 last byte
            0x01B033C8,  # NVRAM 0x30137 start
            0x01B03587,  # NVRAM 0x3015a last byte
            0x01B77C2A,  # NVRAM 0x300af start
            0x01B77D2D,  # NVRAM 0x3008e last byte
            0x01BD45AF,  # NVRAM 0x30074 start
            0x01BD4746,  # NVRAM 0x30114 last byte
            0x00111FC0,  # PILOT_ST
            0x00112000,  # CLUT_RX
            0x0038E2AC,  # IPC hook page
            0x0115114C,  # SOLID BOOT table page
        ]:
            h.mu.mem_write(forbidden, b"\xA5")
            h.receive_ipc(uipc.make_v4_frame(seq, [(forbidden, b"\x5A")], flags=1), source=SRC_AP)
            self.assertEqual(status(), (uipc.UIPC_MAGIC, seq, uipc.RES_BAD_TARGET, forbidden),
                             f"OG_WRITE must reject {forbidden:#x}")
            if forbidden != uipc.STATUS_VA:
                self.assertEqual(bytes(h.mu.mem_read(forbidden, 1)), b"\xA5")
            seq += 1

        # Adjacent non-NVRAM byte right outside 0x30072 (0x01B03044) & after 0x30114 (0x01BD4754) allowed
        h.receive_ipc(uipc.make_v4_frame(seq, [(0x01B03044, b"\x12\x34"), (0x01BD4754, b"\x00")], flags=1), source=SRC_AP)
        self.assertEqual(status(), (uipc.UIPC_MAGIC, seq, uipc.RES_OK, 0x01B03044))
        seq += 1

        # 4) flags=2 (OG_CLEAN) cleans D-cache without mutating target bytes, rejects invalid sizes/ranges
        h.mu.mem_write(0x026F4B0C, b"\xAA\xBB\xCC\xDD")
        clean_ok = struct.pack("<BBBBIIH", uipc.UIPC_TYPE, uipc.UIPC_CMD, uipc.UIPC_VER, 2, seq, 0x026F4B0C, 64)
        h.receive_ipc(clean_ok, source=SRC_AP)
        self.assertEqual(status(), (uipc.UIPC_MAGIC, seq, uipc.RES_OK, 0x026F4B0C))
        self.assertEqual(bytes(h.mu.mem_read(0x026F4B0C, 4)), b"\xAA\xBB\xCC\xDD")
        seq += 1

        # Zero size -> BAD_WIDTH; out-of-range -> BAD_TARGET; unknown flags=3 -> BAD_HEADER
        h.receive_ipc(struct.pack("<BBBBIIH", uipc.UIPC_TYPE, uipc.UIPC_CMD, uipc.UIPC_VER, 2, seq, 0x026F4B0C, 0), source=SRC_AP)
        self.assertEqual(status(), (uipc.UIPC_MAGIC, seq, uipc.RES_BAD_WIDTH, 0x026F4B0C))
        seq += 1
        h.receive_ipc(struct.pack("<BBBBIIH", uipc.UIPC_TYPE, uipc.UIPC_CMD, uipc.UIPC_VER, 2, seq, 0x00112000, 16), source=SRC_AP)
        self.assertEqual(status(), (uipc.UIPC_MAGIC, seq, uipc.RES_BAD_TARGET, 0x00112000))
        seq += 1
        h.receive_ipc(uipc.make_v4_frame(seq, [(0x00700000, b"\x01")], flags=3), source=SRC_AP)
        self.assertEqual(status(), (uipc.UIPC_MAGIC, seq, uipc.RES_BAD_HEADER, 0x00700000))

    # ---------- Pillar 3: Unicorn Execution of Patched Stock 0x323800 & 0x5131EE ----------
    def test_3_cp_unicorn_startset_and_split_rule_hooks(self):
        h = self._new_og_harness()
        movie_obj = 0x013A6694

        def invoke_3237fe(mode_code: int, drive_mode: int) -> tuple[int, int, int, int]:
            # Clear +0x34..+0x44 and set +0x04 (mode_code) and +0x10 (drive_mode)
            h.mu.mem_write(movie_obj, b"\x00" * 0x50)
            h.mu.mem_write(movie_obj + 0x04, struct.pack("<I", mode_code))
            h.mu.mem_write(movie_obj + 0x10, struct.pack("<I", drive_mode))
            h.call(0x003237FC, r4=movie_obj, thumb=True)
            return struct.unpack("<4I", h.mu.mem_read(movie_obj + 0x34, 16))

        def invoke_5131e6(r0_val: int, r4_val: int) -> tuple[int, int]:
            apsr = h.call(0x005131E4, r0=r0_val, r4=r4_val, thumb=True)
            r1_out = h.mu.reg_read(A.UC_ARM_REG_R1)
            z_flag = (apsr >> 30) & 1
            return r1_out, z_flag

        # 1) Mode OFF: 0x323800 returns stock 0xfcc0c0 descriptors verbatim
        self.assertEqual(invoke_3237fe(SS_6F, DRIVE_24P), STOCK_6F_DESCS)
        self.assertEqual(h.stock_8ea250_calls[-1], SS_6F)

        # Split rule in Mode OFF: exact stock behavior for r0=1 (4K/5.7K branch)
        for r4_val in range(8):
            r1_out, z_flag = invoke_5131e6(1, r4_val)
            self.assertEqual(r1_out, 4 if r4_val == 3 else 2)
            self.assertEqual(z_flag, 1 if r4_val == 3 else 0)

        # 2) Commit MODE_4K32 (3840x2560, 0x6f)
        self._send_og_rpc(
            h, pack_og_req(OP_PREPARE, 100, boot_epoch=1, expected_gen=0, session_id=7,
                           width=3840, height=2560, mode=MODE_4K32, ss_profile=SS_6F)
        )
        self._send_og_rpc(
            h, pack_og_req(OP_COMMIT, 101, boot_epoch=1, expected_gen=0, session_id=7,
                           width=3840, height=2560, mode=MODE_4K32, ss_profile=SS_6F)
        )

        # 0x6f + 0x8c0 redirects to CLUT_RX a9og_ss_6f_114_bundle!
        descs = invoke_3237fe(SS_6F, DRIVE_24P)
        self.assertEqual(descs[0], STOCK_6F_DESCS[0])  # stock stop_desc 0xfcc764
        self.assertEqual(descs[1], STOCK_6F_DESCS[1])  # stock release_desc 0xfcc770
        self.assertGreaterEqual(descs[2], 0x00112000)
        self.assertLess(descs[2], 0x00128000)
        self.assertGreaterEqual(descs[3], 0x00112000)
        self.assertLess(descs[3], 0x00128000)

        pre_va, pre_len, pre_cnt = struct.unpack("<3I", h.mu.mem_read(descs[2], 12))
        post_va, post_len, post_cnt = struct.unpack("<3I", h.mu.mem_read(descs[3], 12))
        self.assertEqual((pre_len, pre_cnt), (18 * 32, 18))
        self.assertEqual((post_len, post_cnt), (22 * 32, 22))
        self.assertEqual(pre_va % 32, 0)
        self.assertEqual(post_va % 32, 0)

        # Cross-check trailing 6+6 stock start records directly against local cpapp-b.bin
        if STOCK_CPAPP.exists():
            cp_raw = STOCK_CPAPP.read_bytes()
            pre_bytes = bytes(h.mu.mem_read(pre_va, pre_len))
            post_bytes = bytes(h.mu.mem_read(post_va, post_len))
            self.assertEqual(
                pre_bytes[-192:],
                cp_raw[0x00FCCC34 - CP_LOAD_BASE : 0x00FCCC34 - CP_LOAD_BASE + 192],
            )
            self.assertEqual(
                post_bytes[-192:],
                cp_raw[0x00FCCCF4 - CP_LOAD_BASE : 0x00FCCCF4 - CP_LOAD_BASE + 192],
            )

        # In 4K 3:2 mode, split rule MUST stay stock (2 scalers unless r4==3)
        for r4_val in range(8):
            r1_out, z_flag = invoke_5131e6(1, r4_val)
            self.assertEqual(r1_out, 4 if r4_val == 3 else 2)
            self.assertEqual(z_flag, 1 if r4_val == 3 else 0)

        # Non-matching drive modes (30p 0x820, Active 0x28c0, 60p 0x70/0x7e0) MUST stay stock!
        for mc, drv, expected in [
            (SS_6F, DRIVE_30P, STOCK_6F_DESCS),
            (SS_6F, DRIVE_ACTIVE_24P, STOCK_6F_DESCS),
            (SS_70, DRIVE_60P, STOCK_70_DESCS),
        ]:
            self.assertEqual(invoke_3237fe(mc, drv), expected)
            st_rep = self._send_og_rpc(h, pack_og_req(OP_STATUS, 110 + drv, boot_epoch=0))
            self.assertEqual(st_rep["effective_mode"], MODE_OFF)

        # 3) Commit MODE_57K32 (5760x3840, 0x6f)
        self._send_og_rpc(
            h, pack_og_req(OP_PREPARE, 200, boot_epoch=1, expected_gen=1, session_id=8,
                           width=5760, height=3840, mode=MODE_57K32, ss_profile=SS_6F)
        )
        self._send_og_rpc(
            h, pack_og_req(OP_COMMIT, 201, boot_epoch=1, expected_gen=1, session_id=8,
                           width=5760, height=3840, mode=MODE_57K32, ss_profile=SS_6F)
        )

        # Latch effective_mode=57K32 via Movie entry 0x3237FE
        descs_57k = invoke_3237fe(SS_6F, DRIVE_24P)
        self.assertEqual(descs_57k, descs)  # 4K and 5.7K share exact same 97-reg Start-Set!
        st_rep = self._send_og_rpc(h, pack_og_req(OP_STATUS, 202, boot_epoch=0))
        self.assertEqual(st_rep["effective_mode"], MODE_57K32)
        self.assertEqual(st_rep["redirect_hits"], 2)

        # Split rule in 5.7K 3:2 mode: ALL r4 values keep r1=4 (with Z=1) when r0!=0!
        for r4_val in range(8):
            r1_out, z_flag = invoke_5131e6(1, r4_val)
            self.assertEqual(r1_out, 4)
            self.assertEqual(z_flag, 1)

        # RESTORE immediately reverts both Start-Set and split rule back to stock
        self._send_og_rpc(h, pack_og_req(OP_RESTORE, 203, boot_epoch=1))
        self.assertEqual(invoke_3237fe(SS_6F, DRIVE_24P), STOCK_6F_DESCS)
        self.assertEqual(invoke_5131e6(1, 0), (2, 0))
        self.assertEqual(invoke_5131e6(1, 3), (4, 1))

    # ---------- Pillar 4: AP AArch64 Cross-Compile & Host C Unit Test ----------
    def test_4_ap_aarch64_cross_compile_and_host_unit_tests(self):
        ap_src = ROOT / "native" / "a9clut" / "ap" / "ap_og_menu.c"
        common = ROOT / "native" / "a9clut" / "common"
        ap_inc = ROOT / "native" / "a9clut" / "ap"

        # 4a) Cross-compile ap_og_menu.c for AArch64 firmware target (-Wall -Wextra -Werror)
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

        # 4b) Prepare Screen 0x1B 160-byte binary (verified against stock appFw.so if present)
        stock_1b = STOCK_SCREEN_1B_FIXTURE
        if STOCK_APPFW.exists():
            with STOCK_APPFW.open("rb") as f:
                f.seek(0x049B8678 - 0x10000)
                disk_1b = f.read(160)
            self.assertEqual(disk_1b, STOCK_SCREEN_1B_FIXTURE)
            stock_1b = disk_1b
        bin_1b = self.tmp / "screen_1b_stock.bin"
        bin_1b.write_bytes(stock_1b)

        # 4c) Compile & run host C test driver
        drv_c = self.tmp / "test_ap_og_host.c"
        drv_c.write_text(HOST_TEST_DRIVER_C, encoding="utf-8")
        exe_name = "test_ap_og_host.exe" if sys.platform == "win32" else "test_ap_og_host"
        drv_exe = self.tmp / exe_name
        cp.run_zig([
            "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-DA9OG_HOST_TEST=1",
            f"-I{common}", f"-I{ap_inc}",
            str(ap_src), str(drv_c), "-o", str(drv_exe),
        ])
        res = subprocess.run([str(drv_exe), str(bin_1b)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, f"host AP OG test failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("HOST_AP_OG_PASS", res.stdout)

    # ---------- Pillar 5: Privacy & Attribution Hygiene ----------
    def test_5_privacy_and_gpl_attribution_hygiene(self):
        needle = "1410" + "53"
        og_files = [
            ROOT / "native" / "a9clut" / "common" / "og_proto.h",
            ROOT / "native" / "a9clut" / "cp" / "og_engine.h",
            ROOT / "native" / "a9clut" / "cp" / "og_engine.c",
            ROOT / "native" / "a9clut" / "cp" / "og_tables.c",
            ROOT / "native" / "a9clut" / "cp" / "og_gates.S",
            ROOT / "native" / "a9clut" / "ap" / "ap_og_menu.h",
            ROOT / "native" / "a9clut" / "ap" / "ap_og_menu.c",
        ]
        for path in og_files:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(needle, text, f"unexpected serial string in {path}")
        tables_txt = (ROOT / "native" / "a9clut" / "cp" / "og_tables.c").read_text(encoding="utf-8")
        self.assertIn("Arcane Lantern", tables_txt)
        self.assertIn("https://github.com/ArcaneLantern", tables_txt)
        self.assertIn("GPL-3.0-only", tables_txt)

    # ---------- Pillar 6: Combined Packager (--experimental-open-gate) & Default Invariance ----------
    def test_6_combined_packager_experimental_open_gate(self):
        if not (STOCK_APPFW.exists() and STOCK_CPAPP.exists() and comb.STOCK_APP_DIR.exists()):
            self.skipTest("unpacked stock firmware directory absent")

        out_og = self.tmp / "combined_og"
        manifest_og = comb.build_all(out_og, experimental_open_gate=True)
        self.assertTrue(manifest_og.get("experimental_open_gate"))
        self.assertEqual(manifest_og["uxc_string_count"], len(comb.UXC_STRINGS_WITH_OG))
        self.assertEqual(manifest_og["uxc_banks_patched"], 68)
        self.assertEqual(manifest_og["cp_record"]["cp_build_id"], manifest_og["cpapp"]["build_id"])

        # 6a) Audit patched appFw.so (Screen 0x1B slot 6, 0x1C9C864 == cmp w1, #0x5a7, RELA slot)
        ap_raw = (out_og / "lib" / "appFw.so").read_bytes()
        s1b_off = comb.va_to_file_off(comb.SCREEN1B_VA)
        self.assertEqual(struct.unpack_from("<I", ap_raw, s1b_off + 8)[0], 7)
        # Stock slots 0..5 untouched verbatim
        self.assertEqual(ap_raw[s1b_off + 16 : s1b_off + 16 + 6 * 24], STOCK_SCREEN_1B_FIXTURE[16:])
        og_leaf_va = int(manifest_og["appFw"]["symbols"]["og_movie_spec_leaf"], 16)
        self.assertEqual(struct.unpack_from("<QQQ", ap_raw, s1b_off + 0xA0), (0x5A7, og_leaf_va, 0))
        self.assertEqual(struct.unpack_from("<I", ap_raw, 0x1C9C864)[0], 0x71169C3F)

        # Verify Screen 0x1B slot 6 leaf_ptr relocation is present in .rela.dyn
        with (out_og / "lib" / "appFw.so").open("rb") as fp:
            ef = ELFFile(fp)
            self.assertEqual(ef.num_segments(), 10)
            rela = ef.get_section_by_name(".rela.dyn")
            found_s1b_reloc = False
            for r in rela.iter_relocations():
                if r["r_offset"] == comb.SCREEN1B_VA + 0xA8:
                    self.assertEqual(r["r_info_type"], comb.R_AARCH64_RELATIVE)
                    self.assertEqual(r["r_addend"], og_leaf_va)
                    found_s1b_reloc = True
                    break
            self.assertTrue(found_s1b_reloc, "missing R_AARCH64_RELATIVE for Screen 0x1B slot 6")

        # 6b) Audit linked replay-symbols/a9clut_ap.elf T1..T7 tables & replay OG AP hooks in AArch64 Unicorn
        ap_elf = out_og / "replay-symbols" / "a9clut_ap.elf"
        ap_syms = comb.read_elf_syms(ap_elf)
        with ap_elf.open("rb") as fp:
            ef = ELFFile(fp)
            symtab = ef.get_section_by_name(".symtab")
            for sym_name, expected_bytes in [
                ("a9clut_t1_entries", 4 * 16),
                ("a9clut_t2_entries", 20 * 16),
                ("a9clut_t3_entries", 5 * 16),
                ("a9clut_t5_entries", 5 * 8),
                ("a9clut_t6_entries", 20 * 8),
                ("a9clut_t7_entries", 5 * 8),
            ]:
                (s,) = symtab.get_symbol_by_name(sym_name)
                self.assertEqual(s["st_size"], expected_bytes, f"{sym_name} size mismatch")

            # Load linked a9clut_ap.elf into AArch64 Unicorn at ASLR bias 0x20000000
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
        self.assertEqual(call64("a9og_menu_getter"), MODE_OFF)
        call64("a9og_menu_setter", MODE_57K32)
        self.assertEqual(call64("a9og_menu_getter"), MODE_57K32)
        # Standby quiesce MUST reset volatile Open Gate selection back to OFF (zero I/O)
        call64("a9clut_hook_power_quiesce")
        self.assertEqual(call64("a9og_menu_getter"), MODE_OFF)

        # 6c) Audit all 68 UXC banks + real stock libObj.so @ 0x123560 lookup of all OG strings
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

        # 6d) Audit patched cp/cpapp-b.bin Capstone disassembly for both OG Thumb-2 hooks
        cp_raw = (out_og / "cp" / "cpapp-b.bin").read_bytes()
        cp_syms = comb.read_elf_syms(out_og / "replay-symbols" / "a9clut_cp.elf", mask_thumb=True)
        md_th = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        ins_ss = next(md_th.disasm(cp_raw[0x00323800 - CP_LOAD_BASE : 0x00323804 - CP_LOAD_BASE], 0x00323800))
        self.assertEqual(ins_ss.mnemonic, "bl")
        self.assertEqual(int(ins_ss.op_str.lstrip("#"), 16), cp_syms["a9og_gate_startset"])
        ins_sp = list(md_th.disasm(cp_raw[0x005131EE - CP_LOAD_BASE : 0x005131F4 - CP_LOAD_BASE], 0x005131EE))
        self.assertEqual([i.mnemonic for i in ins_sp], ["bl", "nop"])
        self.assertEqual(int(ins_sp[0].op_str.lstrip("#"), 16), cp_syms["a9og_gate_split_rule"])

        # 6e) Verify default build (experimental_open_gate=False) remains 100% untouched
        out_std = self.tmp / "combined_std"
        manifest_std = comb.build_all(out_std, experimental_open_gate=False)
        self.assertNotIn("experimental_open_gate", manifest_std)
        self.assertEqual(manifest_std["uxc_string_count"], len(comb.UXC_STRINGS_ALL))
        ap_std = (out_std / "lib" / "appFw.so").read_bytes()
        self.assertEqual(struct.unpack_from("<I", ap_std, s1b_off + 8)[0], 6)
        self.assertEqual(struct.unpack_from("<QQQ", ap_std, s1b_off + 0xA0), (0, 0, 0))
        self.assertEqual(struct.unpack_from("<I", ap_std, 0x1C9C864)[0], 0x7116983F)
        cp_std = (out_std / "cp" / "cpapp-b.bin").read_bytes()
        self.assertEqual(cp_std[0x00323800 - CP_LOAD_BASE : 0x00323804 - CP_LOAD_BASE], bytes.fromhex("c6f126f5"))
        self.assertEqual(cp_std[0x005131EE - CP_LOAD_BASE : 0x005131F4 - CP_LOAD_BASE], bytes.fromhex("032c18bf0221"))
        print(
            f"[OG COMBINED] appFw new_relocs={manifest_og['appFw']['new_relocs']}/{manifest_og['appFw']['new_relocs_capacity']}, "
            f"clut_rx={manifest_og['appFw']['clut_rx_used']} B, clut_rw={manifest_og['appFw']['clut_rw_used']} B, "
            f"cp_build_id={manifest_og['cpapp']['build_id'][:16]}..."
        )


if __name__ == "__main__":
    unittest.main()
