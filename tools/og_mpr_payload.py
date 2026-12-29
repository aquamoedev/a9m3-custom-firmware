#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern (https://github.com/ArcaneLantern) — GPL-3.0-only + §7 additional terms preserved
# Copyright (C) 2026 A9M3 Custom Firmware Contributors
"""Runtime-conditional libmpr.so Open Gate patcher (3 hooks, 0 stock table edits).

Preserves stock g_videoParamComb (0x002CE3D8) and both MOVZ W5, #0x870 sites
(0x0021FD24, 0x0021FE54) 100% untouched. When stock 16:9 is selected (ctrl.seq == 0),
every call executes exact stock behavior with zero height mutation.

ELF layout (zero new PT_LOAD, zero shifted relocations, preserves 64 KiB congruence):
  - RX PT_LOAD[0] p_filesz/p_memsz extended into existing zero gap: 0x2E4DD4 -> 0x2E5200
  - RW PT_LOAD[1] p_memsz extended in BSS only: 0x164590 -> 0x164678 (reserves 0x459980..0x459A40)
  - Shared 64-byte seqlock control block a9og_mpr_ctrl_t @ mpr_base + 0x00459980:
      +0x00 seq (0=off, odd=updating, even!=0=active)
      +0x04 magic (0x31474F41 "AOG1")
      +0x08 vpc (in {0, 2, 5, 7, 9})
      +0x0C quality (derived mpr VQuality)
      +0x10 frame (mpr_fr in {0, 2, 3, 5, 7})
      +0x14 og_height (2560)
      +0x18 og_width  (3840)
      +0x1C session_id
  - 3 hooks:
      0x000D2390 -> 0x002E4DE0 (primary video stream encoder)
      0x000D2600 -> 0x002E4F60 (secondary/alt video stream encoder)
      0x0021FD80 -> 0x002E50E0 (MP4 box writer height store)
"""
from __future__ import annotations

import hashlib
import struct
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN

MPR_CTRL_VA = 0x00459980
MPR_CTRL_PAGE = MPR_CTRL_VA & ~0xFFF  # 0x00459000
MPR_CTRL_LO = MPR_CTRL_VA & 0xFFF     # 0x980
AOG1_MAGIC_LO = 0x4F41
AOG1_MAGIC_HI = 0x3147

# Program header offsets verified on stock ILCE-9M3 4.00 libmpr.so
PHDR_DELTAS = [
    (0x00000060, 0x002E4DD4, 0x002E5200),  # PT_LOAD[0] p_filesz
    (0x00000068, 0x002E4DD4, 0x002E5200),  # PT_LOAD[0] p_memsz
    (0x000000A0, 0x00164590, 0x00164678),  # PT_LOAD[1] p_memsz (BSS 0x459958 -> 0x459A40)
]


def _encode_a64_b(src: int, dst: int) -> bytes:
    delta = dst - src
    if delta & 3 or not (-(1 << 27) <= delta < (1 << 27)):
        raise ValueError(f"A64 branch out of range: {src:#x} -> {dst:#x}")
    return struct.pack("<I", 0x14000000 | ((delta >> 2) & 0x03FFFFFF))


def _encoder_stub_asm(resume_va: int) -> str:
    """Stub for 0x000D2390 (resume 0xD2394) and 0x000D2600 (resume 0xD2604)."""
    return f"""
        ldrh w0, [x27, #6]
        sub  sp, sp, #48
        stp  x9, x10, [sp]
        stp  x11, x12, [sp, #16]
        mrs  x11, nzcv
        str  x11, [sp, #32]
        adrp x9, #{MPR_CTRL_PAGE:#x}
        add  x9, x9, #{MPR_CTRL_LO:#x}
        ldar w10, [x9]
        cbz  w10, done
        tbnz w10, #0, done
        ldr  w11, [x9, #4]
        mov  w12, #{AOG1_MAGIC_LO:#x}
        movk w12, #{AOG1_MAGIC_HI:#x}, lsl #16
        cmp  w11, w12
        b.ne done
        ldr  w11, [x20, #1896]
        ldr  w12, [x9, #8]
        cmp  w11, w12
        b.ne done
        cmp  w11, #0
        b.eq vpcok
        cmp  w11, #2
        b.eq vpcok
        cmp  w11, #5
        b.eq vpcok
        cmp  w11, #7
        b.eq vpcok
        cmp  w11, #9
        b.ne done
    vpcok:
        ldr  w11, [x20, #1900]
        ldr  w12, [x9, #12]
        cmp  w11, w12
        b.ne done
        ldr  w11, [x20, #1904]
        ldr  w12, [x9, #16]
        cmp  w11, w12
        b.ne done
        cmp  w11, #7
        b.eq frok
        cmp  w11, #5
        b.eq frok
        cmp  w11, #3
        b.eq frok
        cmp  w11, #2
        b.eq frok
        cbnz w11, done
    frok:
        ldrh w11, [x27, #4]
        cmp  w11, #3840
        b.ne done
        cmp  w0, #2160
        b.ne done
        ldr  w12, [x9, #20]
        cmp  w12, #2560
        b.ne done
        dmb  ishld
        ldar w11, [x9]
        cmp  w11, w10
        b.ne done
        mov  w0, #2560
    done:
        ldr  x11, [sp, #32]
        msr  nzcv, x11
        ldp  x11, x12, [sp, #16]
        ldp  x9, x10, [sp]
        add  sp, sp, #48
        b    {resume_va:#x}
    """


def _writer_stub_asm(resume_va: int) -> str:
    """Stub for 0x0021FD80 (resume 0x21FD84): guards `strh w5, [x0, #0x40]`."""
    return f"""
        sub  sp, sp, #48
        stp  x9, x10, [sp]
        stp  x11, x12, [sp, #16]
        mrs  x11, nzcv
        str  x11, [sp, #32]
        adrp x9, #{MPR_CTRL_PAGE:#x}
        add  x9, x9, #{MPR_CTRL_LO:#x}
        ldar w10, [x9]
        cbz  w10, done
        tbnz w10, #0, done
        ldr  w11, [x9, #4]
        mov  w12, #{AOG1_MAGIC_LO:#x}
        movk w12, #{AOG1_MAGIC_HI:#x}, lsl #16
        cmp  w11, w12
        b.ne done
        ldr  w11, [x1, #12]
        ldr  w12, [x9, #8]
        cmp  w11, w12
        b.ne done
        cmp  w11, #0
        b.eq vpcok
        cmp  w11, #2
        b.eq vpcok
        cmp  w11, #5
        b.eq vpcok
        cmp  w11, #7
        b.eq vpcok
        cmp  w11, #9
        b.ne done
    vpcok:
        ldr  w11, [x1, #20]
        ldr  w12, [x9, #12]
        cmp  w11, w12
        b.ne done
        ldr  w11, [x1, #24]
        ldr  w12, [x9, #16]
        cmp  w11, w12
        b.ne done
        cmp  w11, #7
        b.eq frok
        cmp  w11, #5
        b.eq frok
        cmp  w11, #3
        b.eq frok
        cmp  w11, #2
        b.eq frok
        cbnz w11, done
    frok:
        cmp  w6, #3840
        b.ne done
        cmp  w5, #2160
        b.ne done
        ldr  w12, [x9, #20]
        cmp  w12, #2560
        b.ne done
        dmb  ishld
        ldar w11, [x9]
        cmp  w11, w10
        b.ne done
        mov  w5, #2560
    done:
        ldr  x11, [sp, #32]
        msr  nzcv, x11
        ldp  x11, x12, [sp, #16]
        ldp  x9, x10, [sp]
        add  sp, sp, #48
        strh w5, [x0, #64]
        b    {resume_va:#x}
    """


MPR_HOOK_SPECS = [
    (0x000D2390, "600f4079", 0x002E4DE0, _encoder_stub_asm(0x000D2394)),
    (0x000D2600, "600f4079", 0x002E4F60, _encoder_stub_asm(0x000D2604)),
    (0x0021FD80, "05800079", 0x002E50E0, _writer_stub_asm(0x0021FD84)),
]


def build_libmpr_og(stock_mpr: bytes) -> tuple[bytes, dict]:
    """Patch stock libmpr.so in-place (same file size) with runtime-conditional OG hooks."""
    out = bytearray(stock_mpr)
    sha_in = hashlib.sha256(stock_mpr).hexdigest()

    # 1. Verify & extend PT_LOAD[0] RX into zero gap and PT_LOAD[1] RW BSS
    for off, old_v, new_v in PHDR_DELTAS:
        cur = struct.unpack_from("<Q", out, off)[0]
        if cur != old_v:
            raise ValueError(f"Unexpected libmpr PHDR @ {off:#x}: {cur:#x} != {old_v:#x}")
        struct.pack_into("<Q", out, off, new_v)

    # 2. Assemble & place all 3 conditional AArch64 stubs in 0x2E4DE0..0x2E5200
    ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    total_code = 0
    for site_va, old_hex, body_va, asm in MPR_HOOK_SPECS:
        old_b = bytes.fromhex(old_hex)
        if out[site_va:site_va + 4] != old_b:
            raise ValueError(f"Unexpected libmpr stock insn at {site_va:#x}")
        enc, _ = ks.asm(asm, body_va)
        body = bytes(enc)
        if body_va + len(body) > 0x002E5200:
            raise ValueError(f"libmpr stub at {body_va:#x} ({len(body)} B) overflows 0x2E5200")
        if out[body_va:body_va + len(body)] != bytes(len(body)):
            raise ValueError(f"libmpr gap at {body_va:#x} is not zero")
        out[body_va:body_va + len(body)] = body
        out[site_va:site_va + 4] = _encode_a64_b(site_va, body_va)
        total_code += len(body)

    out_bytes = bytes(out)
    return out_bytes, {
        "sha256_in": sha_in,
        "sha256_out": hashlib.sha256(out_bytes).hexdigest(),
        "bytes_out": len(out_bytes),
        "ctrl_va": hex(MPR_CTRL_VA),
        "code_bytes": total_code,
        "hooks_patched": len(MPR_HOOK_SPECS),
        "stock_vpc_table_unchanged": True,
    }
