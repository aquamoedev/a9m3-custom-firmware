#!/usr/bin/env python3
"""Build patched A9M3 (4.00) appFw.so + UXC language banks with additive custom
shutter sound & slot-management menus, following the A7M4 architecture.

Outputs under a9m3-custom-firmware/output/a9m3-custom-sounds/:
    lib/appFw.so
    share/app/string_*_{horizontal,vertical}.uxc
    build-manifest.json
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
STOCK_FW = (
    ROOT / "unpacked" / "a9m3_fw" / "firmware.tar_unpacked" /
    "0700_part_image" / "dev" / "nflasha15_unpacked"
)
STOCK_APPFW = STOCK_FW / "lib" / "appFw.so"
STOCK_APP_DIR = STOCK_FW / "share" / "app"
STOCK_APPFW_SHA = "81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d"

NATIVE_DIR = HERE / "native" / "a9csnd"
OUT_DIR = HERE / "output" / "a9m3-custom-sounds"

CSND_RX_OFF = 0x05CC0000
CSND_RX_VA  = 0x09580000
CSND_RX_SZ  = 0x00020000

CSND_RW_OFF = 0x05CE0000
CSND_RW_VA  = 0x095A0000
CSND_RW_SZ  = 0x00010000

RELOCATED_JMPREL_VA  = 0x09590000
RELOCATED_JMPREL_OFF = 0x05CD0000
RELOCATED_PHDR_VA    = 0x09598000
RELOCATED_PHDR_OFF   = 0x05CD8000

# Stock A9M3 4.00 appFw.so ELF constants (verified against STOCK_APPFW)
DT_RELA      = 7
DT_RELASZ    = 8
DT_JMPREL    = 23
DT_RELACOUNT = 0x6FFFFFF9

STOCK_RELA_OFF     = 0x0000F3E8
STOCK_RELA_SZ      = 0x017A6918
STOCK_RELACOUNT    = 0x000F9E9A
STOCK_JMPREL_OFF   = 0x017B5D00
STOCK_JMPREL_SZ    = 0x00005028
STOCK_DYNAMIC_OFF  = 0x05457138
STOCK_DYNAMIC_SZ   = 0x00000310
STOCK_SHOFF        = 0x05CB6300
STOCK_SHNUM        = 27

PT_LOAD = 1
PF_X    = 1
PF_W    = 2
PF_R    = 4
R_AARCH64_RELATIVE = 0x403

# Stock Screen[7] (拍摄 -> 快门/静音) in .data.rel.ro
SCREEN7_VA         = 0x049B31F8
SCREEN7_FILE_OFF   = 0x049A31F8  # PT_LOAD[1] off=0x4979158, va=0x4989158 -> va - 0x10000
PT1_DELTA          = 0x00010000

LIVE_CPAPP = HERE / "output" / "live-backup" / "cpapp-b_live.bin"
STOCK_CPAPP = LIVE_CPAPP if LIVE_CPAPP.exists() else (
    ROOT / "unpacked" / "a9m3_fw" / "firmware.tar_unpacked" /
    "0700_part_image" / "dev" / "nflasha8_unpacked" / "cpapp-b.bin"
)
CP_LOAD_BASE = 0x00108000
CP_CAVE_VA   = 0x00D006A4
CP_CAVE_SZ   = 0x2080

# UXC new text IDs (appended to all 68 _horizontal.uxc / _vertical.uxc)
# ID = 0x0200AB44 .. 0x0200AB57 (stored_id = 0x1E00AB44 .. 0x1E00AB57)
UXC_STRINGS = [
    (0x1E00AB44, "自定义快门声音",                 "Custom Shutter Sound"),
    (0x1E00AB45, "选择自定义快门声音或关闭。",      "Selects a custom shutter sound or turns it off."),
    (0x1E00AB46, "导入快门声音",                   "Import Shutter Sound"),
    (0x1E00AB47, "导入、替换或删除自定义快门声音。", "Import, replace, or delete custom shutter sounds."),
    (0x1E00AB48, "快门声音A",                      "Shutter Sound A"),
    (0x1E00AB49, "快门声音B",                      "Shutter Sound B"),
    (0x1E00AB4A, "快门声音C",                      "Shutter Sound C"),
    (0x1E00AB4B, "快门声音D",                      "Shutter Sound D"),
    (0x1E00AB4C, "导入/编辑",                      "Import/Edit"),
    (0x1E00AB4D, "从媒体卡导入、替换或删除快门声音。", "Import, replace, or delete shutter sounds from a media card."),
    (0x1E00AB4E, "删除所有",                       "Delete All"),
    (0x1E00AB4F, "删除所有已导入的快门声音。",       "Deletes all imported custom shutter sounds."),
    (0x1E00AB50, "${v1}",                          "${v1}"),
    (0x1E00AB51, "快门声音",                       "Shutter Sound"),
    (0x1E00AB52, "媒体名称",                       "Media Name"),
    (0x1E00AB53, "",                               ""),
    (0x1E00AB54, "删除所有已导入的快门声音？",       "Delete all imported custom shutter sounds?"),
    (0x1E00AB55, "",                               ""),
    (0x1E00AB56, "是否将此音频文件导入？",           "Import this audio file?"),
    (0x1E00AB57, "是否删除此快门声音？",             "Delete this custom shutter sound?"),
    (0x1E00AB58, "音量调节",                       "Shutter Sound Volume"),
    (0x1E00AB59, "调节自定义快门声音的播放音量。",   "Adjusts custom shutter sound playback volume."),
    (0x1E00AB5A, "1档",                            "Level 1"),
    (0x1E00AB5B, "2档",                            "Level 2"),
    (0x1E00AB5C, "3档",                            "Level 3"),
    (0x1E00AB5D, "",                               ""),
]


def compile_a9csnd() -> Path:
    srcs = [
        NATIVE_DIR / "src" / "sound_core.c",
        NATIVE_DIR / "src" / "convert.c",
        NATIVE_DIR / "src" / "a9_slot_store.c",
        NATIVE_DIR / "src" / "a9_sound_engine.c",
        NATIVE_DIR / "src" / "a9_sd_backend.c",
        NATIVE_DIR / "src" / "a9_private_worker.c",
        NATIVE_DIR / "src" / "a9_private_selector.c",
        NATIVE_DIR / "src" / "a9_menu_tables.c",
        NATIVE_DIR / "src" / "a9_controller_wiring.c",
        NATIVE_DIR / "src" / "a9_menu_hooks.S",
    ]
    out_elf = NATIVE_DIR / "a9csnd.elf"
    cmd = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-musl",
        "-fPIC", "-fvisibility=hidden", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-Wall", "-Wextra",
        f"-I{NATIVE_DIR / 'include'}",
        f"-Wl,-T,{NATIVE_DIR / 'layout.ld'}",
        "-Wl,-Bsymbolic",
        "-shared", "-nostdlib",
        "-o", str(out_elf),
        *[str(s) for s in srcs],
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"zig cc failed:\n{res.stderr}\n{res.stdout}")
    return out_elf


def encode_arm64_b(src_va: int, dst_va: int, link: bool) -> bytes:
    delta = dst_va - src_va
    if delta % 4 != 0:
        raise ValueError(f"Unaligned branch {hex(src_va)} -> {hex(dst_va)}")
    imm26 = delta >> 2
    if not (-(1 << 25) <= imm26 < (1 << 25)):
        raise ValueError(f"Branch out of ±128MiB range: {hex(src_va)} -> {hex(dst_va)}")
    op = 0x94000000 if link else 0x14000000
    return struct.pack("<I", op | (imm26 & 0x03FFFFFF))


def va_to_file_off(va: int) -> int:
    if va < 0x04978D7D:
        return va
    if 0x04989158 <= va < 0x09573500:
        return va - PT1_DELTA
    raise ValueError(f"VA {hex(va)} outside stock PT_LOADs")


def patch_appfw(mod_elf_path: Path, out_so: Path) -> dict:
    stock = STOCK_APPFW.read_bytes()
    sha_in = hashlib.sha256(stock).hexdigest()
    if sha_in != STOCK_APPFW_SHA:
        raise RuntimeError(f"Unexpected stock appFw.so sha256: {sha_in}")

    mod_bytes = mod_elf_path.read_bytes()
    mod_elf = ELFFile(mod_elf_path.open("rb"))
    symtab = mod_elf.get_section_by_name(".symtab")

    def sym(name: str) -> int:
        s = symtab.get_symbol_by_name(name)
        if not s:
            raise KeyError(f"Missing symbol {name} in a9csnd.elf")
        return s[0]["st_value"]

    # Extract RX (.text + .rodata) and RW (.csnd_rw + .data.rel.ro + .got + .data)
    rx_blob = bytearray(CSND_RX_SZ)
    rw_blob = bytearray(CSND_RW_SZ)
    rx_end_va = CSND_RX_VA
    for sec_name in (".text", ".rodata"):
        sec = mod_elf.get_section_by_name(sec_name)
        if sec and sec["sh_size"] > 0:
            off = sec["sh_addr"] - CSND_RX_VA
            rx_blob[off:off + sec["sh_size"]] = sec.data()
            rx_end_va = max(rx_end_va, sec["sh_addr"] + sec["sh_size"])
    if rx_end_va > RELOCATED_JMPREL_VA:
        raise RuntimeError(f"RX end {hex(rx_end_va)} overlaps RELOCATED_JMPREL_VA {hex(RELOCATED_JMPREL_VA)}")
    for sec_name in (".csnd_rw", ".data.rel.ro", ".got", ".data"):
        sec = mod_elf.get_section_by_name(sec_name)
        if sec and sec["sh_size"] > 0:
            off = sec["sh_addr"] - CSND_RW_VA
            rw_blob[off:off + sec["sh_size"]] = sec.data()

    # Check zero relocations in RX, zero unrelocated GOT slots, and collect all R_AARCH64_RELATIVE from a9csnd.elf
    mod_got = mod_elf.get_section_by_name(".got")
    if mod_got and mod_got["sh_size"] > 0:
        raise RuntimeError(f"Unexpected non-empty .got ({mod_got['sh_size']} B) in a9csnd.elf")
    mod_rela = mod_elf.get_section_by_name(".rela.dyn")
    new_relocs: dict[int, int] = {}
    for r in mod_rela.iter_relocations():
        if r["r_info_type"] != R_AARCH64_RELATIVE:
            raise RuntimeError(f"Unexpected reloc type {r['r_info_type']} in a9csnd.elf")
        if r["r_offset"] < CSND_RW_VA:
            raise RuntimeError(f"Unexpected RX reloc at {hex(r['r_offset'])}")
        new_relocs[r["r_offset"]] = r["r_addend"]

    # Place relocated .rela.plt into rx_blob at 0x8000
    jmprel_bytes = stock[STOCK_JMPREL_OFF:STOCK_JMPREL_OFF + STOCK_JMPREL_SZ]
    rx_off_jmprel = RELOCATED_JMPREL_VA - CSND_RX_VA
    rx_blob[rx_off_jmprel:rx_off_jmprel + STOCK_JMPREL_SZ] = jmprel_bytes

    # Extend file buffer to CSND_RW_OFF + CSND_RW_SZ
    out = bytearray(CSND_RW_OFF + CSND_RW_SZ)
    out[:len(stock)] = stock
    # Clear old .rela.plt area (to be reclaimed by expanded .rela.dyn)
    out[STOCK_JMPREL_OFF:STOCK_JMPREL_OFF + STOCK_JMPREL_SZ] = b"\x00" * STOCK_JMPREL_SZ

    # 1. Patch Screen[7] (拍摄 -> 快门/静音) count 10 -> 12 and rows 10 & 11 (音量调节 lives inside 0x59F subpage)
    s7_off = va_to_file_off(SCREEN7_VA)
    assert struct.unpack_from("<I", out, s7_off + 8)[0] == 10
    struct.pack_into("<I", out, s7_off + 8, 12)
    leaf_va = sym("a9_csnd_select_leaf")
    sub_va = sym("a9_csnd_manage_subpage")
    vol_va = sym("a9_csnd_volume_leaf")
    # Row 10 (+0x10 + 10*0x18 = +0x100)
    struct.pack_into("<QQQ", out, s7_off + 0x100, 0x59E, leaf_va, 0)
    # Row 11 (+0x10 + 11*0x18 = +0x118)
    struct.pack_into("<QQQ", out, s7_off + 0x118, 0x59F, 0, sub_va)
    new_relocs[SCREEN7_VA + 0x108] = leaf_va
    new_relocs[SCREEN7_VA + 0x128] = sub_va

    # 2. Patch profile_update max ID check: cmp w1, #0x2ea -> cmp w1, #0x5a2
    assert struct.unpack_from("<I", out, 0x1C9C864)[0] == 0x710BA83F
    struct.pack_into("<I", out, 0x1C9C864, 0x7116883F)  # cmp w1, #0x5a2

    # 3. Patch .text bl/b hooks
    text_hooks = [
        # Startup std::map T1..T7 insertion calls
        (0x17D36A0, sym("a9_tramp_t1_insert"), True),
        (0x17D36F0, sym("a9_tramp_t2_insert"), True),
        (0x17D3734, sym("a9_tramp_t3_insert"), True),
        (0x17D3774, sym("a9_tramp_t4_insert"), True),
        (0x17D37B8, sym("a9_tramp_t5_insert"), True),
        (0x17D37FC, sym("a9_tramp_t6_insert"), True),
        (0x17D3840, sym("a9_tramp_t7_insert"), True),
        # Menu route caller (scr7001_1004_controller::open_screen leaf opener ONLY; do NOT hook 0x223F134 back!)
        (0x223EB14, sym("a9_hook_menu_route"), True),
        # scr7001_1005 (0x2d3 5-option selector) cursor-hover preview
        (0x22413FC, sym("a9_tramp_1005_cursor"), True),
        (0x224142C, sym("a9_tramp_1005_cursor"), True),
        # scr7246 presenter update/snapshot hooks
        (0x1EEE0E0, sym("a9_hook_slot_list_pres_update"), True),
        (0x1EEE960, sym("a9_hook_file_pres_update"), True),
        (0x1F255E4, sym("a9_hook_slot_action_pres_update"), True),
        (0x1E18F94, sym("a9_hook_confirm_pres_update"), True),
        (0x1EEEB38, sym("a9_hook_confirm_pres_update"), True),
        (0x1EEEDA0, sym("a9_hook_confirm_pres_update"), True),
        (0x1E18C74, sym("a9_hook_delall_pres_update"), True),
        (0x1EF0250, sym("a9_hook_delall_pres_update"), True),
        (0x1E0182C, sym("a9_hook_file_pres_snapshot"), False),
    ]
    for site, target, is_bl in text_hooks:
        out[site:site + 4] = encode_arm64_b(site, target, is_bl)

    # 4. Update existing R_AARCH64_RELATIVE entries in .rela.dyn (and file words)
    rela_updates: dict[int, int] = {
        # scr7001_1005 touch / cancel / exit
        0x5197250: sym("a9_tramp_1005_touch"),
        0x5197380: sym("a9_tramp_1005_cancel"),
        0x5197390: sym("a9_tramp_1005_exit"),
        # Sound init & power-on / mem-resume re-registration hooks
        0x5494AA8: sym("a9_hook_snd_init_worker"),
        0x5459268: sym("a9_hook_sequence_power_on"),
        0x545CAE8: sym("a9_hook_sequence_set_audio_signals"),
        # scr7246 controller factories
        0x49C88B8: sym("a9_tramp_card_ctor"),
        0x49C8978: sym("a9_tramp_action_ctor"),
        0x49C8E58: sym("a9_tramp_file_ctor"),
        0x49C8F18: sym("a9_tramp_list_ctor"),
        0x49C91B8: sym("a9_tramp_confirm_ctor"),
        0x49C9338: sym("a9_tramp_delall_ctor"),
        0x49D07D8: sym("a9_tramp_wait_ctor"),
        0x49D0898: sym("a9_tramp_dwait_ctor"),
        # scr7246 controller dtors (vtable [0], [1])
        0x5440730: sym("a9_tramp_card_dtor"),
        0x5440738: sym("a9_tramp_card_dtor_del"),
        0x5440798: sym("a9_tramp_file_dtor"),
        0x54407A0: sym("a9_tramp_file_dtor_del"),
        0x5440800: sym("a9_tramp_confirm_dtor"),
        0x5440808: sym("a9_tramp_confirm_dtor_del"),
        0x5440868: sym("a9_tramp_wait_dtor"),
        0x5440870: sym("a9_tramp_wait_dtor_del"),
        0x5440938: sym("a9_tramp_list_dtor"),
        0x5440940: sym("a9_tramp_list_dtor_del"),
        0x54409A0: sym("a9_tramp_delall_dtor"),
        0x54409A8: sym("a9_tramp_delall_dtor_del"),
        0x5440A08: sym("a9_tramp_dwait_dtor"),
        0x5440A10: sym("a9_tramp_dwait_dtor_del"),
        0x5440A70: sym("a9_tramp_action_dtor"),
        0x5440A78: sym("a9_tramp_action_dtor_del"),
        # 0003_ctrl (Card Select)
        0x5273010: sym("a9_hook_card_confirm"),
        0x5273020: sym("a9_hook_card_cancel"),
        # 0004_ctrl (File Select): keep mt[8] UP (0x23e623c) & mt[12] DOWN (0x23e6344) stock
        0x5273490: sym("a9_hook_file_confirm"),
        0x52734A0: sym("a9_hook_file_cancel"),
        0x52734D0: sym("a9_aux_file_aux1"),
        0x52734E0: sym("a9_hook_file_menu"),
        0x52734F0: sym("a9_hook_file_home"),
        0x5273500: sym("a9_hook_file_close_all"),
        0x5273510: sym("a9_aux_file_aux2"),
        0x5273520: sym("a9_aux_file_aux3"),
        # 0005_ctrl (Import / Delete-Slot Confirm)
        0x52738B0: sym("a9_hook_confirm_ok"),
        0x52738C0: sym("a9_hook_confirm_cancel"),
        0x52738D0: sym("a9_aux_conf_aux0"),
        0x5273910: sym("a9_aux_conf_aux1"),
        0x5273920: sym("a9_aux_conf_aux2"),
        # 0006_ctrl (Wait)
        0x5190410: sym("a9_hook_wait_tick"),
        0x5190420: sym("a9_aux_wait_aux0"),
        0x5190460: sym("a9_aux_wait_aux1"),
        0x5190470: sym("a9_aux_wait_aux2"),
        0x5190480: sym("a9_aux_wait_aux3"),
        0x5190490: sym("a9_aux_wait_aux4"),
        0x51904A0: sym("a9_aux_wait_aux5"),
        0x51904B0: sym("a9_aux_wait_aux6"),
        # 0008_ctrl (Slot List)
        0x5273CE0: sym("a9_hook_slot_list_up"),
        0x5273D00: sym("a9_hook_slot_list_down"),
        0x5273D20: sym("a9_hook_slot_list_confirm"),
        0x5273D30: sym("a9_hook_slot_list_cancel"),
        0x5273D40: sym("a9_hook_slot_list_touch0"),
        0x5273D50: sym("a9_hook_slot_list_touch1"),
        0x5273D80: sym("a9_aux_list_aux0"),
        0x5273D90: sym("a9_aux_list_aux1"),
        # 0009_ctrl (Delete All Confirm)
        0x5283990: sym("a9_hook_delall_ok"),
        # 0010_ctrl (Delete All Wait)
        0x51906B0: sym("a9_hook_delall_wait_tick"),
        0x51906E0: sym("a9_hook_delall_wait_tick"),
        # 0011_ctrl (Slot Action)
        0x5274180: sym("a9_hook_slot_action_confirm"),
        0x52741A0: sym("a9_hook_slot_action_confirm"),
        0x5274190: sym("a9_hook_slot_action_cancel"),
        0x52741D0: sym("a9_aux_act_aux0"),
        0x52741E0: sym("a9_aux_act_aux1"),
    }

    # Update existing .rela.dyn entries and verify every single one was found
    updated_seen = set()
    rel_count = STOCK_RELA_SZ // 24
    rel_tail_off = STOCK_RELA_OFF + STOCK_RELACOUNT * 24
    rel_end_off = STOCK_RELA_OFF + STOCK_RELA_SZ
    for idx in range(rel_count):
        pos = STOCK_RELA_OFF + idx * 24
        r_off, r_info, r_add = struct.unpack_from("<QQq", out, pos)
        if r_off in rela_updates:
            if (r_info & 0xFFFFFFFF) != R_AARCH64_RELATIVE:
                raise RuntimeError(f"RELA slot {hex(r_off)} is not R_AARCH64_RELATIVE")
            new_val = rela_updates[r_off]
            struct.pack_into("<q", out, pos + 16, new_val)
            struct.pack_into("<Q", out, va_to_file_off(r_off), new_val)
            updated_seen.add(r_off)
    missing = set(rela_updates) - updated_seen
    if missing:
        raise RuntimeError(f"Missing RELA slots: {[hex(x) for x in sorted(missing)]}")

    # Insert K new R_AARCH64_RELATIVE entries at the end of the RELACOUNT block
    new_items = sorted(new_relocs.items())
    k_new = len(new_items)
    if k_new * 24 > STOCK_JMPREL_SZ:
        raise RuntimeError(f"Need {k_new*24} B in .rela.dyn, only {STOCK_JMPREL_SZ} B available")

    tail_bytes = bytes(out[rel_tail_off:rel_end_off])
    insert_pos = rel_tail_off
    for i, (r_off, r_add) in enumerate(new_items):
        struct.pack_into("<QQq", out, insert_pos + i * 24, r_off, R_AARCH64_RELATIVE, r_add)
    new_tail_off = insert_pos + k_new * 24
    out[new_tail_off:new_tail_off + len(tail_bytes)] = tail_bytes

    new_relasz = STOCK_RELA_SZ + k_new * 24
    new_relacount = STOCK_RELACOUNT + k_new

    # Write rx_blob and rw_blob into output image
    out[CSND_RX_OFF:CSND_RX_OFF + CSND_RX_SZ] = rx_blob
    out[CSND_RW_OFF:CSND_RW_OFF + CSND_RW_SZ] = rw_blob

    # Update .dynamic tags
    for pos in range(STOCK_DYNAMIC_OFF, STOCK_DYNAMIC_OFF + STOCK_DYNAMIC_SZ, 16):
        d_tag, d_val = struct.unpack_from("<qQ", out, pos)
        if d_tag == 0:
            break
        if d_tag == DT_RELASZ:
            struct.pack_into("<Q", out, pos + 8, new_relasz)
        elif d_tag == DT_JMPREL:
            struct.pack_into("<Q", out, pos + 8, RELOCATED_JMPREL_VA)
        elif d_tag == DT_RELACOUNT:
            struct.pack_into("<Q", out, pos + 8, new_relacount)

    # Update .rela.dyn and .rela.plt section headers so pyelftools/readelf match .dynamic
    shstr_hdr_off = STOCK_SHOFF + 26 * 64
    shstr_off = struct.unpack_from("<Q", out, shstr_hdr_off + 24)[0]
    shstr_sz = struct.unpack_from("<Q", out, shstr_hdr_off + 32)[0]
    shstr = bytes(out[shstr_off:shstr_off + shstr_sz])
    for idx in range(STOCK_SHNUM):
        sh_pos = STOCK_SHOFF + idx * 64
        sh_name = struct.unpack_from("<I", out, sh_pos)[0]
        nm = shstr[sh_name:shstr.find(b"\x00", sh_name)].decode("ascii", "replace")
        if nm == ".rela.dyn":
            struct.pack_into("<Q", out, sh_pos + 32, new_relasz)
        elif nm == ".rela.plt":
            struct.pack_into("<QQ", out, sh_pos + 16, RELOCATED_JMPREL_VA, RELOCATED_JMPREL_OFF)

    # Relocate & extend PHDR table to 0x5cce000 (va=0x0958e000, inside csnd_rx)
    orig_phoff = struct.unpack_from("<Q", stock, 32)[0]
    orig_phnum = struct.unpack_from("<H", stock, 56)[0]
    assert orig_phoff == 0x40 and orig_phnum == 6
    phdrs = bytearray(stock[orig_phoff:orig_phoff + orig_phnum * 56])
    phdrs += struct.pack(
        "<IIQQQQQQ",
        PT_LOAD, PF_R | PF_X, CSND_RX_OFF, CSND_RX_VA, CSND_RX_VA,
        CSND_RX_SZ, CSND_RX_SZ, 0x10000
    )
    phdrs += struct.pack(
        "<IIQQQQQQ",
        PT_LOAD, PF_R | PF_W, CSND_RW_OFF, CSND_RW_VA, CSND_RW_VA,
        CSND_RW_SZ, CSND_RW_SZ, 0x10000
    )
    out[RELOCATED_PHDR_OFF:RELOCATED_PHDR_OFF + len(phdrs)] = phdrs
    struct.pack_into("<Q", out, 32, RELOCATED_PHDR_OFF)
    struct.pack_into("<H", out, 56, orig_phnum + 2)

    out_so.parent.mkdir(parents=True, exist_ok=True)
    out_so.write_bytes(out)
    return {
        "sha256_in": sha_in,
        "sha256_out": hashlib.sha256(out).hexdigest(),
        "bytes_out": len(out),
        "new_relocs": k_new,
        "updated_relocs": len(updated_seen),
        "text_hooks": len(text_hooks),
        "symbols": {
            "select_leaf": hex(leaf_va),
            "manage_subpage": hex(sub_va),
            "volume_leaf": hex(vol_va),
            "menu_route": hex(sym("a9_hook_menu_route")),
            "cursor_tramp": hex(sym("a9_tramp_1005_cursor")),
        },
    }


def encode_thumb_bw(src_va: int, dst_va: int) -> bytes:
    delta = dst_va - (src_va + 4)
    if delta & 1 or not (-(1 << 24) <= delta < (1 << 24)):
        raise ValueError(f"Thumb B.W out of range: {hex(src_va)} -> {hex(dst_va)}")
    s = 1 if delta < 0 else 0
    u = delta & 0x1FFFFFF
    i1 = (u >> 23) & 1
    i2 = (u >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (u >> 12) & 0x3FF
    imm11 = (u >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0x9000 | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def patch_cpapp(out_cp: Path) -> dict:
    cp_elf = NATIVE_DIR / "a9_cp_hooks.elf"
    cmd = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "thumb-freestanding-eabi",
        "-mcpu=cortex_r5",
        "-ffreestanding", "-nostdlib",
        f"-Wl,-T,{NATIVE_DIR / 'cp_layout.ld'}",
        "-o", str(cp_elf),
        str(NATIVE_DIR / "src" / "a9_cp_shutter_hook.S"),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"CP zig cc failed:\n{res.stderr}\n{res.stdout}")

    elf = ELFFile(cp_elf.open("rb"))
    syms = {}
    for s in elf.get_section_by_name(".symtab").iter_symbols():
        if s.name:
            syms[s.name] = s.entry["st_value"] & ~1
    sec = elf.get_section_by_name(".text")
    cave_bytes = sec.data()
    if len(cave_bytes) > CP_CAVE_SZ:
        raise RuntimeError(f"CP cave overflow: {len(cave_bytes)} > {CP_CAVE_SZ}")

    stock_cp = STOCK_CPAPP.read_bytes()
    out = bytearray(stock_cp)
    cave_off = CP_CAVE_VA - CP_LOAD_BASE
    assert out[cave_off:cave_off + len(cave_bytes)] == b"\x00" * len(cave_bytes)
    out[cave_off:cave_off + len(cave_bytes)] = cave_bytes

    expected_prolog = bytes.fromhex("f0b503af2de9000f")
    nop_w = struct.pack("<HH", 0xF3AF, 0x8000)
    for site_va, target_sym in [(0x002B7048, "cp_app_hook"), (0x002B7B78, "cp_pin_hook")]:
        off = site_va - CP_LOAD_BASE
        assert out[off:off + 8] == expected_prolog, f"Unexpected CP prologue at {hex(site_va)}"
        out[off:off + 8] = encode_thumb_bw(site_va, syms[target_sym]) + nop_w

    out_cp.parent.mkdir(parents=True, exist_ok=True)
    out_cp.write_bytes(out)
    return {
        "sha256_in": hashlib.sha256(stock_cp).hexdigest(),
        "sha256_out": hashlib.sha256(out).hexdigest(),
        "cave_va": hex(CP_CAVE_VA),
        "cave_bytes": len(cave_bytes),
        "cp_app_hook": hex(syms["cp_app_hook"]),
        "cp_pin_hook": hex(syms["cp_pin_hook"]),
    }


def patch_uxc_bank(raw: bytes, is_zh: bool) -> bytes:
    if len(raw) < 16 or raw[:4] != b"uxc\x07":
        raise ValueError("Not an indexed uxc\\x07 bank")
    cnt, rem = divmod(struct.unpack_from("<I", raw, 12)[0], 0x1001)
    if rem != 0:
        raise ValueError(f"Unexpected UXC count remainder {rem}")
    first_id = 0x1E000000 + (struct.unpack_from("<H", raw, 10)[0] << 13)
    if first_id != 0x1E00A000:
        raise ValueError(f"Unexpected first_id {hex(first_id)}")
    old_base = (16 + 2 * cnt + 3) & ~3
    old_offs = list(struct.unpack_from(f"<{cnt}H", raw, 16))
    body = bytearray(raw[old_base:])
    # Pad body to 4-byte boundary before appending new records
    while len(body) & 3:
        body.append(0)

    new_cnt = max(cnt, (UXC_STRINGS[-1][0] - first_id) + 1)
    # libObj.so @ 0x123588 computes base = 16 + (((cnt * 0x1001) >> 11) & 0x7ffc)
    # = 16 + ((cnt * 2) & ~3), which truncates down when cnt is odd. Keep new_cnt even!
    if new_cnt & 1:
        new_cnt += 1
    offs = old_offs + [0xFFFF] * (new_cnt - cnt)
    for stored_id, zh_txt, en_txt in UXC_STRINGS:
        idx = stored_id - first_id
        txt = zh_txt if is_zh else en_txt
        rec = struct.pack("<I", stored_id) + txt.encode("utf-8") + b"\x00"
        while len(rec) & 3:
            rec += b"\x00"
        word_off = len(body) // 4
        if word_off < 0xFFFF:
            offs[idx] = word_off
            body.extend(rec)
        else:
            offs[idx] = 0xFFFF

    new_base = 16 + 2 * new_cnt
    assert new_base == 16 + (((new_cnt * 0x1001) >> 11) & 0x7FFC)
    hdr = bytearray(raw[:16])
    struct.pack_into("<I", hdr, 12, new_cnt * 0x1001)
    idx_bytes = struct.pack(f"<{new_cnt}H", *offs)
    return bytes(hdr) + idx_bytes + bytes(body)


def patch_all_uxc(out_app_dir: Path) -> int:
    out_app_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    for src in sorted(STOCK_APP_DIR.glob("string_*_*.uxc")):
        name = src.name
        if not (name.endswith("_horizontal.uxc") or name.endswith("_vertical.uxc")):
            continue
        is_zh = ("simplifiedchinese" in name) or ("traditionalchinese" in name)
        patched = patch_uxc_bank(src.read_bytes(), is_zh)
        (out_app_dir / name).write_bytes(patched)
        count += 1
    return count


def main() -> int:
    mod_elf = compile_a9csnd()
    print(f"[build] compiled {mod_elf}")
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    appfw_info = patch_appfw(mod_elf, OUT_DIR / "lib" / "appFw.so")
    uxc_count = patch_all_uxc(OUT_DIR / "share" / "app")
    manifest = {
        "target": "ILCE-9M3 4.00",
        "appFw": appfw_info,
        "uxc_banks_patched": uxc_count,
        "uxc_strings": [
            {"resource_id": hex(sid - 0x1C000000), "zh": zh, "en": en}
            for sid, zh, en in UXC_STRINGS
        ],
    }
    (OUT_DIR / "build-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
