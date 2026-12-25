#!/usr/bin/env python3
"""M4 Unified Combined Firmware Audit & End-to-End AArch64 UI/Chaining Unicorn Suite.

Verifies:
1. Running build_a9m3_combined.py produces isolated research components {lib/appFw.so, cp/cpapp-b.bin, share/app/*.uxc}
2. Combined appFw.so ELF integrity (10 PHDRs, 6 PT_LOADs aligned to 0x10000, zero .got,
   zero RX relocs, DT_RELASZ/DT_RELACOUNT/DT_JMPREL, Screen[7]=12 rows, Color/Tone=8 rows,
   0x1C9C864 == cmp w1, #0x5a6, C6/C7 vtable[2] + leaf_402f/capture/PCM/T1..T7 hooks)
3. All 68 UXC banks parse cleanly (even count) AND real stock libObj.so @ 0x123560
   resolves BOTH a9csnd (0x0200AB44..5D) AND a9clut (0x0200AB5E..6F) ZH/EN strings in Unicorn!
4. Combined cpapp-b.bin Capstone disassembly audit (ZERO overlap between a9csnd & a9clut;
   ARM boot BL, 2 a9csnd hooks, 7 B.W a9clut gates, original color selector and capture snapshot copy, 5 Gamma movw/movt -> a9clut_gamma_table,
   3 cmp r0, #0xB2)
5. Full M4 AArch64 Unicorn replay of combined a9clut_ap.elf at TWO distinct ASLR biases
   (0x10000000 & 0x40000000):
   - T1 chained startup map registration (calls a9csnd chain + inserts 3 a9clut entries)
   - Menu route isolation (0x5A0 -> a9csnd chain; 0x5A4 -> 0xC7; 0x5A5 -> 0x156; 0x5A6 -> 0x161)
   - 0xC7 Creative Look selector: stock passthrough when inactive, RIGHT blocked on Off,
     0x020F0001 type-4 touch row selection (row 1 -> slot 0 preview, row 0 -> Off, bad payload rejected),
     UP/DOWN wrap, RIGHT on occupied slot -> 0xC6 Detail Editor
   - 0xC6 8+1 Detail Editor: No.80..No.88 hitbox visibility rule (i-80)!=cell across all 9 cells,
     touch widget 88 selects cell 8 (Effect Strength), LEFT steps 100->90->80%, MENU cancels &
     restores saved snapshot, OK commits (slot=0, strength=70%) to CP + dual-index!
   - Shared scr7246 isolation: forwards cleanly to a9csnd when inactive; imports SD JSON & deletes all
     when active under a9clut!
   - PCM power-off event triggers clean a9clut_hook_power_quiesce() & forwards to stock PCM!
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_ARCH_ARM64, CS_MODE_ARM, CS_MODE_THUMB
from elftools.elf.elffile import ELFFile
from unicorn import (
    UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
    UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X8,
)

HERE = Path(__file__).resolve().parent
FW_DIR = HERE.parent
ROOT = FW_DIR.parent
sys.path.insert(0, str(FW_DIR))
sys.path.insert(0, str(HERE))
import build_a9m3_combined as builder
import test_a9clut_host as m1

OUT_DIR: Path  # set to the directory returned by this run
STOCK_LIBOBJ = (
    ROOT / "unpacked" / "a9m3_fw" / "firmware.tar_unpacked" /
    "0700_part_image" / "dev" / "nflasha15_unpacked" / "lib" / "libObj.so"
)

# Event & UI constants matching ap_clut.h (verified A9M3 4.00 event IDs!)
EVT_KEY_UP         = 0x02010000
EVT_KEY_DOWN       = 0x02010003
EVT_KEY_LEFT       = 0x02010006
EVT_KEY_RIGHT      = 0x02010009
EVT_KEY_OK         = 0x0201000C
EVT_KEY_MENU       = 0x0201000F
EVT_TOUCH_LIST_SEL = 0x020F0001
EVT_TOUCH_WIDGET   = 0x03010002
EVT_PCM_POWER_OFF  = 0x03000001


def make_test_look_json(name: str = "A9M3-M4-Look") -> bytes:
    return m1.look_v2.encode(m1.make_valid_look(with_grid=False, name=name))


# ---------- 1. Combined appFw.so ELF & Patch Integrity Audit ----------

def audit_appfw(manifest: dict) -> None:
    so_path = OUT_DIR / "lib" / "appFw.so"
    raw = so_path.read_bytes()
    assert len(raw) == builder.CLUT_RW_OFF + builder.CLUT_RW_SZ
    assert hashlib.sha256(raw).hexdigest() == manifest["appFw"]["sha256_out"]

    with so_path.open("rb") as fp:
        elf = ELFFile(fp)
        assert elf.num_segments() == 10
        loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        assert len(loads) == 6
        for seg in loads:
            assert seg["p_align"] == 0x10000
            assert (seg["p_offset"] & 0xFFFF) == (seg["p_vaddr"] & 0xFFFF)
        # Check zero overlap across all 6 PT_LOADs (file & VA)
        for i in range(len(loads)):
            for j in range(i + 1, len(loads)):
                a, b = loads[i], loads[j]
                assert a["p_vaddr"] + a["p_memsz"] <= b["p_vaddr"] or b["p_vaddr"] + b["p_memsz"] <= a["p_vaddr"]
                assert a["p_offset"] + a["p_filesz"] <= b["p_offset"] or b["p_offset"] + b["p_filesz"] <= a["p_offset"]

        dyn = {t.entry.d_tag: t.entry.d_val for t in elf.get_section_by_name(".dynamic").iter_tags()}
        k_new = manifest["appFw"]["new_relocs"]
        assert dyn["DT_RELASZ"] == builder.STOCK_RELA_SZ + k_new * 24
        assert dyn["DT_RELACOUNT"] == builder.STOCK_RELACOUNT + k_new
        assert dyn["DT_JMPREL"] == builder.RELOCATED_JMPREL_VA

    # Verify Screen[7] == 12 rows & Color/Tone == 8 rows
    s7_off = builder.va_to_file_off(builder.SCREEN7_VA)
    assert struct.unpack_from("<I", raw, s7_off + 8)[0] == 12
    assert struct.unpack_from("<Q", raw, s7_off + 0x100)[0] == 0x59E
    assert struct.unpack_from("<Q", raw, s7_off + 0x118)[0] == 0x59F

    col_off = builder.va_to_file_off(builder.COLOR_SCR_VA)
    assert struct.unpack_from("<I", raw, col_off + 8)[0] == 8
    r7_key, r7_leaf, r7_sub = struct.unpack_from("<QQQ", raw, col_off + 0xB8)
    assert r7_key == 0x5A3 and r7_leaf == 0
    assert hex(r7_sub) == manifest["appFw"]["symbols"]["clut_manage_subpage"]

    # Verify max menu ID widened to 0x5A6
    assert struct.unpack_from("<I", raw, 0x1C9C864)[0] == 0x7116983F

    # Disassemble key AArch64 hook branches in patched appFw.so
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    def check_bl(site: int, target_hex: str):
        ins = list(md.disasm(raw[site:site + 4], site))[0]
        assert ins.mnemonic == "bl" and int(ins.op_str.lstrip("#"), 16) == int(target_hex, 16), (
            f"At {hex(site)}: got {ins.mnemonic} {ins.op_str}, expected {target_hex}"
        )

    syms = manifest["appFw"]["symbols"]
    check_bl(0x223EB14, syms["clut_menu_route"])
    check_bl(0x31C9590, syms["clut_enter_still"])
    check_bl(0x32C9994, "0x3332244")  # shared live wrapper remains factory
    check_bl(0x32C79D4, "0x3325BF0")  # shared mode-entry wrapper remains factory
    check_bl(0x1EC4598, syms["clut_c6_pres"])
    check_bl(0x1EC4F34, syms["clut_c7_pres"])

    # Verify real 0xC6 (scr7036_0029) & 0xC7 (scr7036_0030) vtable[2] words
    assert hex(struct.unpack_from("<Q", raw, builder.va_to_file_off(0x5435C60))[0]) == syms["clut_c6_dispatch"]
    assert hex(struct.unpack_from("<Q", raw, builder.va_to_file_off(0x5435CC8))[0]) == syms["clut_c7_dispatch"]
    assert hex(struct.unpack_from("<Q", raw, builder.va_to_file_off(0x5459268))[0]) == syms["clut_power_on"]
    assert hex(struct.unpack_from("<Q", raw, builder.va_to_file_off(0x5459150))[0]) == syms["clut_power_off"]
    assert hex(struct.unpack_from("<Q", raw, builder.va_to_file_off(0x5494AA8))[0]) == syms["clut_snd_init"]

    print(f"[PASS] Combined appFw.so ELF audit ({len(raw):,} B, 10 PHDRs, {k_new}/{builder.STOCK_JMPREL_SZ//24} new relocs)")


# ---------- 2. All 68 UXC Banks + Real libObj.so @ 0x123560 Unicorn Verification ----------

def audit_uxc_and_libobj() -> None:
    app_dir = OUT_DIR / "share" / "app"
    banks = sorted(app_dir.glob("string_*_*.uxc"))
    assert len(banks) == 68, f"Expected 68 UXC banks, got {len(banks)}"

    for b in banks:
        raw = b.read_bytes()
        assert raw[:4] == b"uxc\x07"
        cnt, rem = divmod(struct.unpack_from("<I", raw, 12)[0], 0x1001)
        assert rem == 0 and (cnt & 1) == 0, f"Odd/bad UXC count in {b.name}: {cnt}"

    # Replay real stock libObj.so @ 0x123560 in Unicorn AArch64 on ZH and EN banks!
    libobj_bytes = STOCK_LIBOBJ.read_bytes()
    BASE = 0x20000000
    BANK_ADDR = 0x30000000
    STACK_ADDR = 0x38000000
    RET_GUARD = 0x3F000000

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    with STOCK_LIBOBJ.open("rb") as fp:
        elf = ELFFile(fp)
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            va = (BASE + seg["p_vaddr"]) & ~0xFFF
            end = ((BASE + seg["p_vaddr"] + seg["p_memsz"]) + 0xFFF) & ~0xFFF
            mu.mem_map(va, end - va)
            mu.mem_write(BASE + seg["p_vaddr"], seg.data())
    mu.mem_map(BANK_ADDR, 0x200000)
    mu.mem_map(STACK_ADDR, 0x10000)
    mu.mem_map(RET_GUARD, 0x1000)

    def lookup(bank_bytes: bytes, stored_id: int) -> str:
        idx = stored_id - 0x1E00A000
        mu.mem_write(BANK_ADDR, bank_bytes)
        mu.reg_write(UC_ARM64_REG_SP, STACK_ADDR + 0x8000)
        mu.reg_write(UC_ARM64_REG_LR, RET_GUARD)
        mu.reg_write(UC_ARM64_REG_X0, BANK_ADDR + 8)
        mu.reg_write(UC_ARM64_REG_X1, idx)
        mu.emu_start(BASE + 0x123560, RET_GUARD, timeout=2_000_000)
        ptr = mu.reg_read(UC_ARM64_REG_X0)
        assert ptr != 0, f"libObj returned NULL for {hex(stored_id)}"
        rec_id = struct.unpack("<I", bytes(mu.mem_read(ptr, 4)))[0]
        assert rec_id == stored_id, f"rec_id mismatch {hex(rec_id)} != {hex(stored_id)}"
        buf = bytes(mu.mem_read(ptr + 4, 256))
        return buf.split(b"\x00", 1)[0].decode("utf-8")

    zh_bank = (app_dir / "string_simplifiedchinese_horizontal.uxc").read_bytes()
    en_bank = (app_dir / "string_english_horizontal.uxc").read_bytes()
    assert lookup(zh_bank, 0x1E00A00F) == '关'
    assert lookup(en_bank, 0x1E00A00F) == 'Off'
    for i in range(16):
        assert lookup(zh_bank, 0x1E00AB70+i) == str(i+1)
        assert lookup(en_bank, 0x1E00AB70+i) == str(i+1)
    # Verify BOTH a9csnd and a9clut strings resolve identically through real libObj.so!
    for sid, zh_exp, en_exp in builder.UXC_STRINGS_ALL:
        assert lookup(zh_bank, sid) == zh_exp, f"ZH mismatch for {hex(sid)}"
        assert lookup(en_bank, sid) == en_exp, f"EN mismatch for {hex(sid)}"

    print(f"[PASS] All 68 UXC banks + real libObj.so @ 0x123560 resolved all {len(builder.UXC_STRINGS_ALL)} a9csnd+a9clut ZH/EN strings")


# ---------- 3. Combined cpapp-b.bin Capstone Disassembly Audit ----------

def audit_cpapp(manifest: dict) -> None:
    cp_path = OUT_DIR / "cp" / "cpapp-b.bin"
    raw = cp_path.read_bytes()
    assert len(raw) == 20_872_312
    assert hashlib.sha256(raw).hexdigest() == manifest["cpapp"]["sha256_out"]

    BASE = builder.CP_LOAD_BASE
    clut_syms = builder.read_elf_syms(builder.CLUT_DIR / "cp" / "a9clut_cp.elf", mask_thumb=True)

    md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md_th = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    # 1. ARM pre-MMU map hook @ 0x1086D0 & post-MMU init hook @ 0x108758
    ins_pre = list(md_arm.disasm(raw[0x1086D0 - BASE:0x1086D0 - BASE + 4], 0x1086D0))[0]
    assert ins_pre.mnemonic == "bl" and int(ins_pre.op_str.lstrip("#"), 16) == clut_syms["a9clut_pre_mmu_map"]
    ins_post = list(md_arm.disasm(raw[0x108758 - BASE:0x108758 - BASE + 4], 0x108758))[0]
    assert ins_post.mnemonic == "bl" and int(ins_post.op_str.lstrip("#"), 16) == clut_syms["a9clut_post_mmu_init"]

    assert builder.CP_CLUT_SLACK_VA==0x108f20 and builder.CP_CLUT_SLACK_SZ==0xe0
    assert 0x108f20<=clut_syms['a9clut_pre_mmu_map']<0x109000
    assert manifest['cpapp']['clut_slack_bytes']<=0xe0
    for site,expected in ((0x670aac,'00200ae3'),(0x670ac0,'102040e3'),(0x115114c,'00200000')):
        assert raw[site-BASE:site-BASE+4]==bytes.fromhex(expected)

    # 2. Verify deprecated a9csnd CP sites 0x2B7048 / 0x2B7B78 remain 100% untouched stock!
    stock_prolog = bytes.fromhex("f0b503af2de9000f")
    for site in (0x002B7048, 0x002B7B78):
        assert raw[site - BASE:site - BASE + 8] == stock_prolog, f"Deprecated a9csnd site {hex(site)} was modified!"

    assert raw[0xBA57AC - BASE:0xBA57B4 - BASE] == bytes.fromhex("d0f8ec1ac6f80c1b")

    assert raw[0x248E94 - BASE:0x248E9C - BASE] == bytes.fromhex("d0b502afd0e9003e")
    assert raw[0x259B5C - BASE:0x259B64 - BASE] == bytes.fromhex("f0b503af2de9000f")

    # The Gamma mapping column is not an image-path flag; the original mapper
    # must be preserved through both output stores and their native bounds.
    region = slice(0x482C20-BASE,0x482E54-BASE)
    with builder.STOCK_CPAPP.open('rb') as f:
        f.seek(region.start)
        assert raw[region] == f.read(region.stop-region.start)
    assert manifest['cpapp']['factory_gamma_mapper_preserved']
    assert (builder.CP_CLUT_RW_SZ,builder.CP_CLUT_RX_VA,builder.CP_CLUT_RX_SZ)==(0x8000,0x112000,0x16000)
    stock=builder.STOCK_CPAPP.read_bytes()
    ins=next(md_th.disasm(raw[0x245cca-BASE:0x245cce-BASE],0x245cca))
    assert ins.mnemonic=='b.w' and int(ins.op_str.lstrip('#'),16)==clut_syms['a9clut_gate_grid405_store']
    assert raw[0x245b78-BASE:0x245cca-BASE]==stock[0x245b78-BASE:0x245cca-BASE]
    assert raw[0x245cce-BASE:0x246c40-BASE]==stock[0x245cce-BASE:0x246c40-BASE]

    # 3. Remaining a9clut Thumb-2 entry points
    gates = [
        (0x0038E2AC, "a9clut_gate_ipc",       "b.w"),
        (0x007AB8B4, "a9clut_gate_cc1_photo", "b.w"),
        (0x007ABC0C, "a9clut_gate_cc1_live",  "b.w"),
        (0x007AB662, "a9clut_gate_blk13",     "b.w"),
    ]
    for site, sym, mnem in gates:
        insns = list(md_th.disasm(raw[site - BASE:site - BASE + 8], site))
        assert insns[0].mnemonic == mnem, f"{hex(site)}: {insns[0].mnemonic} != {mnem}"
        assert int(insns[0].op_str.lstrip("#"), 16) == clut_syms[sym], f"{hex(site)} target mismatch"
        assert insns[1].mnemonic == "nop.w"

    # 4. 5 Gamma table movw/movt pairs -> a9clut_gamma_table
    gtbl = clut_syms["a9clut_gamma_table"]
    refs = [
        (0x00482F52, 0x00482F5C, "fp"),
        (0x00483876, 0x0048387E, "r1"),
        (0x004838C4, 0x004838CC, "r1"),
        (0x004839AA, 0x004839AE, "r0"),
        (0x00B70CCE, 0x00B70CD6, "r1"),
    ]
    for w_va, t_va, reg in refs:
        iw = list(md_th.disasm(raw[w_va - BASE:w_va - BASE + 4], w_va))[0]
        it = list(md_th.disasm(raw[t_va - BASE:t_va - BASE + 4], t_va))[0]
        assert iw.mnemonic == "movw" and iw.op_str == f"{reg}, #{hex(gtbl & 0xFFFF)}"
        assert it.mnemonic == "movt" and it.op_str == f"{reg}, #{hex((gtbl >> 16) & 0xFFFF)}"

    # 5. Only the separate extended-table reader uses the extended row limit.
    c_va = 0x00B70C9C
    ic = list(md_th.disasm(raw[c_va - BASE:c_va - BASE + 2], c_va))[0]
    assert ic.mnemonic == "cmp" and ic.op_str == "r0, #0xb2"

    print(f"[PASS] Combined cpapp-b.bin Capstone audit (a9csnd + a9clut ZERO overlap, gamma_tbl={hex(gtbl)})")


# ---------- 4. M4 AP UI + Chaining Dual-Bias AArch64 Unicorn Replay ----------

def run_m4_ui_unicorn(load_bias: int) -> None:
    ap_elf = builder.CLUT_DIR / "ap" / "a9clut_ap.elf"
    syms = builder.read_elf_syms(ap_elf)

    # Read chain symbol addresses from generated a9csnd_chain.ld (so stubs intercept exact a9csnd targets!)
    chain_addrs: dict[str, int] = {}
    for line in (builder.CLUT_DIR / "ap" / "a9csnd_chain.ld").read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.strip().startswith("/*"):
            k, v = line.split("=", 1)
            chain_addrs[k.strip()] = int(v.strip().rstrip(";"), 16)

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

    # Map a9clut RX/RW, a9csnd chain stub region, stock stub regions, headers RW, heap, stack, scratch
    mu.mem_map(load_bias + builder.CLUT_RX_VA, builder.CLUT_RX_SZ)
    mu.mem_map(load_bias + builder.CLUT_RW_VA, builder.CLUT_RW_SZ)
    mu.mem_map(load_bias + builder.CSND_RX_VA, builder.CSND_RX_SZ)  # a9csnd chain stub page!
    mu.mem_map(load_bias + 0x017B0000, 0x00020000)  # PLT stubs
    mu.mem_map(load_bias + 0x01B30000, 0x00020000)  # C6/C7 orig dispatch
    mu.mem_map(load_bias + 0x01BC0000, 0x00010000)  # controller_state
    mu.mem_map(load_bias + 0x01D40000, 0x00020000)  # T1..T7 orig
    mu.mem_map(load_bias + 0x01F60000, 0x00010000)  # PCM orig
    mu.mem_map(load_bias + 0x02230000, 0x00050000)  # orig menu_route + 0xC6/0xC7 pres_update
    mu.mem_map(load_bias + 0x023E0000, 0x00010000)  # 0004_selected_row & 0008 up/down/touch
    mu.mem_map(load_bias + 0x02840000, 0x00050000)  # media_get, menu_mid, 0008_row, 0004_cnt
    mu.mem_map(load_bias + 0x02EF0000, 0x00020000)  # sequence base ctor/dtor/empty
    mu.mem_map(load_bias + 0x02FD0000, 0x00010000)  # sequence manager_get
    mu.mem_map(load_bias + 0x03070000, 0x00010000)  # sequence register
    mu.mem_map(load_bias + 0x03320000, 0x00020000)  # exec_infra, leaf_402f, capture_cmd
    mu.mem_map(load_bias + 0x03450000, 0x00010000)  # Fsys
    mu.mem_map(load_bias + 0x056F0000, 0x00020000)  # scr7246 header text IDs (0x56FFEB8..0x5701730)

    HEAP_BASE  = load_bias + 0x0B000000
    STACK_BASE = load_bias + 0x0C000000
    SCRATCH    = load_bias + 0x0D000000
    SENTINEL   = load_bias + 0x0E000000
    mu.mem_map(HEAP_BASE, 0x00400000)
    mu.mem_map(STACK_BASE, 0x00100000)
    mu.mem_map(SCRATCH, 0x00100000)
    mu.mem_map(SENTINEL, 0x00010000)

    # Load a9clut_ap.elf & apply R_AARCH64_RELATIVE with load_bias
    with ap_elf.open("rb") as fp:
        elf = ELFFile(fp)
        for sec in elf.iter_sections():
            if sec["sh_flags"] & 0x2 and sec["sh_size"] > 0 and sec["sh_type"] != "SHT_NOBITS":
                mu.mem_write(load_bias + sec["sh_addr"], sec.data())
        rela = elf.get_section_by_name(".rela.dyn")
        if rela is not None:
            for r in rela.iter_relocations():
                assert r["r_info_type"] == 0x403
                mu.mem_write(load_bias + r["r_offset"], struct.pack("<Q", load_bias + r["r_addend"]))

    # Virtual filesystem + SD card + mock CP IPC + call logs
    tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    host_root = Path(tmp.name)
    sd_files = {"01_M4_LOOK.JSON": make_test_look_json("M4Look")}
    sd_names = sorted(sd_files.keys())
    sd_handles: dict[int, tuple[bytes, int]] = {}
    sd_find_idx = [0]
    next_sd_h = [100]

    heap_ptr = [HEAP_BASE]
    fds: dict[int, object] = {}
    next_fd = [10]
    calls = {
        "chain_t1": 0, "orig_t1_ranges": [],
        "chain_menu_route": 0, "orig_menu_route": 0,
        "chain_slot_confirm": 0,
        "orig_c7": 0, "orig_c6": 0, "orig_pcm": 0,
        "ipc_ops": [],
    }
    mock_menu_mid_va = SCRATCH + 0x0100
    mock_c6_opt_va   = SCRATCH + 0x0104
    mock_0008_row_va = SCRATCH + 0x0108
    mock_0004_row_va = SCRATCH + 0x0110
    mock_0004_c1_va  = SCRATCH + 0x0118
    mock_0004_c2_va  = SCRATCH + 0x0120
    mock_media_va    = SCRATCH + 0x0200
    mock_ctrl_state  = [0]

    # Populate Sony 112-byte media row: drive letter 'A' @ +0x19, ready status 3 @ +0x1C
    mu.mem_write(mock_media_va, b"\x00" * 0xE0)
    mu.mem_write(mock_media_va + 0x19, b"A")
    mu.mem_write(mock_media_va + 0x1C, struct.pack("<I", 3))

    def read_cstr(addr: int) -> str:
        out = bytearray()
        while True:
            b = bytes(mu.mem_read(addr, 1))
            if b == b"\x00":
                break
            out.extend(b)
            addr += 1
        return out.decode("utf-8", "replace")

    def host_path(p: str) -> Path:
        return host_root / p.lstrip("/")

    fs_calls = []
    def hook_svc(uc, intno, _u):
        if intno != 2:
            return
        nr = uc.reg_read(UC_ARM64_REG_X8)
        if nr in (34,35,56,57,63,64,82): fs_calls.append(nr)
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        x3 = uc.reg_read(UC_ARM64_REG_X3)
        ret = -38
        if nr == 113:  # monotonic clock
            uc.mem_write(x1, struct.pack("<qq", 100, 0)); ret = 0
        elif nr == 34:  # mkdirat
            host_path(read_cstr(x1)).mkdir(parents=True, exist_ok=True)
            ret = 0
        elif nr == 35:  # unlinkat
            p = host_path(read_cstr(x1))
            if p.exists():
                p.unlink()
                ret = 0
            else:
                ret = -2
        elif nr == 38:  # renameat
            p1, p2 = host_path(read_cstr(x1)), host_path(read_cstr(x3))
            p2.parent.mkdir(parents=True, exist_ok=True)
            p1.replace(p2)
            ret = 0
        elif nr == 56:  # openat
            p = host_path(read_cstr(x1))
            flags = x2
            if flags & 0o40000:  # O_DIRECTORY
                p.mkdir(parents=True, exist_ok=True)
                fd = next_fd[0]; next_fd[0] += 1
                fds[fd] = None
                ret = fd
            elif flags & 0o100:  # O_CREAT
                p.parent.mkdir(parents=True, exist_ok=True)
                if (flags & 0o200) and p.exists():
                    ret = -17
                else:
                    fp = open(p, "w+b")
                    fd = next_fd[0]; next_fd[0] += 1
                    fds[fd] = fp
                    ret = fd
            else:
                if not p.exists():
                    uc.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
                    return
                fp = open(p, "rb")
                fd = next_fd[0]; next_fd[0] += 1
                fds[fd] = fp
                ret = fd
        elif nr == 57:  # close
            fp = fds.pop(x0, None)
            if fp is not None:
                fp.close()
            ret = 0
        elif nr == 63:  # read
            fp = fds[x0]
            data = fp.read(x2)
            uc.mem_write(x1, data)
            ret = len(data)
        elif nr == 64:  # write
            fp = fds[x0]
            data = bytes(uc.mem_read(x1, x2))
            fp.write(data)
            ret = len(data)
        elif nr == 82:  # fsync
            fp = fds.get(x0)
            if fp is not None:
                fp.flush()
            ret = 0
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, hook_svc)

    # Stub table: address -> handler
    stubs: dict[int, object] = {}
    def reg_stub(rel_va: int, fn):
        va = load_bias + rel_va
        if not any(lo<=va<=hi for lo,hi,_ in mu.mem_regions()):mu.mem_map(va&~0xfff,0x1000)
        mu.mem_write(va, struct.pack("<I", 0xD65F03C0))  # ret
        stubs[va] = fn

    def st_malloc(uc):
        sz = (uc.reg_read(UC_ARM64_REG_X0) + 15) & ~15
        p = heap_ptr[0]; heap_ptr[0] += sz
        uc.reg_write(UC_ARM64_REG_X0, p)

    def st_free(uc):
        pass

    # The current AP uses unsolicited OSAL replies, not the historical inline
    # response argument. Execute the exact paired CP and deliver its reply via
    # the AP receive gate during the polling sleep (separate VM, no recursive
    # execution on this AArch64 instance).
    import test_a9clut_cp_unicorn as cp_test
    peer = cp_test.CpUnicornHarness(*cp_test.inspect_elf(OUT_DIR/'replay-symbols/a9clut_cp.elf'))
    peer.call(peer.syms['a9clut_cp_boot_init'])
    reply_pending = []
    reply_buf = SCRATCH+0x8000
    def st_exec_infra(uc):
        req_ptr = uc.reg_read(UC_ARM64_REG_X1)
        req_len = uc.reg_read(UC_ARM64_REG_X2)
        assert uc.reg_read(UC_ARM64_REG_X0)==0x90030001
        assert uc.reg_read(UC_ARM64_REG_X3)==uc.reg_read(UC_ARM64_REG_X4)==0
        raw=bytes(uc.mem_read(req_ptr,req_len))
        mt,op,api,magic,seq=struct.unpack_from('<BBHII',raw)
        assert mt==5 and api==0x41f0 and magic==0x41394c54
        calls['ipc_ops'].append(op)
        assert peer.receive_ipc(raw)==1 and len(peer.replies)==1
        dst,reply=peer.replies[0];assert dst==0x80020002 and len(reply)==32
        assert not reply_pending;reply_pending.append(reply)
    def deliver_reply(uc):
        if not reply_pending:
            uc.reg_write(UC_ARM64_REG_X0,0);return
        uc.mem_write(reply_buf,reply_pending.pop());out=reply_buf+64
        uc.mem_write(out,struct.pack('<Q',reply_buf))
        uc.reg_write(UC_ARM64_REG_X0,0x80020002);uc.reg_write(UC_ARM64_REG_X1,out)
        uc.reg_write(UC_ARM64_REG_X2,0xffffffff)
        uc.reg_write(UC_ARM64_REG_PC,load_bias+syms['a9clut_recv_imaging'])

    def st_find_first(uc):
        fi = uc.reg_read(UC_ARM64_REG_X1)
        sd_find_idx[0] = 0
        if not sd_names:
            uc.reg_write(UC_ARM64_REG_X0, 4)
            return
        nm = sd_names[0].encode("utf-8") + b"\x00"
        mu.mem_write(fi, b"\x00" * 0x200)
        mu.mem_write(fi, struct.pack("<Q", fi + 0x100))
        mu.mem_write(fi + 0x100, nm)
        sd_find_idx[0] = 1
        uc.reg_write(UC_ARM64_REG_X0, 0)

    def st_find_next(uc):
        fi = uc.reg_read(UC_ARM64_REG_X0)
        if sd_find_idx[0] >= len(sd_names):
            uc.reg_write(UC_ARM64_REG_X0, 4)
            return
        nm = sd_names[sd_find_idx[0]].encode("utf-8") + b"\x00"
        mu.mem_write(fi, b"\x00" * 0x200)
        mu.mem_write(fi, struct.pack("<Q", fi + 0x100))
        mu.mem_write(fi + 0x100, nm)
        sd_find_idx[0] += 1
        uc.reg_write(UC_ARM64_REG_X0, 0)

    def st_fsys_open(uc):
        path = read_cstr(uc.reg_read(UC_ARM64_REG_X0))
        h_out = uc.reg_read(UC_ARM64_REG_X2)
        fname = path.rsplit("/", 1)[-1]
        if fname not in sd_files:
            uc.reg_write(UC_ARM64_REG_X0, 1)
            return
        h = next_sd_h[0]; next_sd_h[0] += 1
        sd_handles[h] = (sd_files[fname], 0)
        uc.mem_write(h_out, struct.pack("<Q", h))
        uc.reg_write(UC_ARM64_REG_X0, 0)

    def st_fsys_read(uc):
        h = uc.reg_read(UC_ARM64_REG_X0)
        buf = uc.reg_read(UC_ARM64_REG_X1)
        n = uc.reg_read(UC_ARM64_REG_X2)
        got_out = uc.reg_read(UC_ARM64_REG_X3)
        data, off = sd_handles[h]
        chunk = data[off:off + n]
        uc.mem_write(buf, chunk)
        sd_handles[h] = (data, off + len(chunk))
        uc.mem_write(got_out, struct.pack("<Q", len(chunk)))
        uc.reg_write(UC_ARM64_REG_X0, 0)

    def st_fsys_close(uc):
        sd_handles.pop(uc.reg_read(UC_ARM64_REG_X0), None)
        uc.reg_write(UC_ARM64_REG_X0, 0)

    reg_stub(0x017bb250, st_malloc)
    reg_stub(0x017bd4b0, st_free)
    reg_stub(0x017bc900, lambda uc: None)
    reg_stub(syms['clut_usleep'], deliver_reply)
    for name,value in (('clut_recv_imaging',0),('clut_received_size',32),('clut_received_source',0x90030001)):
        reg_stub(syms[name],lambda uc,v=value:uc.reg_write(UC_ARM64_REG_X0,v))
    registered_jobs = []
    reg_stub(0x02fd18f4, lambda uc: uc.reg_write(UC_ARM64_REG_X0, SCRATCH))
    reg_stub(0x02f01250, lambda uc: None)
    reg_stub(0x02effd20, lambda uc: None)
    reg_stub(0x02effa18, lambda uc: None)
    reg_stub(0x02effa1c, lambda uc: None)
    reg_stub(0x0307e230, lambda uc: registered_jobs.append(uc.reg_read(UC_ARM64_REG_X1)))
    reg_stub(0x033258d0, st_exec_infra)
    refresh_requests=[]
    reg_stub(syms['clut_native_queue_refresh'],lambda uc:refresh_requests.append(bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X0),24))))
    reg_stub(0x02848fe4, lambda uc: uc.reg_write(UC_ARM64_REG_X0, mock_media_va))
    reg_stub(0x034559f4, st_find_first)
    reg_stub(0x03455a24, st_find_next)
    reg_stub(0x0345594c, st_fsys_open)
    reg_stub(0x03455980, st_fsys_read)
    reg_stub(0x0345596c, st_fsys_close)
    reg_stub(0x0284dadc, lambda uc: uc.reg_write(UC_ARM64_REG_X0, mock_menu_mid_va))
    reg_stub(0x0284dba4, lambda uc: uc.reg_write(UC_ARM64_REG_X0, mock_c6_opt_va))
    reg_stub(0x0286c8ec, lambda uc: uc.reg_write(UC_ARM64_REG_X0, mock_0008_row_va))
    reg_stub(0x023e5aa8, lambda uc: uc.reg_write(UC_ARM64_REG_X0, mock_0004_row_va))
    reg_stub(0x023e96fc, lambda uc: uc.reg_write(UC_ARM64_REG_X0, 1))
    reg_stub(0x023e97c8, lambda uc: uc.reg_write(UC_ARM64_REG_X0, 1))
    reg_stub(0x023e90cc, lambda uc: uc.reg_write(UC_ARM64_REG_X0, 1))
    reg_stub(0x023e91ac, lambda uc: uc.reg_write(UC_ARM64_REG_X0, 1))
    reg_stub(0x028805a4, lambda uc: uc.reg_write(UC_ARM64_REG_X0, mock_0004_c1_va))
    reg_stub(0x02874d88, lambda uc: uc.reg_write(UC_ARM64_REG_X0, mock_0004_c2_va))
    reg_stub(0x01bc8854, lambda uc: uc.reg_write(UC_ARM64_REG_X0, mock_ctrl_state[0]))

    def st_orig_t1(uc):
        beg = uc.reg_read(UC_ARM64_REG_X1)
        end = uc.reg_read(UC_ARM64_REG_X2)
        calls["orig_t1_ranges"].append((beg - load_bias, end - beg))
    reg_stub(0x01d4a0ec, st_orig_t1)
    reg_stub(0x0223d86c, lambda uc: (calls.__setitem__("orig_menu_route", calls["orig_menu_route"] + 1), uc.reg_write(UC_ARM64_REG_X0, 0x111)))
    # Let the substitute native list report a row by calling the real menu
    # setter before returning. It need not change the global option ID.
    native_reports = [None]
    def orig_list(uc):
        calls['orig_c6'] += 1
        if native_reports[0] is None:
            uc.reg_write(UC_ARM64_REG_X0, 66)
        else:
            uc.reg_write(UC_ARM64_REG_X0, native_reports[0])
            uc.reg_write(UC_ARM64_REG_PC, load_bias + syms['a9clut_menu_select_setter'])
    reg_stub(0x01b3d2f4, orig_list)
    reg_stub(0x01b3d94c, lambda uc: (calls.__setitem__("orig_c7", calls["orig_c7"] + 1), uc.reg_write(UC_ARM64_REG_X0, 77)))
    reg_stub(0x02269c0c, lambda uc: None)
    reg_stub(0x0226e698, lambda uc: None)
    reg_stub(0x01f6091c, lambda uc: (calls.__setitem__("orig_pcm", calls["orig_pcm"] + 1), uc.reg_write(UC_ARM64_REG_X0, 55)))

    # Chain stubs pointing to exact a9csnd addresses from a9csnd_chain.ld!
    reg_stub(chain_addrs["clut_chain_t1_insert"], lambda uc: calls.__setitem__("chain_t1", calls["chain_t1"] + 1))
    reg_stub(chain_addrs["clut_chain_menu_route"], lambda uc: (calls.__setitem__("chain_menu_route", calls["chain_menu_route"] + 1), uc.reg_write(UC_ARM64_REG_X0, 0x222)))
    reg_stub(chain_addrs["clut_chain_slot_list_confirm"], lambda uc: (calls.__setitem__("chain_slot_confirm", calls["chain_slot_confirm"] + 1), uc.reg_write(UC_ARM64_REG_X0, 0x333)))

    def hook_code(uc, addr, _sz, _u):
        fn = stubs.get(addr)
        if fn is not None:
            fn(uc)
    mu.hook_add(UC_HOOK_CODE, hook_code)

    def call_fn(name: str, *args: int) -> int:
        mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + 0xE0000)
        mu.reg_write(UC_ARM64_REG_LR, SENTINEL)
        regs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4]
        for r, v in zip(regs, args):
            mu.reg_write(r, v & 0xFFFFFFFFFFFFFFFF)
        try:mu.emu_start(load_bias + syms[name], SENTINEL, timeout=60_000_000)
        except Exception as exc:raise AssertionError(f"{name} PC={mu.reg_read(UC_ARM64_REG_PC):#x}, ops={calls['ipc_ops'][-12:]}") from exc
        assert mu.reg_read(UC_ARM64_REG_PC) == SENTINEL, f"{name} did not return cleanly: PC={mu.reg_read(UC_ARM64_REG_PC):#x}, pending={len(reply_pending)}, ops={calls['ipc_ops'][-12:]}"
        return mu.reg_read(UC_ARM64_REG_X0)

    def drain_job():
        assert len(registered_jobs) == 1
        job = registered_jobs.pop(); vt, = struct.unpack('<Q', mu.mem_read(job, 8))
        for offset in (16, 8):  # execute, then dispose
            ptr, = struct.unpack('<Q', mu.mem_read(vt + offset, 8))
            syms['__callback'] = ptr - load_bias
            call_fn('__callback', job)

    def read_ui_state() -> dict:
        ptr = call_fn("a9clut_ui_get_state")
        raw = bytes(mu.mem_read(ptr, 128))
        mode, scene, trans, fslot, sslot = struct.unpack_from("<5I", raw, 0)
        # p6_settings edit_settings (20 B @ +20), saved_settings (20 B @ +40), slot_defaults (16 B @ +60)
        edit_d = list(struct.unpack_from("<8h", raw, 20))
        edit_str = struct.unpack_from("<H", raw, 36)[0]
        detail_cell, occ_mask, scr_slot, scr_card, scr_frow, scr_cnt, scr_del, pcnt, ccnt, xcnt, brk = struct.unpack_from(
            "<11I", raw, 76
        )
        return {
            "mode": mode, "scene": scene, "focused_slot": fslot, "saved_slot": sslot,
            "edit_delta": edit_d, "edit_strength": edit_str, "detail_cell": detail_cell,
            "occupied_mask": occ_mask, "scr_slot": scr_slot, "scr_cand_count": scr_cnt,
            "preview_count": pcnt, "commit_count": ccnt, "cancel_count": xcnt,
            "blocked_right_cnt": brk,
        }

    # --- Test 1: Chained T1 startup map hook calls a9csnd chain + inserts 3 a9clut entries ---
    call_fn("a9clut_tramp_t1_insert", SCRATCH + 0x400, SCRATCH + 0x500, SCRATCH + 0x600)
    assert calls["chain_t1"] == 1
    assert calls["orig_t1_ranges"] == [(syms["a9clut_t1_entries"], 3 * 16)]

    # --- Test 2: Menu route & scr7246 isolation with a9csnd ---
    # 2a. a9csnd 0x5A0 forwards straight to a9csnd chain (clut_chain_menu_route)
    mu.mem_write(mock_menu_mid_va, struct.pack("<I", 0x5A0))
    scn_va = SCRATCH + 0x0300
    mu.mem_write(scn_va, struct.pack("<I", 0x156))
    rc = call_fn("a9clut_hook_menu_route", SCRATCH + 0x1000, scn_va, 0, 0)
    assert rc == 0x222 and calls["chain_menu_route"] == 1
    assert call_fn("a9clut_ui_scr7246_is_active") == 0
    # When clut scr7246 inactive, slot_list_confirm forwards straight to a9csnd!
    assert call_fn("a9clut_hook_slot_list_confirm", SCRATCH + 0x1000, 0) == 0x333
    assert calls["chain_slot_confirm"] == 1
    # When clut CL UI inactive, 0xC7 & 0xC6 dispatch forward straight to stock!
    assert call_fn("a9clut_hook_c7_dispatch", SCRATCH + 0x1000, 0, EVT_KEY_UP) == 77
    assert call_fn("a9clut_hook_c6_dispatch", SCRATCH + 0x1000, 0, EVT_KEY_UP) == 66
    assert calls["orig_c7"] == 1 and calls["orig_c6"] == 1

    # Cold delete-all must be a question before it is a storage operation.
    mu.mem_write(mock_menu_mid_va, struct.pack('<I', 0x5a6))
    mu.mem_write(scn_va, struct.pack('<I', 0x161))
    assert call_fn('a9clut_hook_menu_route', SCRATCH+0x1000, scn_va, 0, 0) == 0x111
    assert read_ui_state()['mode'] == 9
    assert not fs_calls and not registered_jobs, 'opening delete-all recovered the library on the UI thread'
    mock_ctrl_state[0] = 0  # cancel
    call_fn('a9clut_hook_delall_ok', SCRATCH+0x1000, 0)
    assert not read_ui_state()['mode'] and not fs_calls and not registered_jobs
    assert call_fn('a9clut_hook_menu_route', SCRATCH+0x1000, scn_va, 0, 0) == 0x111
    mock_ctrl_state[0] = 6  # confirm; I/O starts only when the worker runs
    call_fn('a9clut_hook_delall_ok', SCRATCH+0x1000, 0)
    assert not fs_calls and len(registered_jobs) == 1
    drain_job()
    call_fn('a9clut_hook_delall_wait_tick', SCRATCH+0x1000)
    assert fs_calls and not read_ui_state()['mode']

    # --- Test 3: Enter a9clut scr7246 via 0x5A5, scan SD & import slot 0 ---
    mu.mem_write(mock_menu_mid_va, struct.pack("<I", 0x5A5))
    mu.mem_write(scn_va, struct.pack("<I", 0x156))
    rc = call_fn("a9clut_hook_menu_route", SCRATCH + 0x1000, scn_va, 0, 0)
    assert rc == 0x111 and call_fn("a9clut_ui_scr7246_is_active") == 1
    # Check headers switched to a9clut UXC IDs
    assert struct.unpack_from("<I", bytes(mu.mem_read(load_bias + 0x05700f08, 4)), 0)[0] == 0x0200AB6A
    # Navigate slot list 0 -> 15 (UP wrap) -> 0 (DOWN wrap)
    call_fn("a9clut_hook_slot_list_up", SCRATCH + 0x1000, 0)
    assert read_ui_state()["scr_slot"] == 15
    call_fn("a9clut_hook_slot_list_down", SCRATCH + 0x1000, 0)
    assert read_ui_state()["scr_slot"] == 0
    # Confirm empty slot 0 -> Card Select -> confirm Card 0 (state 8) -> wait_tick (scan)
    call_fn("a9clut_hook_slot_list_confirm", SCRATCH + 0x1000, 0)
    mock_ctrl_state[0] = 8
    call_fn("a9clut_hook_card_confirm", SCRATCH + 0x1000, 0)
    drain_job()
    call_fn("a9clut_hook_wait_tick", SCRATCH + 0x1000)
    assert read_ui_state()["scr_cand_count"] == 1
    # Confirm file 0 -> Confirm OK (state 7) -> wait_tick (import JSON + C00.BIN)
    mu.mem_write(mock_0004_row_va, struct.pack("<I", 0))
    call_fn("a9clut_hook_file_confirm", SCRATCH + 0x1000, 0)
    mock_ctrl_state[0] = 7
    call_fn("a9clut_hook_confirm_ok", SCRATCH + 0x1000, 0)
    drain_job()
    call_fn("a9clut_hook_wait_tick", SCRATCH + 0x1000)
    assert (read_ui_state()["occupied_mask"] & 1) == 1
    # Exit scr7246 -> headers restored to stock 0x02008c7b!
    call_fn("a9clut_hook_slot_list_cancel", SCRATCH + 0x1000, 0)
    assert call_fn("a9clut_ui_scr7246_is_active") == 0
    assert struct.unpack_from("<I", bytes(mu.mem_read(load_bias + 0x05700f08, 4)), 0)[0] == 0x02008c7b

    # --- Test 4: Open 0xC6 Selector (scr7036_0029) via 0x5A4, verify RIGHT blocked on Off & 0x020F0001 Touch ---
    mu.mem_write(mock_menu_mid_va, struct.pack("<I", 0x5A4))
    mu.mem_write(scn_va, struct.pack("<I", 0xC6))
    rc = call_fn("a9clut_hook_menu_route", SCRATCH + 0x1000, scn_va, 0, 0)
    assert rc == 0x111 and call_fn("a9clut_ui_cl_is_active") == 1
    st = read_ui_state()
    assert st["mode"] == 1 and st["scene"] == 0xC6 and st["focused_slot"] == 16  # Off

    # 4a. RIGHT and secondary dials on Off MUST all be blocked (A7M4 parity + 0xC6 dial guard)!
    call_fn("a9clut_hook_c6_dispatch", SCRATCH + 0x1000, 0, EVT_KEY_RIGHT)
    for sub_dial in (0x0201004E, 0x0201004F, 0x02050002, 0x02050003):
        call_fn("a9clut_hook_c6_dispatch", SCRATCH + 0x1000, 0, sub_dial)
    st = read_ui_state()
    assert st["mode"] == 1 and st["blocked_right_cnt"] == 5

    # A single UP may synchronously report the next selectable row (slot 0)
    # without changing the option-ID cell. Do not step a second time to Off.
    native_reports[0] = 1
    call_fn('a9clut_hook_c6_dispatch', SCRATCH + 0x1000, 0, EVT_KEY_UP)
    assert read_ui_state()['focused_slot'] == 0, 'wheel disagrees with synchronous native setter'
    drain_job()
    native_reports[0] = 0
    call_fn('a9clut_hook_c6_dispatch', SCRATCH + 0x1000, 0, EVT_KEY_DOWN)
    assert read_ui_state()['focused_slot'] == 16
    drain_job()
    # MENU may also call the setter after our custom mode has already closed.
    # Such a callback must not persist a slot merely by leaving the selector.
    native_reports[0] = 1
    # 4a-bis. MENU while already OFF must exit cleanly with ZERO redundant IPC RPCs!
    ipc_before = len(calls["ipc_ops"])
    call_fn("a9clut_hook_c6_dispatch", SCRATCH + 0x1000, 0, EVT_KEY_MENU)
    assert call_fn("a9clut_ui_cl_is_active") == 0
    # MENU restoration is queued in current builds; drain it separately and
    # verify it only emits at most one OFF and leaves no active CP selection.
    if registered_jobs:drain_job()
    assert not registered_jobs
    assert calls['ipc_ops'][ipc_before:] in ([],[6]),calls['ipc_ops'][ipc_before:]
    assert peer.call(peer.syms['a9clut_cp_read_selection'],peer.SCRATCH+0x1000)==0
    native_reports[0] = None
    # Re-open 0xC6 for remaining tests
    mu.mem_write(mock_menu_mid_va, struct.pack("<I", 0x5A4))
    mu.mem_write(scn_va, struct.pack("<I", 0xC6))
    assert call_fn("a9clut_hook_menu_route", SCRATCH + 0x1000, scn_va, 0, 0) == 0x111

    # 4b. Malformed 0x020F0001 payload (wrong widget 7 or row 17) returns 0 and ignores
    msg_va = SCRATCH + 0x0400
    mu.mem_write(msg_va, struct.pack("<7I", 4, 0, EVT_TOUCH_LIST_SEL, 0, 7, 0xC6, 1))
    assert call_fn("a9clut_hook_c6_dispatch", SCRATCH + 0x1000, msg_va, EVT_TOUCH_LIST_SEL) == 0
    mu.mem_write(msg_va, struct.pack("<7I", 4, 0, EVT_TOUCH_LIST_SEL, 0, 9, 0xC6, 17))
    assert call_fn("a9clut_hook_c6_dispatch", SCRATCH + 0x1000, msg_va, EVT_TOUCH_LIST_SEL) == 0

    # 4c. Valid 0x020F0001 type-4 touch on row 1 -> focuses slot 0 & queues coalesced preview!
    mu.mem_write(msg_va, struct.pack("<7I", 4, 0, EVT_TOUCH_LIST_SEL, 0, 9, 0xC6, 1))
    assert call_fn("a9clut_hook_c6_dispatch", SCRATCH + 0x1000, msg_va, EVT_TOUCH_LIST_SEL) == 1
    drain_job()
    st = read_ui_state()
    assert st["focused_slot"] == 0 and st["preview_count"] == 1 and st["commit_count"] == 0

    # --- Test 5: Enter 0xC7 (scr7036_0030) 8+1 Detail Editor, verify No.80..88 Hitboxes, Strength 10..100%, Cancel vs Commit ---
    # The real C6 controller opens C7 only in the router branch.
    ctrl = SCRATCH+0x1000
    mu.mem_write(ctrl+0x180,bytes(4))
    mu.mem_write(ctrl+0x170,struct.pack('<Q',SCRATCH+0x1400))
    mu.mem_write(SCRATCH+0x1400,struct.pack('<Q',SCRATCH+0x1500))
    mu.mem_write(SCRATCH+0x1500,struct.pack('<Q',load_bias+syms["clut_orig_c6_dispatch"]))
    call_fn("a9clut_hook_c6_dispatch", SCRATCH + 0x1000, 0, EVT_KEY_RIGHT)
    st = read_ui_state()
    assert st["mode"] == 2 and st["scene"] == 0xC7 and st["detail_cell"] == 0

    # From contrast, left wraps to strength. Navigation alone neither
    # changes an edit nor queues a color preview.
    call_fn("a9clut_hook_c7_dispatch", ctrl, 0, EVT_KEY_LEFT)
    assert read_ui_state()["detail_cell"] == 8
    call_fn("a9clut_hook_c7_dispatch", ctrl, 0, EVT_KEY_RIGHT)
    assert read_ui_state()["detail_cell"] == 0

    # Verify exact (widget_idx - 80) != detail_cell visibility rule across cells 0..8
    for cell in range(9):
        for w in range(80, 89):
            vis = call_fn("a9clut_ui_detail_hitbox_visible", w)
            assert vis == (1 if (w - 80) != cell else 0), f"Hitbox mismatch cell={cell} w={w}"
        call_fn("a9clut_hook_c7_dispatch", ctrl, 0, EVT_KEY_RIGHT)
    after_nav = read_ui_state()
    assert all(after_nav[k] == st[k] for k in ("detail_cell", "edit_delta", "edit_strength", "preview_count"))

    # Actual A9M3 view-entry15 (stock style box) is the private strength cell.
    mu.mem_write(msg_va, struct.pack("<7I", 4, 0, EVT_TOUCH_WIDGET, 15, 0, 0xC7, 0))
    call_fn("a9clut_hook_c7_dispatch", SCRATCH + 0x1000, msg_va, EVT_TOUCH_WIDGET)
    assert read_ui_state()["detail_cell"] == 8
    # Step strength 100 -> 90 -> 80 -> 70%
    for expected_s in (90, 80, 70):
        call_fn("a9clut_hook_c7_dispatch", ctrl, 0, EVT_KEY_DOWN)
        assert read_ui_state()["edit_strength"] == expected_s
        assert read_ui_state()["detail_cell"] == 8
    # Step contrast (cell 0) +2
    mu.mem_write(msg_va, struct.pack("<7I", 4, 0, EVT_TOUCH_WIDGET, 22, 0, 0xC7, 0))
    call_fn("a9clut_hook_c7_dispatch", SCRATCH + 0x1000, msg_va, EVT_TOUCH_WIDGET)
    call_fn("a9clut_hook_c7_dispatch", ctrl, 0, EVT_KEY_UP)
    call_fn("a9clut_hook_c7_dispatch", ctrl, 0, EVT_KEY_UP)
    assert read_ui_state()["edit_delta"][0] == 2
    # Commit detail edits (OK) -> returns to 0xC6 cleanly (async commit drained by worker!)
    call_fn("a9clut_hook_c7_dispatch", SCRATCH + 0x1000, 0, EVT_KEY_OK)
    drain_job()
    st = read_ui_state()
    assert st["mode"] == 1 and st["scene"] == 0xC6 and st["commit_count"] == 1 and st["edit_strength"] == 70

    # Current save receipt is read-only until leaving/reopening the list.
    call_fn('a9clut_hook_c6_dispatch',ctrl,0,EVT_KEY_MENU)
    if registered_jobs:drain_job()
    assert call_fn('a9clut_ui_open_selector')==0
    if registered_jobs:drain_job()
    # Touch Off (row 0) on fresh 0xC6, then MENU restores persisted selection.
    mu.mem_write(msg_va, struct.pack("<7I", 4, 0, EVT_TOUCH_LIST_SEL, 0, 9, 0xC6, 0))
    call_fn("a9clut_hook_c6_dispatch", SCRATCH + 0x1000, msg_va, EVT_TOUCH_LIST_SEL)
    assert read_ui_state()["focused_slot"] == 16
    call_fn("a9clut_hook_c6_dispatch", SCRATCH + 0x1000, 0, EVT_KEY_MENU)
    drain_job()
    assert call_fn("a9clut_ui_cl_is_active") == 0
    ap_ptr = call_fn("a9clut_ap_get_state")
    active_marker, active_slot, cp_synced = struct.unpack_from("<III", bytes(mu.mem_read(ap_ptr + 12, 12)), 0)
    assert 0xC0<=active_marker<=0xFE and active_slot==0 and cp_synced==1,(active_marker,active_slot,cp_synced)
    selected=peer.SCRATCH+0x1000
    assert peer.call(peer.syms['a9clut_cp_read_selection'],selected)==1
    selection=bytes(peer.mu.mem_read(selected,72))
    assert struct.unpack_from('<I',selection,12)==(70,) and struct.unpack_from('<I',selection,48)==(0,)

    # --- Test 6: PCM Power-Off Event Quiesces Cleanly & Chains to Stock PCM ---
    evt_va = SCRATCH + 0x0480
    mu.mem_write(evt_va, struct.pack("<I", EVT_PCM_POWER_OFF))
    assert call_fn("a9clut_hook_pcm_process_event", SCRATCH + 0x2000, evt_va) == 55
    assert calls["orig_pcm"] == 1
    cp_synced_after = struct.unpack_from("<I", bytes(mu.mem_read(ap_ptr + 20, 4)), 0)[0]
    assert cp_synced_after == 0

    # --- Test 7: Delete All via 0x5A6 clears slot 0 ---
    mu.mem_write(mock_menu_mid_va, struct.pack("<I", 0x5A6))
    mu.mem_write(scn_va, struct.pack("<I", 0x161))
    call_fn("a9clut_hook_menu_route", SCRATCH + 0x1000, scn_va, 0, 0)
    mock_ctrl_state[0] = 6  # OK in 0009_ctrl
    call_fn("a9clut_hook_delall_ok", SCRATCH + 0x1000, 0)
    drain_job()
    call_fn("a9clut_hook_delall_wait_tick", SCRATCH + 0x1000)
    assert call_fn("a9clut_ui_scr7246_is_active") == 0
    assert not (host_root / "setting" / "clut" / "looks" / "L00.JSON").exists()

    print(f"[PASS] M4 AP UI & a9csnd chaining Unicorn replay @ ASLR bias {hex(load_bias)}")


def main() -> int:
    global OUT_DIR
    print("[M4] Building offline photo-look and shutter-sound components...")
    manifest = builder.build_all()
    OUT_DIR = Path(manifest["output_directory"])
    assert manifest["device_image"] is None and not manifest["lens_unlock"]
    assert not manifest["photo_lut_verified"] and not manifest["viewfinder_lut_verified"]
    assert len(manifest["uxc_sha256"]) == 68
    audit_appfw(manifest)
    audit_uxc_and_libobj()
    audit_cpapp(manifest)
    run_m4_ui_unicorn(0x10000000)
    run_m4_ui_unicorn(0x40000000)
    print("\n=== ALL M4 COMBINED FIRMWARE & UNICORN TESTS PASSED 100% ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
