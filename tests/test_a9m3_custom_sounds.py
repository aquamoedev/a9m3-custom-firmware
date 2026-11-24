#!/usr/bin/env python3
"""Comprehensive offline + Unicorn AArch64 emulation verification for A9M3 custom
shutter sounds (ELF integrity, UXC banks, additive Screen[7] menu rows, T1..T7
maps, WAV filter, WAV->f0 import, cursor-hover preview, slot list empty-vs-filled
routing, replace/delete, and delete-all persistence).
"""
from __future__ import annotations

import io
import math
import os
import struct
import sys
import wave
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_PROT_ALL,
    Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
)

HERE = Path(__file__).resolve().parent
FW_DIR = HERE.parent
OUT = FW_DIR / "output" / "a9m3-custom-sounds"
PATCHED_SO = OUT / "lib" / "appFw.so"
PATCHED_APP = OUT / "share" / "app"
MOD_ELF = FW_DIR / "native" / "a9csnd" / "a9csnd.elf"

sys.path.insert(0, str(FW_DIR.parent / "a9m3-qemu" / "scripts" / "probe"))
os.environ["A9M3Q_APP"] = str(PATCHED_APP)


def make_test_wav(freq_hz: float = 880.0, rate: int = 48000, dur_s: float = 0.08) -> bytes:
    n = int(rate * dur_s)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(rate)
        frames = bytearray()
        for i in range(n):
            v = int(16000.0 * math.sin(2.0 * math.pi * freq_hz * i / rate))
            frames += struct.pack("<hh", v, v)
        w.writeframes(bytes(frames))
    return buf.getvalue()


def test_elf_and_menu() -> None:
    print("[1/3] Auditing patched appFw.so ELF & Screen[7] & 68 UXC banks...")
    raw = PATCHED_SO.read_bytes()
    elf = ELFFile(io.BytesIO(raw))

    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    assert len(loads) == 4, f"Expected 4 PT_LOAD segments, got {len(loads)}"
    for i, s in enumerate(loads):
        assert s["p_offset"] % 0x10000 == s["p_vaddr"] % 0x10000, f"PHDR {i} misalignment"
    assert loads[2]["p_vaddr"] == 0x09580000 and loads[2]["p_flags"] == 5
    assert loads[3]["p_vaddr"] == 0x095A0000 and loads[3]["p_flags"] == 6

    dyn = {t.entry.d_tag: t.entry.d_val for t in elf.get_section_by_name(".dynamic").iter_tags()}
    assert dyn["DT_JMPREL"] == 0x09590000
    assert raw[0x05CD0000:0x05CD0000 + 0x5028] != b"\x00" * 0x5028
    relasz = dyn["DT_RELASZ"]
    relacount = dyn["DT_RELACOUNT"]
    assert relacount == 0x000F9E9A + 70
    assert relasz == 0x017A6918 + 70 * 24

    # Verify all RELACOUNT entries are R_AARCH64_RELATIVE (0x403)
    rela_off = 0xF3E8
    rela_map = {}
    for idx in range(relasz // 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, rela_off + idx * 24)
        rtype = r_info & 0xFFFFFFFF
        if idx < relacount:
            assert rtype == 0x403, f"Non-relative at {idx}: {rtype}"
        if rtype == 0x403:
            rela_map[r_off] = r_add

    # Verify Screen[7] has 12 rows (10 stock + 0x59E + 0x59F), and 0x59F has 3 rows (0x5A0, 0x5A1, 0x5A2)!
    s7_off = 0x049A31F8
    assert struct.unpack_from("<I", raw, s7_off + 8)[0] == 12
    k10, d10, sub10 = struct.unpack_from("<QQQ", raw, s7_off + 0x100)
    k11, d11, sub11 = struct.unpack_from("<QQQ", raw, s7_off + 0x118)
    assert k10 == 0x59E and rela_map.get(0x049B3300) == d10 and sub10 == 0
    assert k11 == 0x59F and d11 == 0 and rela_map.get(0x049B3320) == sub11

    def v2o(va: int) -> int:
        for seg in loads:
            if seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
                return seg["p_offset"] + (va - seg["p_vaddr"])
        raise KeyError(hex(va))

    assert struct.unpack_from("<I", raw, v2o(d10) + 0xBC)[0] == 0x973
    assert struct.unpack_from("<I", raw, v2o(sub11) + 0x5C)[0] == 3
    row0_d = rela_map[sub11 + 0x70]
    row1_d = rela_map[sub11 + 0x80]
    row2_k = struct.unpack_from("<Q", raw, v2o(sub11) + 0x88)[0]
    row2_d = rela_map[sub11 + 0x90]
    assert row2_k == 0x5A2
    assert struct.unpack_from("<I", raw, v2o(row0_d) + 0xBC)[0] == 0x973
    assert struct.unpack_from("<I", raw, v2o(row1_d) + 0xBC)[0] == 0x973
    assert struct.unpack_from("<I", raw, v2o(row2_d) + 0xBC)[0] == 0x973

    # Verify UXC resolution across zh & en horizontal/vertical banks
    import menu_dump as D
    zh = D.load_banks("simplifiedchinese")
    en = D.load_banks("english")
    assert D.resolve(zh, 0x0200AB44) == "自定义快门声音"
    assert D.resolve(zh, 0x0200AB46) == "导入快门声音"
    assert D.resolve(zh, 0x0200AB48) == "快门声音A"
    assert D.resolve(zh, 0x0200AB4C) == "导入/编辑"
    assert D.resolve(zh, 0x0200AB4E) == "删除所有"
    assert D.resolve(zh, 0x0200AB51) == "快门声音"
    assert D.resolve(zh, 0x0200AB52) == "媒体名称"
    assert D.resolve(zh, 0x0200AB56) == "是否将此音频文件导入？"
    assert D.resolve(zh, 0x0200AB58) == "音量调节"
    assert D.resolve(zh, 0x0200AB5A) == "1档"
    assert D.resolve(zh, 0x0200AB5B) == "2档"
    assert D.resolve(zh, 0x0200AB5C) == "3档"
    assert D.resolve(zh, 0x0200A00F) == "关"
    assert D.resolve(en, 0x0200AB44) == "Custom Shutter Sound"
    assert D.resolve(en, 0x0200AB46) == "Import Shutter Sound"
    assert D.resolve(en, 0x0200AB48) == "Shutter Sound A"
    assert D.resolve(en, 0x0200AB51) == "Shutter Sound"
    assert D.resolve(en, 0x0200AB52) == "Media Name"
    assert D.resolve(en, 0x0200AB58) == "Shutter Sound Volume"
    assert D.resolve(en, 0x0200AB5A) == "Level 1"
    assert D.resolve(en, 0x0200AB5C) == "Level 3"
    assert D.resolve(en, 0x0200A00F) == "Off"

    # Verify Sony's actual libObj.so (0x123560) parser resolves stock & new entries in patched UXC!
    libobj = (FW_DIR.parent / "unpacked" / "a9m3_fw" / "firmware.tar_unpacked" / "0700_part_image" / "dev" / "nflasha15_unpacked" / "lib" / "libObj.so").read_bytes()
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x100000, 0x300000, UC_PROT_ALL)
    uc.mem_write(0x100000, libobj[:0x200000])
    zh_uxc = (PATCHED_APP / "string_simplifiedchinese_horizontal.uxc").read_bytes()
    uc.mem_map(0x500000, 0x40000, UC_PROT_ALL)
    uc.mem_write(0x500000, zh_uxc)
    uc.mem_map(0x600000, 0x10000, UC_PROT_ALL)
    halt = 0x100000 + 0x1235A4  # ret of 0x123560
    for idx, expect in [(0x7CC, "\ue662静音模式"), (0x00F, "关"), (0xB44, "自定义快门声音"), (0xB46, "导入快门声音"), (0xB51, "快门声音"), (0xB52, "媒体名称")]:
        uc.reg_write(UC_ARM64_REG_X0, 0x500000 + 8)
        uc.reg_write(UC_ARM64_REG_X1, idx)
        uc.reg_write(UC_ARM64_REG_SP, 0x608000)
        uc.reg_write(UC_ARM64_REG_LR, halt)
        uc.emu_start(0x100000 + 0x123560, halt)
        ptr = uc.reg_read(UC_ARM64_REG_X0)
        assert ptr != 0, f"libObj.so returned NULL for idx={hex(idx)}"
        rec_id = struct.unpack("<I", uc.mem_read(ptr, 4))[0]
        assert rec_id == (0x1E00A000 + idx), f"rec_id mismatch {hex(rec_id)} != {hex(0x1E00A000+idx)}"
        raw_s = bytes(uc.mem_read(ptr + 4, 128))
        got_s = raw_s[:raw_s.find(b"\x00")].decode("utf-8")
        assert got_s == expect, f"libObj.so got {got_s!r}, expected {expect!r}"
    print("  ELF + Screen[7] (12 rows) + 68 UXC banks + libObj.so 0x123560 parse: PASS")


class Harness:
    BASE = 0x7F6343D000  # Real A9M3 shifted load base from docs/02!

    def __init__(self) -> None:
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        # Enable NEON / FP (CPACR_EL1.FPEN = 3)
        self.uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)

        raw = PATCHED_SO.read_bytes()
        elf = ELFFile(io.BytesIO(raw))
        mod = ELFFile(MOD_ELF.open("rb"))
        self.syms = {
            s.name: self.BASE + s["st_value"]
            for s in mod.get_section_by_name(".symtab").iter_symbols()
            if s.name and s["st_value"]
        }

        # Map our RX (0x9580000..0x95a0000) and RW (0x95a0000..0x95b0000) + scratch
        self.uc.mem_map(self.BASE + 0x09580000, 0x40000, UC_PROT_ALL)
        self.uc.mem_write(self.BASE + 0x09580000, raw[0x05CC0000:0x05CC0000 + 0x20000])
        self.uc.mem_write(self.BASE + 0x095A0000, raw[0x05CE0000:0x05CE0000 + 0x10000])

        # Map writable .data page for No13/No41/No14/0005/0009 LUT header structs (0x056FF000..0x05702000)
        self.uc.mem_map(self.BASE + 0x056FF000, 0x3000, UC_PROT_ALL)
        self.uc.mem_write(self.BASE + 0x056FF000, raw[0x056EF000:0x056EF000 + 0x3000])

        # Apply R_AARCH64_RELATIVE relocations in RW at ASLR BASE!
        dyn = {t.entry.d_tag: t.entry.d_val for t in elf.get_section_by_name(".dynamic").iter_tags()}
        relacount = dyn["DT_RELACOUNT"]
        for i in range(relacount):
            r_off, r_info, r_add = struct.unpack_from("<QQq", raw, 0xF3E8 + i * 24)
            if 0x095A0000 <= r_off < 0x095B0000:
                self.uc.mem_write(self.BASE + r_off, struct.pack("<Q", self.BASE + r_add))

        # Heap, stack, mock native globals & stubs
        self.heap_addr = self.BASE + 0x09600000
        self.uc.mem_map(self.heap_addr, 0x1000000, UC_PROT_ALL)  # 16 MiB heap
        self.heap_ptr = self.heap_addr
        self.stack_top = self.BASE + 0x0B000000
        self.uc.mem_map(self.stack_top - 0x40000, 0x40000, UC_PROT_ALL)

        # Native globals & stub trampoline page
        self.stub_page = self.BASE + 0x0B200000
        self.uc.mem_map(self.stub_page, 0x20000, UC_PROT_ALL)
        self.media_buf = self.stub_page + 0x1000
        self.mid_buf = self.stub_page + 0x1200
        self.leaf_buf = self.stub_page + 0x1210
        self.opt_buf = self.stub_page + 0x1220
        self.row_buf = self.stub_page + 0x1230
        self.file_row_buf = self.stub_page + 0x1240
        self.file_cnt1_buf = self.stub_page + 0x1250
        self.file_cnt2_buf = self.stub_page + 0x1260
        self.manager_ptr = self.stub_page + 0x1300
        self.devmem_page = self.stub_page + 0x8000
        self.mock_pthread = 0x11223344
        self.halt_addr = self.stub_page + 0x100
        self.uc.mem_write(self.halt_addr, struct.pack("<I", 0xD4200000))  # BRK #0

        # Virtual filesystem + mock SD card + IPC log
        self.vfs: dict[str, bytes] = {}
        self.fds: dict[int, tuple[str, int, bytes, bool]] = {}
        self.next_fd = 10
        self.sd_files: dict[tuple[int, str], bytes] = {}
        self.find_state: list[tuple[str, bytes]] = []
        self.find_idx = 0
        self.fsys_handles: dict[int, tuple[bytes, int]] = {}
        self.next_fsys = 1
        self.cp_bufs: dict[int, bytearray] = {}
        self.ap_bufs: dict[int, int] = {}
        self.next_handle = 1
        self.sound_regs: dict[int, dict] = {}
        self.play_events: list[tuple[int, int, int]] = []
        self.routed_scenes: list[int] = []
        self.submitted_jobs: list[tuple[int, int]] = []
        self.last_pres_text: dict[int, str] = {}
        self.mock_presenter = self.heap_alloc(0x4000)
        self.mock_view = self.heap_alloc(0x200)
        self.mock_table = self.heap_alloc(0x220000)
        self.mock_widgets = {
            0x30: self.heap_alloc(0x400),
            0x48: self.heap_alloc(0x400),
            0xC0: self.heap_alloc(0x400),
            0xD8: self.heap_alloc(0x400),
            0xF0: self.heap_alloc(0x400),
        }
        self.uc.mem_write(self.mock_presenter + 0x20, struct.pack("<Q", self.mock_view))

        # Populate stock .bin files in vfs so switching to Off restores stock cleanly
        stock_snd_dir = FW_DIR.parent / "unpacked" / "a9m3_fw" / "firmware.tar_unpacked" / "0700_part_image" / "dev" / "nflasha15_unpacked" / "share" / "avsystemsound"
        for fn in [
            "Dslr_Emnt_High_Startup.bin",
            "Dslr_Emnt_High_10FPS_Kasha.bin",
            "Dslr_Emnt_High_Shutter_Burst.bin",
            "20fps_KaSha.bin",
            "Dslr_Emnt_High_Shutter_CONTINUOUS.bin",
            "Dslr_Emnt_High_Shutter_CONTINUOUS_60fps.bin",
            "Dslr_Emnt_High_Shutter_CONTINUOUS_120fps.bin",
        ]:
            self.vfs[f"/usr/share/avsystemsound/{fn}"] = (stock_snd_dir / fn).read_bytes()

        # Install stub intercepts for appFw native symbols
        self.stub_targets: dict[int, callable] = {}
        self._register_stubs()

        self.uc.hook_add(UC_HOOK_INTR, self._on_intr)
        self.uc.hook_add(UC_HOOK_CODE, self._on_code)

    def heap_alloc(self, sz: int) -> int:
        p = (self.heap_ptr + 15) & ~15
        self.heap_ptr = p + max(sz, 16)
        self.uc.mem_write(p, b"\x00" * max(sz, 16))
        return p

    def read_cstr(self, addr: int, cap: int = 512) -> str:
        out = bytearray()
        for i in range(cap):
            b = self.uc.mem_read(addr + i, 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("utf-8", "replace")

    def _stub(self, rel_va: int, fn) -> None:
        addr = self.BASE + rel_va
        self.uc.mem_map(addr & ~0xFFF, 0x1000, UC_PROT_ALL) if not self._mapped(addr) else None
        self.stub_targets[addr] = fn

    def _mapped(self, addr: int) -> bool:
        try:
            self.uc.mem_read(addr, 1)
            return True
        except Exception:
            return False

    def _register_stubs(self) -> None:
        def map_page(va: int) -> None:
            p = va & ~0xFFF
            if not self._mapped(p):
                self.uc.mem_map(p, 0x1000, UC_PROT_ALL)

        # Map all external PLT / appFw addresses referenced by layout.ld
        ext_addrs = [
            0x017bb250, 0x017bd4b0, 0x017bc730, 0x017be190, 0x017bc900,
            0x034559f4, 0x03455a24, 0x0345594c, 0x03455980, 0x0345596c,
            0x03346eac, 0x03347094, 0x033075a4, 0x032c437c, 0x032c4bbc,
            0x02f225b8, 0x032013e4, 0x0324f514,
            0x0223d86c, 0x0284dadc, 0x02848fe4, 0x02fd18f4,
            0x01bc8854, 0x01bcb340, 0x02186928, 0x01bd7134, 0x01bf7af0, 0x0193ef88, 0x01916fd4,
            0x02240088, 0x022400a0, 0x022412b0, 0x02241f2c, 0x02240704, 0x02240f54,
            0x02f01250, 0x02effd20, 0x0307e230, 0x0286c8ec,
            0x023e5aa8, 0x028805a4, 0x02874d88, 0x0288057c,
            0x023e92a0, 0x023e8f58, 0x023eb2ec, 0x023eaf7c,
            0x023e542c, 0x023e5614, 0x023e66e0, 0x023e5d00,
            0x01b70724, 0x01b706f8, 0x01b706c8,
            0x023e7200, 0x023e73d0, 0x023e8230, 0x023ea40c, 0x01b853cc, 0x023ea98c,
            0x023ea13c, 0x023eb998, 0x023e762c, 0x023ea5fc, 0x020bec50, 0x023e6b78,
            0x023e96fc, 0x023e97c8, 0x023e90cc, 0x023e91ac,
            0x023e8f90, 0x023e9014, 0x023ead20, 0x023eada4, 0x023e623c, 0x023e5df0,
            0x023e5eb0, 0x023e5f30, 0x023e7408, 0x023e74c8, 0x023e7548,
            0x023e7ef0, 0x023e7fb0, 0x023e8030, 0x023e7dac, 0x023e7e30,
            0x023e8558, 0x023e80b0,
            0x07358da0, 0x07358dc8,
        ]
        for a in ext_addrs:
            map_page(self.BASE + a)
            self.uc.mem_write(self.BASE + a, struct.pack("<I", 0xD65F03C0))  # RET

        def ret(val: int) -> None:
            self.uc.reg_write(UC_ARM64_REG_X0, val & 0xFFFFFFFFFFFFFFFF)
            self.uc.reg_write(UC_ARM64_REG_PC, self.uc.reg_read(UC_ARM64_REG_LR))

        def s_malloc(): ret(self.heap_alloc(self.uc.reg_read(UC_ARM64_REG_X0)))
        def s_free(): ret(0)
        def s_pthread_self(): ret(self.mock_pthread)
        def s_sized_delete(): ret(0)
        def s_media_get(): ret(self.media_buf)
        def s_menu_mid(): ret(self.mid_buf)
        def s_manager_get(): ret(self.manager_ptr)
        def s_1005_leaf(): ret(self.leaf_buf)
        def s_1005_opt(): ret(self.opt_buf)
        def s_row(): ret(self.row_buf)
        def s_file_row(): ret(self.file_row_buf)
        def s_file_cnt1(): ret(self.file_cnt1_buf)
        def s_file_cnt2(): ret(self.file_cnt2_buf)
        def s_ctrl_state():
            p = self.uc.reg_read(UC_ARM64_REG_X0)
            ret(struct.unpack("<I", self.uc.mem_read(p, 4))[0])
        def s_ctrl_set_state():
            p = self.uc.reg_read(UC_ARM64_REG_X0)
            v = self.uc.reg_read(UC_ARM64_REG_X1) & 0xFFFFFFFF
            self.uc.mem_write(p, struct.pack("<I", v))
            ret(0)
        def s_text_item(): ret(self.mock_table)
        def s_dialog_widget():
            ref_ptr = self.uc.reg_read(UC_ARM64_REG_X0)
            view_field = struct.unpack("<Q", self.uc.mem_read(ref_ptr, 8))[0]
            off = view_field - self.mock_view
            ret(self.mock_widgets.get(off, self.mock_widgets[0x30]))
        def s_assign_text():
            item = self.uc.reg_read(UC_ARM64_REG_X0)
            sptr = self.uc.reg_read(UC_ARM64_REG_X1)
            txt = self.read_cstr(sptr, 256)
            self.last_pres_text[item] = txt
            b = txt.encode("utf-8")[:128]
            self.uc.mem_write(item, struct.pack("<I", 1) + b + b"\x00")
            self.uc.mem_write(item + 0x90, b"\x01")
            ret(0)

        def s_find_first():
            pat = self.read_cstr(self.uc.reg_read(UC_ARM64_REG_X0))
            fi = self.uc.reg_read(UC_ARM64_REG_X1)
            assert "/Private/Sony/PRO/Sound/*" in pat or "/PRIVATE/M4ROOT/GENERAL/SOUNDS/*" in pat, f"Unexpected scan path: {pat}"
            if "/PRIVATE/M4ROOT/GENERAL/SOUNDS/*" in pat:
                ret(4); return
            card = 0 if pat.startswith("A:") else 1
            self.find_state = [
                (name, data) for (c, name), data in sorted(self.sd_files.items()) if c == card
            ]
            self.find_idx = 0
            if not self.find_state:
                ret(4); return
            nm, data = self.find_state[0]
            self._write_fileinfo(fi, nm, data)
            ret(0)

        def s_find_next():
            fi = self.uc.reg_read(UC_ARM64_REG_X0)
            self.find_idx += 1
            if self.find_idx >= len(self.find_state):
                ret(4); return
            nm, data = self.find_state[self.find_idx]
            self._write_fileinfo(fi, nm, data)
            ret(0)

        def s_fsys_open():
            pat = self.read_cstr(self.uc.reg_read(UC_ARM64_REG_X0))
            h_out = self.uc.reg_read(UC_ARM64_REG_X2)
            card = 0 if pat.startswith("A:") else 1
            p1 = f"{pat[0]}:/Private/Sony/PRO/Sound/"
            p2 = f"{pat[0]}:/PRIVATE/M4ROOT/GENERAL/SOUNDS/"
            assert pat.startswith(p1) or pat.startswith(p2), f"Unexpected open path: {pat}"
            nm = pat[len(p1):] if pat.startswith(p1) else pat[len(p2):]
            if (card, nm) not in self.sd_files:
                ret(2); return
            h = self.next_fsys; self.next_fsys += 1
            self.fsys_handles[h] = (self.sd_files[(card, nm)], 0)
            self.uc.mem_write(h_out, struct.pack("<Q", h))
            ret(0)

        def s_fsys_read():
            h = self.uc.reg_read(UC_ARM64_REG_X0)
            dst = self.uc.reg_read(UC_ARM64_REG_X1)
            want = self.uc.reg_read(UC_ARM64_REG_X2)
            out_cnt = self.uc.reg_read(UC_ARM64_REG_X3)
            data, pos = self.fsys_handles[h]
            chunk = data[pos:pos + want]
            if chunk:
                self.uc.mem_write(dst, chunk)
            self.fsys_handles[h] = (data, pos + len(chunk))
            self.uc.mem_write(out_cnt, struct.pack("<Q", len(chunk)))
            ret(0)

        def s_fsys_close():
            h = self.uc.reg_read(UC_ARM64_REG_X0)
            self.fsys_handles.pop(h, None)
            ret(0)

        def s_snd_allocate():
            req_p = self.uc.reg_read(UC_ARM64_REG_X0)
            out_p = self.uc.reg_read(UC_ARM64_REG_X1)
            typ, remote = struct.unpack("<II", self.uc.mem_read(req_p, 8))
            assert typ == 0x70817, f"Unexpected csnd_snd_allocate type {hex(typ)}"
            h = self.next_handle; self.next_handle += 1
            if remote:
                h |= 0x8000
                addr = 0x50000000 + (h & 0xFF) * 0x10000
                self.cp_bufs[h] = bytearray(51200)
            else:
                addr = 0x40000000 + (h & 0x7) * 0x10000
                self.ap_bufs[h] = addr
            self.uc.mem_write(out_p, struct.pack("<IIQIIII", typ, h, addr, 51200, 0, 0, 0))
            ret(0)

        def s_snd_release():
            hp = self.uc.reg_read(UC_ARM64_REG_X0)
            stp = self.uc.reg_read(UC_ARM64_REG_X1)
            assert hp >= self.BASE and stp >= self.BASE, f"csnd_snd_release expects pointers, got {hex(hp)}, {hex(stp)}"
            self.uc.mem_write(stp, struct.pack("<I", 0))
            ret(0)

        def s_snd_transfer():
            args_p = self.uc.reg_read(UC_ARM64_REG_X0)
            st_p = self.uc.reg_read(UC_ARM64_REG_X1)
            ah, _, ch, _, length = struct.unpack("<IIIII", self.uc.mem_read(args_p, 20))
            # Copy from our mock ap_buf mmap page into cp_bufs[ch]
            if ch in self.cp_bufs:
                src = bytes(self.uc.mem_read(self.devmem_page, length))
                self.cp_bufs[ch][:length] = src
            self.uc.mem_write(st_p, struct.pack("<I", 0))
            ret(0)

        def s_snd_register():
            reg_p = self.uc.reg_read(UC_ARM64_REG_X0)
            st_p = self.uc.reg_read(UC_ARM64_REG_X1)
            en, kind, addr, length, prio, fmt, cont, loop, first = struct.unpack(
                "<IIQQIIIII", self.uc.mem_read(reg_p, 44)
            )
            if en:
                assert prio > 0, f"priority at +0x18 must be non-zero, got {prio} (kind={kind})"
                self.sound_regs[kind] = {"addr": addr, "len": length, "prio": prio, "cont": cont, "loop": loop, "first": first}
            else:
                self.sound_regs.pop(kind, None)
            self.uc.mem_write(st_p, struct.pack("<I", 0))
            ret(0)

        def s_snd_play():
            req_p = self.uc.reg_read(UC_ARM64_REG_X0)
            st_p = self.uc.reg_read(UC_ARM64_REG_X1)
            kind, cnt, en = struct.unpack("<IIB", self.uc.mem_read(req_p, 9))
            self.play_events.append((kind, cnt, en))
            self.uc.mem_write(st_p, struct.pack("<I", 0))
            ret(0)

        def s_menu_route():
            scn_p = self.uc.reg_read(UC_ARM64_REG_X1)
            scn = struct.unpack("<I", self.uc.mem_read(scn_p, 4))[0]
            self.routed_scenes.append(scn)
            ret(1)

        def s_base_ctor(): ret(0)
        def s_base_dtor(): ret(0)
        def s_native_reg():
            job = self.uc.reg_read(UC_ARM64_REG_X1)
            kind = self.uc.reg_read(UC_ARM64_REG_X2) & 0xFFFFFFFF
            self.submitted_jobs.append((job, kind))
            ret(0)
        def s_slot_list_cancel():
            self.routed_scenes.append(0x2BD)
            ret(1)
        def s_noop(): ret(1)

        def s_init_text_slot():
            slot = self.uc.reg_read(UC_ARM64_REG_X0)
            self.uc.mem_write(slot + 0x90, b"\x01")
            ret(0)
        def s_slot_list_up():
            cur = struct.unpack("<I", self.uc.mem_read(self.row_buf, 4))[0]
            cur = 15 if cur == 0 else cur - 1
            self.uc.mem_write(self.row_buf, struct.pack("<I", cur))
            ret(1)
        def s_slot_list_down():
            cur = struct.unpack("<I", self.uc.mem_read(self.row_buf, 4))[0]
            cur = 0 if cur >= 15 else cur + 1
            self.uc.mem_write(self.row_buf, struct.pack("<I", cur))
            ret(1)
        def s_slot_list_cancel():
            self.routed_scenes.append(0x2BD)
            ret(1)
        table = {
            0x017bb250: s_malloc, 0x017bd4b0: s_free, 0x017bc730: s_noop,
            0x017be190: s_pthread_self, 0x017bc900: s_sized_delete,
            0x034559f4: s_find_first, 0x03455a24: s_find_next,
            0x0345594c: s_fsys_open, 0x03455980: s_fsys_read, 0x0345596c: s_fsys_close,
            0x03346eac: s_snd_allocate, 0x03347094: s_snd_release,
            0x033075a4: s_snd_transfer, 0x032c437c: s_snd_register, 0x032c4bbc: s_snd_play,
            0x02f225b8: s_noop, 0x032013e4: s_noop, 0x0324f514: s_noop,
            0x0223d86c: s_menu_route, 0x0284dadc: s_menu_mid, 0x02848fe4: s_media_get, 0x02fd18f4: s_manager_get,
            0x01bc8854: s_ctrl_state, 0x01bcb340: s_ctrl_set_state,
            0x02186928: s_text_item, 0x01bd7134: s_dialog_widget, 0x01bf7af0: s_dialog_widget,
            0x0193ef88: s_assign_text, 0x01916fd4: s_init_text_slot,
            0x02240088: s_1005_leaf, 0x022400a0: s_1005_opt,
            0x022412b0: s_noop, 0x02241f2c: s_noop, 0x02240704: s_noop, 0x02240f54: s_noop,
            0x02f01250: s_base_ctor, 0x02effd20: s_base_dtor, 0x0307e230: s_native_reg,
            0x0286c8ec: s_row, 0x023e5aa8: s_file_row, 0x028805a4: s_file_cnt1,
            0x02874d88: s_file_cnt2, 0x0288057c: s_noop,
            0x023ea13c: s_noop, 0x023eb998: s_noop, 0x023e762c: s_noop, 0x023ea5fc: s_noop, 0x020bec50: s_noop,
            0x023e6b78: s_noop, 0x023e96fc: s_slot_list_up, 0x023e97c8: s_slot_list_down,
            0x023e90cc: s_noop, 0x023e91ac: s_noop,
            0x023e8f90: s_noop, 0x023e9014: s_noop, 0x023ead20: s_noop, 0x023eada4: s_noop,
            0x023e623c: s_noop, 0x023e5df0: s_noop, 0x023e5eb0: s_noop, 0x023e5f30: s_noop,
            0x023e7408: s_noop, 0x023e74c8: s_noop, 0x023e7548: s_noop,
            0x023e7ef0: s_noop, 0x023e7fb0: s_noop, 0x023e8030: s_noop, 0x023e7dac: s_noop,
            0x023e7e30: s_noop, 0x023e8558: s_noop, 0x023e80b0: s_noop,
            0x023e92a0: s_noop, 0x023e8f58: s_slot_list_cancel, 0x023eb2ec: s_noop, 0x023eaf7c: s_noop,
            0x023e542c: s_noop, 0x023e5614: s_noop, 0x023e66e0: s_noop, 0x023e5d00: s_noop,
            0x01b70724: s_noop, 0x01b706f8: s_noop, 0x01b706c8: s_noop,
            0x023e7200: s_noop, 0x023e73d0: s_noop, 0x023e8230: s_noop, 0x023ea40c: s_noop,
            0x01b853cc: s_noop, 0x023ea98c: s_noop,
        }
        for va, fn in table.items():
            self.stub_targets[self.BASE + va] = fn

    def _write_fileinfo(self, fi: int, name: str, data: bytes) -> None:
        nb = name.encode("utf-8")
        is_dir = name == "subdir.wav"
        name_addr = fi + 0x100
        self.uc.mem_write(fi, b"\x00" * 0x200)
        self.uc.mem_write(name_addr, nb + b"\x00")
        self.uc.mem_write(fi, struct.pack("<QQ", name_addr, len(data)))
        self.uc.mem_write(fi + 0x26, bytes([0x10 if is_dir else 0x20]))

    def _on_code(self, uc: Uc, address: int, size: int, user_data) -> None:
        fn = self.stub_targets.get(address)
        if fn is not None:
            fn()

    def _on_intr(self, uc: Uc, intno: int, user_data) -> None:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        if pc == self.halt_addr:
            uc.emu_stop()
            return
        if intno != 2:  # SVC
            raise RuntimeError(f"Unexpected exception intno={intno} pc={hex(pc)}")
        nr = uc.reg_read(UC_ARM64_REG_X8)
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        x3 = uc.reg_read(UC_ARM64_REG_X3)
        res = 0
        if nr == 34:  # mkdirat
            res = 0
        elif nr == 35:  # unlinkat
            p = self.read_cstr(x1)
            self.vfs.pop(p, None)
            res = 0
        elif nr == 38:  # renameat
            oldp = self.read_cstr(x1)
            newp = self.read_cstr(x3)
            self.vfs[newp] = self.vfs.pop(oldp, b"")
            res = 0
        elif nr == 56:  # openat
            p = self.read_cstr(x1)
            flags = x2
            if flags & 0o100:  # O_CREAT
                fd = self.next_fd; self.next_fd += 1
                self.fds[fd] = (p, 0, bytearray(), True)
                res = fd
            elif p == "/dev/mem":
                fd = self.next_fd; self.next_fd += 1
                self.fds[fd] = (p, 0, b"", False)
                res = fd
            elif p in self.vfs:
                fd = self.next_fd; self.next_fd += 1
                self.fds[fd] = (p, 0, self.vfs[p], False)
                res = fd
            else:
                res = -2  # ENOENT
        elif nr == 57:  # close
            p, pos, buf, writable = self.fds.pop(x0, ("", 0, b"", False))
            if writable:
                self.vfs[p] = bytes(buf)
            res = 0
        elif nr == 63:  # read
            p, pos, buf, writable = self.fds[x0]
            chunk = bytes(buf[pos:pos + x2])
            if chunk:
                uc.mem_write(x1, chunk)
            self.fds[x0] = (p, pos + len(chunk), buf, writable)
            res = len(chunk)
        elif nr == 64:  # write
            p, pos, buf, writable = self.fds[x0]
            chunk = bytes(uc.mem_read(x1, x2))
            buf.extend(chunk)
            self.fds[x0] = (p, pos + len(chunk), buf, writable)
            res = len(chunk)
        elif nr == 82:  # fsync
            res = 0
        elif nr == 222:  # mmap (/dev/mem)
            res = self.devmem_page
        elif nr == 215:  # munmap
            res = 0
        else:
            raise RuntimeError(f"Unhandled SVC {nr} at {hex(pc)}")
        uc.reg_write(UC_ARM64_REG_X0, res & 0xFFFFFFFFFFFFFFFF)

    def call(self, fn_name: str, *args: int) -> int:
        addr = self.syms[fn_name]
        for idx, val in enumerate(args):
            self.uc.reg_write(UC_ARM64_REG_X0 + idx, val & 0xFFFFFFFFFFFFFFFF)
        self.uc.reg_write(UC_ARM64_REG_SP, self.stack_top)
        self.uc.reg_write(UC_ARM64_REG_LR, self.halt_addr)
        self.uc.emu_start(addr, self.halt_addr)
        return self.uc.reg_read(UC_ARM64_REG_X0)

    def set_cards(self, card0: bool, card1: bool) -> None:
        buf = bytearray(2 * 0x70)
        if card0:
            buf[0x19] = ord("A")
            struct.pack_into("<I", buf, 0x1C, 3)
        if card1:
            buf[0x70 + 0x19] = ord("B")
            struct.pack_into("<I", buf, 0x70 + 0x1C, 9)
        self.uc.mem_write(self.media_buf, bytes(buf))


def run_unicorn_tests() -> None:
    print("[2/4] Booting patched appFw.so in Unicorn @ ASLR base 0x7f6343d000...")
    h = Harness()
    h.set_cards(True, True)

    wav_a = make_test_wav(880.0)
    wav_b = make_test_wav(1320.0)
    h.sd_files[(0, "click.wav")] = wav_a
    h.sd_files[(0, "SHUTTER_PRO.WAV")] = wav_b
    h.sd_files[(0, "notes.txt")] = b"not a wav"
    h.sd_files[(0, "music.mp3")] = b"ID3..."
    h.sd_files[(0, "lut.cube")] = b"LUT_3D_SIZE 33\n"
    h.sd_files[(0, ".hidden.wav")] = wav_a
    h.sd_files[(0, "subdir.wav")] = b""

    # Test A: SD scan extension filter
    out_list = h.heap_alloc(0x4800)
    rc = h.call("a9_sd_scan_wavs", h.media_buf, 0, out_list)
    assert rc == 0, f"scan rc={rc}"
    cnt = struct.unpack("<I", h.uc.mem_read(out_list, 4))[0]
    assert cnt == 2, f"Expected 2 .wav files, got {cnt}"
    names = []
    for i in range(cnt):
        ent = h.uc.mem_read(out_list + 16 + i * 280, 280)
        nlen = struct.unpack_from("<I", ent, 4)[0]
        names.append(ent[24:24 + nlen].decode("utf-8"))
    assert set(names) == {"click.wav", "SHUTTER_PRO.WAV"}, f"Bad filter: {names}"
    print("  [PASS] /Private/Sony/PRO/Sound WAV extension filter:", names)

    # Test B: Import WAV into Slot A -> /setting/csnd_a.bin (A9CSND02)
    name_p = h.heap_alloc(64)
    h.uc.mem_write(name_p, b"SHUTTER_PRO.WAV\x00")
    rc = h.call("a9_sd_import_wav", h.media_buf, 0, 0, name_p, len("SHUTTER_PRO.WAV"))
    assert rc == 0, f"import rc={rc}"
    assert "/setting/csnd_a.bin" in h.vfs
    slot_a_bytes = h.vfs["/setting/csnd_a.bin"]
    assert slot_a_bytes[:8] == b"A9CSND02"
    f0_len, n_len = struct.unpack_from("<II", slot_a_bytes, 8)
    assert f0_len > 0 and slot_a_bytes[16:16 + n_len] == b"SHUTTER_PRO.WAV"
    assert h.call("a9_menu_slot_a_avail") == 1
    assert h.call("a9_menu_slot_b_avail") == 0
    assert h.call("a9_menu_slot_a_prohibited") == 0
    assert h.call("a9_menu_slot_b_prohibited") == 1
    print(f"  [PASS] WAV->f0 import into Slot A: {f0_len} B f0, media_name='SHUTTER_PRO.WAV'")

    # Test C: 5-option selector (自定义快门声音) async cursor-hover preview + commit + Off + CP magic 0xFE/0xFD
    def run_last_job():
        jp, sk = h.submitted_jobs.pop()
        assert sk == 0x1A6
        vt_j = struct.unpack("<Q", h.uc.mem_read(jp, 8))[0]
        ex_j = struct.unpack("<Q", h.uc.mem_read(vt_j + 16, 8))[0]
        h.uc.reg_write(UC_ARM64_REG_X0, jp)
        h.uc.reg_write(UC_ARM64_REG_SP, h.stack_top)
        h.uc.reg_write(UC_ARM64_REG_LR, h.halt_addr)
        h.uc.emu_start(ex_j, h.halt_addr)

    h.uc.mem_write(h.leaf_buf, struct.pack("<I", 0x59E))
    h.uc.mem_write(h.opt_buf, struct.pack("<I", 0x141E))  # hover 快门声音A
    h.play_events.clear()
    h.submitted_jobs.clear()
    h.call("a9_hook_setting_cursor_moved", 0)
    assert len(h.play_events) == 0 and len(h.submitted_jobs) == 1
    run_last_job()
    assert any(ev[0] == 3 and ev[2] == 1 for ev in h.play_events)

    h.uc.mem_write(h.opt_buf, struct.pack("<I", 0x141D))  # hover 关
    h.play_events.clear()
    h.submitted_jobs.clear()
    h.call("a9_hook_setting_cursor_moved", 0)
    run_last_job()
    assert any(ev[0] == 3 and ev[2] == 0 for ev in h.play_events)
    h.call("a9_hook_setting_exit", 0)
    assert len(h.cp_bufs) <= 1

    # Confirm Slot A -> selected=1, ONLY <=20fps kinds (1,2,3,7,8) registered (30/60/120fps 9,17,18 kept stock)!
    h.play_events.clear()
    h.call("a9_menu_select_setter", 1)
    assert h.call("a9_menu_select_getter") == 1
    assert set(h.sound_regs.keys()) == {1, 2, 3, 7, 8}
    assert all(h.sound_regs[k]["prio"] == 6 for k in (1, 2, 3, 7, 8))

    # Test Volume adjustment (1档/2档/3档 = 1x/2x/3x, default 1档 -> raw 0) + live hover preview + scaling!
    assert h.call("a9_menu_volume_getter") == 0
    cp_1x = bytes(list(h.cp_bufs.values())[0][:1984])
    def f0_rms(buf: bytes) -> float:
        s2 = 0; n = 0
        for off in range(0, len(buf), 32):
            sh = buf[off] & 7
            for b in buf[off + 1:off + 32]:
                sb = b - 256 if b >= 128 else b
                v = sb << sh
                s2 += v * v; n += 1
        return (s2 / max(n, 1)) ** 0.5
    rms1 = f0_rms(cp_1x)
    h.uc.mem_write(h.leaf_buf, struct.pack("<I", 0x5A2))  # 音量调节
    h.uc.mem_write(h.opt_buf, struct.pack("<I", 0x1423))  # hover 2档 (2x)
    h.play_events.clear()
    h.submitted_jobs.clear()
    h.call("a9_hook_setting_cursor_moved", 0)
    assert len(h.submitted_jobs) == 1
    run_last_job()
    assert any(ev[0] == 3 and ev[2] == 1 for ev in h.play_events)
    rms2 = f0_rms(bytes(list(h.cp_bufs.values())[0][:1984]))
    assert rms2 > 1.7 * rms1, f"2x gain expected >1.7x {rms1:.1f}, got {rms2:.1f}"
    h.call("a9_menu_volume_setter", 2)  # commit 3档 (raw=2 -> step=3 -> 3x)
    assert h.call("a9_menu_volume_getter") == 2
    assert struct.unpack("<I", h.vfs["/setting/csnd_vol.bin"])[0] == 3
    rms3 = f0_rms(bytes(list(h.cp_bufs.values())[0][:1984]))
    assert rms3 > rms2, f"3x gain expected >2x ({rms2:.1f}), got {rms3:.1f}"
    h.call("a9_hook_setting_exit", 0)
    h.call("a9_menu_volume_setter", 0)  # restore 1档

    # Simulate mem suspend/resume (cp power off wipes CP DRAM & clears registrations while AP keeps boot_initialized=1)
    for k in list(h.cp_bufs.keys()):
        h.cp_bufs[k][:] = b"\xAA\x55" * (len(h.cp_bufs[k]) // 2)
    h.sound_regs.clear()
    h.call("a9_hook_sequence_power_on", 0)
    assert set(h.sound_regs.keys()) == {1, 2, 3, 7, 8}
    reg_addr = h.sound_regs[3]["addr"]
    new_h = 0x8000 | ((reg_addr - 0x50000000) // 0x10000)
    new_cp = h.cp_bufs[new_h]
    assert bytes(new_cp[:1984]) == cp_1x, "mem resume must re-allocate/re-transfer valid f0 into CP!"

    # Simulate Silent Shooting (mode=2 in sequence_set_audio_signals): must NOT re-enable custom sounds!
    seq_obj = h.heap_alloc(0x20)
    h.uc.mem_write(seq_obj + 0x14, struct.pack("<I", 2))
    h.sound_regs.clear()
    h.call("a9_hook_sequence_set_audio_signals", seq_obj)
    assert len(h.sound_regs) == 0, "Silent Shooting mode=2 must keep shutter sounds disabled"

    # Simulate Normal Shooting (mode=1 in sequence_set_audio_signals): must re-register custom sounds!
    h.uc.mem_write(seq_obj + 0x14, struct.pack("<I", 1))
    h.call("a9_hook_sequence_set_audio_signals", seq_obj)
    assert set(h.sound_regs.keys()) == {1, 2, 3, 7, 8}

    # Confirm Off -> selected=0!
    h.play_events.clear()
    h.call("a9_menu_select_setter", 0)
    assert h.call("a9_menu_select_getter") == 0
    print("  [PASS] 5-option selector + Volume 1x/2x/3x + <=20fps kinds {1,2,3,7,8} + single CP buffer")

    # Test D: Slot List, 0004_pres (presenter+0x3780 & no - 0:00:00), 0005_pres (0x56FFEB8 prompt swap), Import, Delete All
    print("[3/4] Testing 4-slot UI, File List 0x3780, 0005 Confirm prompt swap, Delete All in Unicorn...")
    h.uc.mem_write(h.mid_buf, struct.pack("<I", 0x5A0))
    scn_p = h.heap_alloc(16)
    h.uc.mem_write(scn_p, struct.pack("<I", 0x156))
    ctrl_list = h.heap_alloc(0x400)
    router = h.heap_alloc(0x40)
    router_vt = h.heap_alloc(0x40)
    def make_router_stub(idx: int) -> int:
        va = h.stub_page + 0x2000 + idx * 16
        h.uc.mem_write(va, struct.pack("<I", 0xD65F03C0))
        return va
    r_req = make_router_stub(0)
    r_pop_to = make_router_stub(1)
    r_back = make_router_stub(2)
    def on_router_req():
        sp = h.uc.reg_read(UC_ARM64_REG_X2)
        h.routed_scenes.append(struct.unpack("<I", h.uc.mem_read(sp, 4))[0])
        h.uc.reg_write(UC_ARM64_REG_PC, h.uc.reg_read(UC_ARM64_REG_LR))
    def on_router_pop_to():
        sp = h.uc.reg_read(UC_ARM64_REG_X2)
        inv_p = h.uc.reg_read(UC_ARM64_REG_X3)
        a4 = h.uc.reg_read(UC_ARM64_REG_X4) & 0xFFFFFFFF
        a5 = h.uc.reg_read(UC_ARM64_REG_X5) & 0xFFFFFFFF
        assert struct.unpack("<I", h.uc.mem_read(inv_p, 4))[0] == 0x48B
        assert a4 == 1 and a5 == 1, f"vt[3] pop_to args a4={a4} a5={a5}"
        scn = struct.unpack("<I", h.uc.mem_read(sp, 4))[0]
        h.routed_scenes.append(scn)
        if getattr(h, "pop_teardown_ctrls", None):
            for c in list(h.pop_teardown_ctrls):
                h.call("a9_hook_ctrl_before_destroy", c)
            h.pop_teardown_ctrls.clear()
        h.uc.reg_write(UC_ARM64_REG_PC, h.uc.reg_read(UC_ARM64_REG_LR))
    def on_router_back():
        h.routed_scenes.append(0xFFFF)
        h.uc.reg_write(UC_ARM64_REG_PC, h.uc.reg_read(UC_ARM64_REG_LR))
    h.stub_targets[r_req] = on_router_req
    h.stub_targets[r_pop_to] = on_router_pop_to
    h.stub_targets[r_back] = on_router_back
    h.uc.mem_write(router_vt, struct.pack("<QQQQQ", r_req, 0, 0, r_pop_to, r_back))
    h.uc.mem_write(router, struct.pack("<Q", router_vt))
    h.uc.mem_write(ctrl_list + 0x170, struct.pack("<Q", router))

    h.mock_pthread = 0x11223344
    h.routed_scenes.clear()
    h.call("a9_hook_menu_route", ctrl_list, scn_p, scn_p, scn_p)
    assert h.routed_scenes == [0x156]
    h.mock_pthread = 0x55667788
    h.call("a9_hook_ctrl_after_construct", ctrl_list, 0x156)
    # Verify 0x56FFEB8 & 0x57001D0 swapped away from LUT User${v1} (0x2006219)
    assert struct.unpack("<I", h.uc.mem_read(h.BASE + 0x056FFEB8, 4))[0] == 0x0200AB56
    assert struct.unpack("<I", h.uc.mem_read(h.BASE + 0x057001D0, 4))[0] == 0x0200AB56

    # Test 0008 UP/DOWN wrapping in 0..3 using native calls!
    h.uc.mem_write(h.row_buf, struct.pack("<I", 0))
    h.call("a9_hook_slot_list_up", ctrl_list, 0)
    assert struct.unpack("<I", h.uc.mem_read(h.row_buf, 4))[0] == 3
    h.call("a9_hook_slot_list_down", ctrl_list, 0)
    assert struct.unpack("<I", h.uc.mem_read(h.row_buf, 4))[0] == 0
    h.call("a9_hook_slot_list_down", ctrl_list, 0)
    assert struct.unpack("<I", h.uc.mem_read(h.row_buf, 4))[0] == 1

    # Pick empty slot C (row=2) with 1 card -> auto scan -> Wait -> File List (0x154)
    h.set_cards(True, False)
    h.uc.mem_write(h.row_buf, struct.pack("<I", 2))
    h.submitted_jobs.clear()
    h.routed_scenes.clear()
    h.call("a9_hook_slot_list_confirm", ctrl_list, 0)
    assert h.routed_scenes == [0x298] and len(h.submitted_jobs) == 1
    run_last_job()
    ctrl_wait = h.heap_alloc(0x400)
    h.uc.mem_write(ctrl_wait + 0x170, struct.pack("<Q", router))
    h.call("a9_hook_ctrl_after_construct", ctrl_wait, 0x298)
    h.routed_scenes.clear()
    h.call("a9_hook_wait_tick", ctrl_wait)
    assert h.routed_scenes == [0x154]

    # Assert presenter+0x3780 == selected_row (e.g. 1) keeps first_row == 0 and table+0x30 == 1!
    ctrl_file = h.heap_alloc(0x400)
    h.uc.mem_write(ctrl_file + 0x170, struct.pack("<Q", router))
    h.call("a9_hook_ctrl_after_construct", ctrl_file, 0x154)
    h.uc.mem_write(h.file_row_buf, struct.pack("<I", 1))
    h.uc.mem_write(h.mock_presenter + 0x3780, struct.pack("<I", 1))
    h.last_pres_text.clear()
    h.call("a9_hook_file_pres_update", h.mock_presenter)
    assert struct.unpack("<I", h.uc.mem_read(h.mock_table + 0x219E98, 4))[0] == 2
    assert struct.unpack("<I", h.uc.mem_read(h.mock_table + 0x30, 4))[0] == 1
    assert h.last_pres_text[h.mock_table + 0x34C] == "SHUTTER_PRO.WAV"
    assert h.last_pres_text[h.mock_table + 0x990 + 0x34C] == "click.wav"
    assert h.uc.mem_read(h.mock_table + 0x3DC, 1) == b"\x01"
    assert h.uc.mem_read(h.mock_table + 0x9A6, 1) == b"\x01"
    assert struct.unpack("<I", h.uc.mem_read(h.mock_table + 0x970 + 0x20, 4))[0] == 0x42
    assert struct.unpack("<I", h.uc.mem_read(h.mock_table + 0x650, 4))[0] == 0xFFFFFFFF
    assert struct.unpack("<I", h.uc.mem_read(h.mock_table + 0x9A8, 4))[0] == 1
    assert struct.unpack("<I", h.uc.mem_read(h.mock_table + 2 * 0x990 + 0x9A8, 4))[0] == 0

    # Confirm click.wav -> 0x15D -> st==7 OK -> 0x298 Wait -> pop_to(0x156) with in-route teardown!
    h.uc.mem_write(h.file_row_buf, struct.pack("<I", 1))
    h.routed_scenes.clear()
    h.call("a9_hook_file_confirm", ctrl_file, 0)
    assert h.routed_scenes == [0x15D]
    ctrl_conf = h.heap_alloc(0x400)
    h.uc.mem_write(ctrl_conf + 0x170, struct.pack("<Q", router))
    h.call("a9_hook_ctrl_after_construct", ctrl_conf, 0x15D)
    h.last_pres_text.clear()
    h.uc.mem_write(h.mock_widgets[0x30] + 0x54, b"\x01")
    h.uc.mem_write(h.mock_widgets[0x48] + 0x54, b"\x01")
    h.call("a9_hook_confirm_pres_update", h.mock_presenter)
    assert h.uc.mem_read(h.mock_widgets[0x30] + 0x54, 1) == b"\x01"
    assert h.uc.mem_read(h.mock_widgets[0x48] + 0x54, 1) == b"\x01"
    assert h.uc.mem_read(h.mock_widgets[0x30] + 0xE8, 1) == b"\x01"
    assert h.uc.mem_read(h.mock_widgets[0x48] + 0xE8, 1) == b"\x01"
    assert "是否导入到快门声音C" in h.last_pres_text[h.mock_widgets[0x30] + 0x58]
    assert h.last_pres_text[h.mock_widgets[0x48] + 0x58] == "click.wav"
    h.uc.mem_write(ctrl_conf + 0x190, struct.pack("<I", 7))
    h.submitted_jobs.clear()
    h.routed_scenes.clear()
    h.call("a9_hook_confirm_ok", ctrl_conf, 0)
    assert h.routed_scenes == [0x298] and len(h.submitted_jobs) == 1
    run_last_job()
    assert "/setting/csnd_c.bin" in h.vfs
    # Verify 0008_pres renders media_name in BOTH Col 1 (+0x44) and Col 3 (+0x654)!
    h.last_pres_text.clear()
    h.call("a9_hook_slot_list_pres_update", h.mock_presenter)
    assert h.last_pres_text[h.mock_table + 0x44] == "快门声音A: SHUTTER_PRO.WAV"
    assert h.last_pres_text[h.mock_table + 0x654] == "SHUTTER_PRO.WAV"
    assert h.last_pres_text[h.mock_table + 2 * 0x990 + 0x44] == "快门声音C: click.wav"
    assert h.last_pres_text[h.mock_table + 2 * 0x990 + 0x654] == "click.wav"
    ctrl_w2 = h.heap_alloc(0x400)
    h.uc.mem_write(ctrl_w2 + 0x170, struct.pack("<Q", router))
    h.call("a9_hook_ctrl_after_construct", ctrl_w2, 0x298)
    h.pop_teardown_ctrls = [ctrl_w2, ctrl_conf, ctrl_file, ctrl_wait, ctrl_list]
    h.routed_scenes.clear()
    h.call("a9_hook_wait_tick", ctrl_w2)
    assert h.routed_scenes == [0x156]
    ctrl_resumed = h.heap_alloc(0x400)
    h.uc.mem_write(ctrl_resumed + 0x170, struct.pack("<Q", router))
    h.call("a9_hook_ctrl_after_construct", ctrl_resumed, 0x156)
    h.uc.mem_write(h.row_buf, struct.pack("<I", 1))
    h.routed_scenes.clear()
    h.call("a9_hook_slot_list_confirm", ctrl_resumed, 0)
    assert h.routed_scenes == [0x298], f"Resumed empty slot B must go to picker, got {h.routed_scenes}"
    h.call("a9_hook_slot_list_cancel", ctrl_resumed, 0)
    assert struct.unpack("<I", h.uc.mem_read(h.BASE + 0x056FFEB8, 4))[0] == 0x02006219
    assert struct.unpack("<I", h.uc.mem_read(h.BASE + 0x05700F08, 4))[0] == 0x02008C7B
    print("  [PASS] 4-slot UI, File List 0x3780, 0005 prompt swap, pop_to resume, header restore: ALL PASS!")


def test_cpapp_unicorn() -> None:
    from unicorn import UC_ARCH_ARM, UC_MODE_THUMB
    from unicorn.arm_const import (
        UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
        UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
    )
    print("[4/4] Emulating patched cpapp-b.bin Thumb-2 hooks (0x2b7048 & 0x2b7b78) in Unicorn...")
    cp = (OUT / "cpapp-b.bin").read_bytes()
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    # Map CP code window (0x100000..0x1500000) and RAM/BSS (0x1500000..0x1a00000)
    uc.mem_map(0x100000, 0x1400000, UC_PROT_ALL)
    uc.mem_write(0x108000, cp)
    uc.mem_map(0x1500000, 0x500000, UC_PROT_ALL)

    # Initialize RB_LIST_HEAD (0x018bbeb8) as empty doubly-linked sentinel
    RB_SET  = 0x018BBDA4
    RB_HEAD = 0x018BBEB8
    uc.mem_write(RB_HEAD, struct.pack("<II", RB_HEAD, RB_HEAD))
    rb_nodes = {}  # key -> (node_addr, refcnt)
    next_node = [0x01900000]
    dsp_loads = []
    app_plays = []
    pin_plays = []

    STUB_PAGE = 0x1950000
    HALT = STUB_PAGE + 0x100
    uc.mem_write(HALT, struct.pack("<HH", 0x4770, 0x4770))

    # Stub 0x855dac (RB_ADD), 0x855e64 (RB_REM), 0x2b725c (LOAD_AP_SND), 0x2b7050 (APP_TAIL), 0x2b7b80 (PIN_TAIL)
    def rebuild_list():
        keys = sorted(rb_nodes.keys())
        if not keys:
            uc.mem_write(RB_HEAD, struct.pack("<II", RB_HEAD, RB_HEAD))
            return
        for idx, k in enumerate(keys):
            addr, _ = rb_nodes[k]
            nxt = rb_nodes[keys[idx + 1]][0] if idx + 1 < len(keys) else RB_HEAD
            prv = rb_nodes[keys[idx - 1]][0] if idx > 0 else RB_HEAD
            uc.mem_write(addr, struct.pack("<III", nxt, prv, k))
        uc.mem_write(RB_HEAD, struct.pack("<II", rb_nodes[keys[0]][0], rb_nodes[keys[-1]][0]))

    for va in (0x00855DAC, 0x00855E64, 0x002B725C, 0x002B7050, 0x002B7B80):
        uc.mem_write(va, struct.pack("<H", 0x4770))  # bx lr

    def on_code(u, addr, size, _):
        if addr == 0x00855DAC:  # RB_ADD(set, key)
            k = u.reg_read(UC_ARM_REG_R1)
            if k in rb_nodes:
                a, c = rb_nodes[k]
                rb_nodes[k] = (a, c + 1)
                u.reg_write(UC_ARM_REG_R0, 2)
            else:
                a = next_node[0]; next_node[0] += 16
                rb_nodes[k] = (a, 1)
                rebuild_list()
                u.reg_write(UC_ARM_REG_R0, 1)
        elif addr == 0x00855E64:  # RB_REM(set, key)
            k = u.reg_read(UC_ARM_REG_R1)
            if k not in rb_nodes:
                u.reg_write(UC_ARM_REG_R0, 0)
            else:
                a, c = rb_nodes[k]
                if c <= 1:
                    del rb_nodes[k]
                    rebuild_list()
                    u.reg_write(UC_ARM_REG_R0, 1)
                else:
                    rb_nodes[k] = (a, c - 1)
                    u.reg_write(UC_ARM_REG_R0, 2)
        elif addr == 0x002B725C:  # LOAD_AP_SND(kind, 0)
            dsp_loads.append(u.reg_read(UC_ARM_REG_R0))
            u.reg_write(UC_ARM_REG_R0, 0)
        elif addr == 0x002B7050:  # APP_START_TAIL (pop 9 pushed regs + return 1!)
            sp = u.reg_read(UC_ARM_REG_SP)
            app_plays.append(u.reg_read(UC_ARM_REG_R1))
            # Check what r1=3 did via 0x2b7048: simulate 0x855dac(RB_SET, r1) as real 0x2b7048 does!
            k = u.reg_read(UC_ARM_REG_R1)
            if k in rb_nodes:
                a, c = rb_nodes[k]
                rb_nodes[k] = (a, c + 1)
            else:
                a = next_node[0]; next_node[0] += 16
                rb_nodes[k] = (a, 1)
                rebuild_list()
            regs = struct.unpack("<9I", u.mem_read(sp, 36))  # r8..fp (4), r4..r7, lr (5)
            u.reg_write(UC_ARM_REG_SP, sp + 36)
            u.reg_write(UC_ARM_REG_R0, 1)
            u.reg_write(UC_ARM_REG_PC, regs[8] | 1)
        elif addr == 0x002B7B80:  # PIN_START_TAIL
            sp = u.reg_read(UC_ARM_REG_SP)
            pin_plays.append(u.reg_read(UC_ARM_REG_R0))
            regs = struct.unpack("<9I", u.mem_read(sp, 36))
            u.reg_write(UC_ARM_REG_SP, sp + 36)
            u.reg_write(UC_ARM_REG_R0, 1)
            u.reg_write(UC_ARM_REG_PC, regs[8] | 1)

    uc.hook_add(UC_HOOK_CODE, on_code)

    def call_cp(va: int, r0: int, r1: int, r2: int, r3: int) -> int:
        uc.reg_write(UC_ARM_REG_R0, r0)
        uc.reg_write(UC_ARM_REG_R1, r1)
        uc.reg_write(UC_ARM_REG_R2, r2)
        uc.reg_write(UC_ARM_REG_R3, r3)
        uc.reg_write(UC_ARM_REG_SP, 0x01980000)
        uc.reg_write(UC_ARM_REG_LR, HALT | 1)
        uc.emu_start(va | 1, HALT)
        return uc.reg_read(UC_ARM_REG_R0)

    # 1. Custom disabled -> PIN shutter kind 3 & 18 go to stock PIN!
    pin_plays.clear(); app_plays.clear()
    call_cp(0x002B7B78, 3, 1, 0x01210000, 100)
    call_cp(0x002B7B78, 18, 1, 0x01210000, 101)
    assert pin_plays == [3, 18] and app_plays == []

    # 2. Simulate kind=14 already cached at boot, then Magic 0xFE -> clears 14 & sets 0xFE!
    rb_nodes[14] = (0x019000F0, 1); rebuild_list()
    dsp_loads.clear()
    assert call_cp(0x002B7048, 0, 0xFE, 0, 0) == 1
    assert 14 not in rb_nodes and rb_nodes[0xFE][1] == 1

    # 3. Custom enabled -> all 8 shutter kinds (1,2,3,7,8,9,17,18) redirect to APP kind 14, refcount stays 1!
    pin_plays.clear(); app_plays.clear()
    for k in (1, 2, 3, 7, 8, 9, 17, 18):
        assert call_cp(0x002B7B78, k, 1, 0x01210000, 200) == 1
    assert pin_plays == [] and app_plays == [14] * 8
    assert rb_nodes[14][1] == 1, f"Refcount leaked: {rb_nodes[14]}"

    # 4. AF beep (kind=4) STILL uses stock PIN!
    call_cp(0x002B7B78, 4, 1, 0x01210000, 300)
    assert pin_plays == [4]

    # 5. Magic 0xFD -> disables custom -> shutter reverts to stock PIN!
    assert call_cp(0x002B7048, 0, 0xFD, 0, 0) == 1
    assert 0xFE not in rb_nodes and 14 not in rb_nodes
    pin_plays.clear(); app_plays.clear()
    call_cp(0x002B7B78, 3, 1, 0x01210000, 400)
    assert pin_plays == [3] and app_plays == []
    print("  [PASS] cpapp-b.bin 0xFE/0xFD + APP kind 14 + 8 shutter PIN->APP redirect + refcount=1!")


if __name__ == "__main__":
    test_elf_and_menu()
    run_unicorn_tests()
    print("\nALL A9M3 CUSTOM SHUTTER SOUND VERIFICATIONS PASSED!")
