#!/usr/bin/env python3
"""Build unified combined Sony A9M3 (ILCE-9M3, Firmware 4.00) firmware artifacts
combining:
  1. a9csnd  - Custom Shutter Sounds (4 slots, Screen[7] rows 10..11, 0x59E..0x5A2)
  2. a9clut  - Experimental photo look components (16 slots, camera-look v2 JSON,
               0xC7/0xC6 UI + 0x020F0001 touch + 8+1 strength editor, Color/Tone
               Row 7 0x5A3..0x5A6, CP 63-bank engine + 178-row Gamma table)

  3. PilotApi - paired shared library with a private volatile CP data record.

Use --commit with the full clean HEAD to publish under its seven-digit prefix.
Experimental lens-unlock and open-gate patches are excluded.

Creates a fresh directory under output/research/photo-look-components/.
These files are offline research components, not a flashable camera image:
    lib/appFw.so
    lib/libpilot_a9m3.so
    share/app/string_*_{horizontal,vertical}.uxc
    cp/cpapp-b.bin
    replay-symbols/{a9clut_ap,a9clut_cp}.elf
    build-manifest.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

from elftools.elf.elffile import ELFFile

import build_a9m3_pilot as pilot

PILOT_FILE = f"lib/{pilot.LIB}"

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
STOCK_FW = (
    ROOT / "unpacked" / "a9m3_fw" / "firmware.tar_unpacked" /
    "0700_part_image" / "dev" / "nflasha15_unpacked"
)
STOCK_APPFW = STOCK_FW / "lib" / "appFw.so"
STOCK_LIBMPR = STOCK_FW / "lib" / "libmpr.so"
STOCK_APP_DIR = STOCK_FW / "share" / "app"
STOCK_CPAPP = (
    ROOT / "unpacked" / "a9m3_fw" / "firmware.tar_unpacked" /
    "0700_part_image" / "dev" / "nflasha8_unpacked" / "cpapp-b.bin"
)
STOCK_AVCAM = (
    ROOT / "unpacked" / "a9m3_fw" / "firmware.tar_unpacked" /
    "0700_part_image" / "dev" / "nflasha3_unpacked" / "av-cam.bin"
)
STOCK_APPFW_SHA = "81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d"

STOCK_CPAPP_SHA = "5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe"

CSND_DIR = HERE / "native" / "a9csnd"
CLUT_DIR = HERE / "native" / "a9clut"
COMPONENT_BUILDS = HERE / "output" / "research" / "photo-look-components"

# ---------- AP Unified Memory Layout (ZERO overlap between a9csnd and a9clut) ----------
CSND_RX_OFF = 0x05CC0000
CSND_RX_VA  = 0x09580000
CSND_RX_SZ  = 0x00020000

CSND_RW_OFF = 0x05CE0000
CSND_RW_VA  = 0x095A0000
CSND_RW_SZ  = 0x00010000

CLUT_RX_OFF = 0x05CF0000
CLUT_RX_VA  = 0x095B0000
CLUT_RX_SZ  = 0x00030000  # 192 KiB

CLUT_RW_OFF = 0x05D20000
CLUT_RW_VA  = 0x095E0000
CLUT_RW_SZ  = 0x00010000  # 64 KiB

RELOCATED_JMPREL_VA  = 0x09590000
RELOCATED_JMPREL_OFF = 0x05CD0000
RELOCATED_PHDR_VA    = 0x09598000
RELOCATED_PHDR_OFF   = 0x05CD8000

# Stock appFw.so ELF constants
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
PT1_DELTA          = 0x00010000

PT_LOAD = 1
PF_X    = 1
PF_W    = 2
PF_R    = 4
R_AARCH64_RELATIVE = 0x403

SCREEN7_VA    = 0x049B31F8  # Shutter/Silent (a9csnd rows 10..11)
COLOR_SCR_VA  = 0x049B4EE0  # Color/Tone (a9clut row 7)

# ---------- CP Unified Memory Layout (ZERO overlap across a9clut, C30 Lens Unlock, and OG) ----------
CP_LOAD_BASE      = 0x00108000
CP_CSND_CAVE_VA   = 0x00D006A4
CP_CSND_CAVE_SZ   = 0x00002080
CP_CLUT_SLACK_VA  = 0x00108F20
CP_CLUT_SLACK_SZ  = 0x000000E0
CP_CLUT_RW_VA     = 0x0010A000
CP_CLUT_RW_SZ     = 0x00008000
CP_CLUT_RX_VA     = 0x00112000
CP_CLUT_RX_LO_END = 0x00119000
CP_LENS_RX_VA     = 0x00119000
CP_LENS_RX_SZ     = 0x00001000
CP_CLUT_RX_HI_VA  = 0x0011A000
CP_OG_CTL_RX_VA   = 0x00126F00
CP_OG_CTL_RX_SZ   = 0x00001100
CP_CLUT_RX_SZ     = 0x00016000

# ---------- Combined UXC Strings (a9csnd 0x1E00AB44..5D + a9clut 0x1E00AB5E..6F; EVEN!) ----------
UXC_STRINGS_CSND = [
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

UXC_STRINGS_CLUT = [
    (0x1E00AB5E, "自定义照片色彩",                  "Custom Photo LUT"),
    (0x1E00AB5F, "选择、导入或管理自定义照片色彩方案。", "Select, import, or manage custom photo color looks."),
    (0x1E00AB60, "选择/微调色彩",                   "Select / Adjust LUT"),
    (0x1E00AB61, "切换自定义照片色彩方案并微调参数与强度。", "Selects a custom photo look and adjusts parameters and strength."),
    (0x1E00AB62, "导入/管理色彩",                   "Import / Manage LUT"),
    (0x1E00AB63, "从媒体卡导入、替换或删除自定义照片色彩方案。", "Import, replace, or delete custom photo looks from a media card."),
    (0x1E00AB64, "删除所有色彩",                    "Delete All Custom LUTs"),
    (0x1E00AB65, "删除所有已导入的自定义照片色彩方案。", "Deletes all imported custom photo color looks."),
    (0x1E00AB66, "效果强度",                        "Effect Strength"),
    (0x1E00AB67, "删除所有已导入的照片色彩方案？",    "Delete all imported custom photo looks?"),
    (0x1E00AB68, "是否将此照片色彩方案导入？",        "Import this custom photo look file?"),
    (0x1E00AB69, "是否删除此自定义照片色彩方案？",    "Delete this custom photo look slot?"),
    (0x1E00AB6A, "色彩方案",                        "Custom LUT"),
    (0x1E00AB6B, "方案文件",                        "LUT File"),
    (0x1E00AB6C, "(未导入)",                        "(Empty)"),
    (0x1E00AB6D, "色彩方案文件格式无效。",            "Invalid custom LUT JSON file."),
    (0x1E00AB6E, "相机正忙，请稍后再试。",            "Camera is busy. Please try again."),
    (0x1E00AB6F, "存储卡或读写错误。",               "Media card or storage I/O error."),
    *[(0x1E00AB70 + i, str(i + 1), str(i + 1)) for i in range(16)],
    (0x1E00AB80, "未确认操作结果，请检查色彩库。", "Result unconfirmed. Check the look library."),
    (0x1E00AB81, "操作已取消。", "Operation canceled."),
]

UXC_STRINGS_ALL = UXC_STRINGS_CSND + UXC_STRINGS_CLUT
assert len(UXC_STRINGS_ALL) % 2 == 0

# Movie Settings -> Record Setting (0x2D..0x3C) 4:2:2-only OG-suffix UXC labels
# (0x1E00AB82..87 left absent 0xFFFF in index; 0x1E00AB88..90 = 9 4:2:2 OG labels;
#  patch_uxc_bank pads table count to even automatically so 0x1E00AB91 stays 0xFFFF.)
UXC_STRINGS_OG = [
    (0x1E00AB88, "200M 4:2:2 10bit OG", "200M 4:2:2 10bit OG"),
    (0x1E00AB89, "100M 4:2:2 10bit OG", "100M 4:2:2 10bit OG"),
    (0x1E00AB8A, "50M 4:2:2 10bit OG",  "50M 4:2:2 10bit OG"),
    (0x1E00AB8B, "140M 4:2:2 10bit OG", "140M 4:2:2 10bit OG"),
    (0x1E00AB8C, "600M 4:2:2 10bit OG", "600M 4:2:2 10bit OG"),
    (0x1E00AB8D, "500M 4:2:2 10bit OG", "500M 4:2:2 10bit OG"),
    (0x1E00AB8E, "300M 4:2:2 10bit OG", "300M 4:2:2 10bit OG"),
    (0x1E00AB8F, "250M 4:2:2 10bit OG", "250M 4:2:2 10bit OG"),
    (0x1E00AB90, "240M 4:2:2 10bit OG", "240M 4:2:2 10bit OG"),
]
UXC_STRINGS_WITH_OG = UXC_STRINGS_ALL + UXC_STRINGS_OG


def run_zig(cmd: list[str], label: str) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"{label} failed:\n{res.stderr}\n{res.stdout}")


def read_elf_syms(elf_path: Path, mask_thumb: bool = False) -> dict[str, int]:
    syms: dict[str, int] = {}
    with elf_path.open("rb") as fp:
        elf = ELFFile(fp)
        st = elf.get_section_by_name(".symtab")
        for s in st.iter_symbols():
            if s.name:
                val = s.entry["st_value"]
                syms[s.name] = (val & ~1) if mask_thumb else val
    return syms


def compile_a9csnd_ap() -> tuple[Path, dict[str, int]]:
    srcs = [
        CSND_DIR / "src" / "sound_core.c",
        CSND_DIR / "src" / "convert.c",
        CSND_DIR / "src" / "a9_slot_store.c",
        CSND_DIR / "src" / "a9_sound_engine.c",
        CSND_DIR / "src" / "a9_sd_backend.c",
        CSND_DIR / "src" / "a9_private_worker.c",
        CSND_DIR / "src" / "a9_private_selector.c",
        CSND_DIR / "src" / "a9_menu_tables.c",
        CSND_DIR / "src" / "a9_controller_wiring.c",
        CSND_DIR / "src" / "a9_menu_hooks.S",
    ]
    out_elf = CSND_DIR / "a9csnd.elf"
    run_zig([
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-musl",
        "-fPIC", "-fvisibility=hidden", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-Wall", "-Wextra",
        f"-I{CSND_DIR / 'include'}",
        f"-Wl,-T,{CSND_DIR / 'layout.ld'}",
        "-Wl,-Bsymbolic", "-shared", "-nostdlib",
        "-o", str(out_elf),
        *[str(s) for s in srcs],
    ], "compile a9csnd.elf")
    return out_elf, read_elf_syms(out_elf)


def write_chain_ld(csnd_syms: dict[str, int], chain_ld: Path) -> None:
    """Bind clut_chain_* symbols directly to compiled a9csnd entrypoints."""
    mapping = {
        "clut_chain_t1_insert":             "a9_tramp_t1_insert",
        "clut_chain_t2_insert":             "a9_tramp_t2_insert",
        "clut_chain_t3_insert":             "a9_tramp_t3_insert",
        "clut_chain_t4_insert":             "a9_tramp_t4_insert",
        "clut_chain_t5_insert":             "a9_tramp_t5_insert",
        "clut_chain_t6_insert":             "a9_tramp_t6_insert",
        "clut_chain_t7_insert":             "a9_tramp_t7_insert",
        "clut_chain_sequence_power_on":     "a9_hook_sequence_power_on",
        "clut_chain_snd_init_worker":       "a9_hook_snd_init_worker",
        "clut_chain_menu_route":            "a9_hook_menu_route",
        "clut_chain_slot_list_pres_update": "a9_hook_slot_list_pres_update",
        "clut_chain_slot_list_up":          "a9_hook_slot_list_up",
        "clut_chain_slot_list_down":        "a9_hook_slot_list_down",
        "clut_chain_slot_list_touch0":      "a9_hook_slot_list_touch0",
        "clut_chain_slot_list_touch1":      "a9_hook_slot_list_touch1",
        "clut_chain_slot_list_confirm":     "a9_hook_slot_list_confirm",
        "clut_chain_slot_list_cancel":      "a9_hook_slot_list_cancel",
        "clut_chain_slot_action_confirm":   "a9_hook_slot_action_confirm",
        "clut_chain_slot_action_cancel":    "a9_hook_slot_action_cancel",
        "clut_chain_card_confirm":          "a9_hook_card_confirm",
        "clut_chain_card_cancel":           "a9_hook_card_cancel",
        "clut_chain_file_pres_update":      "a9_hook_file_pres_update",
        "clut_chain_file_confirm":          "a9_hook_file_confirm",
        "clut_chain_file_cancel":           "a9_hook_file_cancel",
        "clut_chain_file_menu":             "a9_hook_file_menu",
        "clut_chain_confirm_pres_update":   "a9_hook_confirm_pres_update",
        "clut_chain_confirm_ok":            "a9_hook_confirm_ok",
        "clut_chain_confirm_cancel":        "a9_hook_confirm_cancel",
        "clut_chain_wait_tick":             "a9_hook_wait_tick",
        "clut_chain_delall_pres_update":    "a9_hook_delall_pres_update",
        "clut_chain_delall_ok":             "a9_hook_delall_ok",
        "clut_chain_delall_wait_tick":      "a9_hook_delall_wait_tick",
    }
    lines = ["/* Auto-generated by build_a9m3_combined.py: exact a9csnd chain entrypoints */"]
    for dst, src in mapping.items():
        if src not in csnd_syms:
            raise KeyError(f"Missing {src} in a9csnd.elf")
        lines.append(f"{dst} = {hex(csnd_syms[src])};")
    chain_ld.write_text("\n".join(lines) + "\n", encoding="utf-8")


def compile_a9clut_ap(
    chain_ld: Path | None = None,
    *,
    library_only: bool = False,
    native_scalars: bool = False,
    experimental_open_gate: bool = False,
) -> tuple[Path, dict[str, int]]:
    srcs = [
        CLUT_DIR / "common" / "p4_json.c",
        CLUT_DIR / "common" / "p4_library.c",
        CLUT_DIR / "common" / "lut_cache.c",
        CLUT_DIR / "common" / "p6_blend.c",
        CLUT_DIR / "ap" / "ap_sd_ports.c",
        CLUT_DIR / "ap" / ("ap_library_worker.c" if library_only else "ap_ipc_worker.c"),
        CLUT_DIR / "ap" / "ap_color_hooks.c",
        CLUT_DIR / "ap" / "live_source.c",
        CLUT_DIR / "ap" / "ap_menu_tables.c",
        CLUT_DIR / "ap" / "ap_ui_dispatch.c",
        *( [CLUT_DIR / "ap" / "ap_og_menu.c"] if experimental_open_gate else [] ),
        CLUT_DIR / "ap" / "ap_control_hooks.S",
    ]
    if native_scalars and library_only: raise ValueError("select only one AP profile")
    if experimental_open_gate and (library_only or native_scalars):
        raise ValueError("experimental_open_gate requires full combined AP profile")
    out_elf = CLUT_DIR / "ap" / ("a9clut_library.elf" if library_only else
                                 "a9clut_scalars.elf" if native_scalars else
                                 "a9clut_ap_og.elf" if experimental_open_gate else "a9clut_ap.elf")
    script = CLUT_DIR / "ap" / "ap_layout.ld"
    if library_only or native_scalars:
        # EXTERN roots for the full transport must not introduce undefined symbols.
        text = script.read_text(encoding="utf-8")
        for name in ("ipc_ping", "ipc_upload", "ipc_off"):
            text = text.replace(f"    a9clut_ap_{name}\n", "")
        script = HERE / "build" / "ap-library" / "layout.ld"
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text(text, encoding="utf-8")
    elif experimental_open_gate:
        og_externs = (
            "EXTERN(\n"
            "    a9og_ap_init a9og_ap_quiesce a9og_ap_prepare_t2_records a9og_ap_get_state\n"
            "    a9og_ap_rpc_send_sync a9og_rec_options\n"
            "    a9og_hook_list a9og_hook_select_by_id a9og_hook_selected_option\n"
            "    a9og_hook_raw_only a9og_hook_cb88\n"
            "    a9og_orig_list a9og_orig_select_by_id a9og_orig_selected_option\n"
            "    a9og_orig_raw_only a9og_orig_cb88\n"
            ")\n"
        )
        script = HERE / "build" / "ap-og" / "layout.ld"
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text(og_externs + (CLUT_DIR / "ap" / "ap_layout.ld").read_text(encoding="utf-8"), encoding="utf-8")
    ld_args = [f"-Wl,-T,{script}"]
    if chain_ld is not None:
        ld_args.append(str(chain_ld))

    run_zig([
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-musl",
        "-std=c11", "-fPIC", "-fvisibility=hidden", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-ffunction-sections", "-fdata-sections",
        "-Wall", "-Wextra", "-Werror",
        f"-I{CLUT_DIR / 'common'}",
        f"-I{CLUT_DIR / 'ap'}",
        *([] if library_only or native_scalars else ["-DA9CLUT_PILOT_RECORD=1"]),
        *(["-DA9OG_MOVIE_FRAMEWORK=1"] if experimental_open_gate else []),
        *(["-DA9CLUT_LIBRARY_ONLY=1", "-Wl,--no-undefined"] if library_only else []),
        *(["-DA9CLUT_NATIVE_SCALARS=1", "-Wl,--no-undefined"] if native_scalars else []),
        *ld_args,
        "-Wl,-z,max-page-size=0x1000",
        "-Wl,--gc-sections", "-Wl,-Bsymbolic",
        "-shared", "-nostdlib",
        "-o", str(out_elf),
        *[str(s) for s in srcs],
    ], f"compile {out_elf.name}")
    return out_elf, read_elf_syms(out_elf)


def compile_a9csnd_cp() -> tuple[Path, dict[str, int]]:
    out_elf = CSND_DIR / "a9_cp_hooks.elf"
    run_zig([
        sys.executable, "-m", "ziglang", "cc",
        "-target", "thumb-freestanding-eabi",
        "-mcpu=cortex_r5", "-ffreestanding", "-nostdlib",
        f"-Wl,-T,{CSND_DIR / 'cp_layout.ld'}",
        "-o", str(out_elf),
        str(CSND_DIR / "src" / "a9_cp_shutter_hook.S"),
    ], "compile a9_cp_hooks.elf")
    return out_elf, read_elf_syms(out_elf, mask_thumb=True)


def _stamp_linked_cp(
    out_elf: Path,
    *,
    experimental_open_gate: bool = False,
    with_lens_unlock: bool = False,
) -> tuple[Path, dict[str, int]]:
    syms = read_elf_syms(out_elf, mask_thumb=True)
    template, _ = _render_cpapp_combined(
        out_elf, syms,
        experimental_open_gate=experimental_open_gate,
        with_lens_unlock=with_lens_unlock,
    )
    va = syms["a9clut_cp_build_id"]
    field = va - CP_LOAD_BASE
    if template[field:field+16] != bytes(16):
        raise ValueError("CP build-ID field was not empty after linking")
    build_id = hashlib.sha256(template).digest()[:16]
    # Only edit this invocation's freshly linked ELF. The packaged program
    # and the archived replay symbols must include exactly the same ID.
    with out_elf.open("r+b") as fp:
        elf = ELFFile(fp)
        (sym,) = elf.get_section_by_name(".symtab").get_symbol_by_name("a9clut_cp_build_id")
        section = elf.get_section(sym["st_shndx"])
        if (section.name != ".text" or sym["st_size"] != 16 or sym["st_value"] != va or
                not section["sh_addr"] <= va <= section["sh_addr"] + section["sh_size"] - 16):
            raise ValueError("expected a 16-byte ID field in linked CP code")
        (off,) = elf.address_offsets(va, 16)
        fp.seek(off)
        if fp.read(16) != bytes(16):
            raise ValueError("linked CP build ID is not blank")
        fp.seek(off)
        fp.write(build_id)
    return out_elf, syms


def compile_a9clut_cp(
    *,
    experimental_open_gate: bool = False,
    with_lens_unlock: bool = False,
) -> tuple[Path, dict[str, int]]:
    """Compile CP C sources & cp_gates.S as Thumb-2 and boot_wrapper.S as ARM32
    (exact parity with test_a9clut_cp_unicorn.py)."""
    obj_dir = CLUT_DIR / "cp" / (".obj-og" if experimental_open_gate else ".obj")
    obj_dir.mkdir(parents=True, exist_ok=True)
    objs: list[Path] = []
    c_srcs = [
        CLUT_DIR / "common" / "cache_core.c",
        CLUT_DIR / "common" / "p6_blend.c",
        CLUT_DIR / "cp" / "color_engine.c",
        CLUT_DIR / "cp" / "unified_color.c",
        CLUT_DIR / "cp" / "evf_gamma.c",
        CLUT_DIR / "cp" / "evf_runtime.c",
        CLUT_DIR / "cp" / "live_origin.c",
        CLUT_DIR / "cp" / "evf_grid.c",
        CLUT_DIR / "cp" / "evf_direct.c",
        CLUT_DIR / "cp" / "rpc_handler.c",
        CLUT_DIR / "cp" / "pilot_uipc_v4.c",
        CLUT_DIR / "cp" / "st_reference.c",
        *([CLUT_DIR / "cp" / "og_engine.c"] if experimental_open_gate else []),
    ]
    for src in c_srcs:
        obj = obj_dir / f"{src.stem}.o"
        run_zig([
            sys.executable, "-m", "ziglang", "cc",
            "-target", "thumb-freestanding-eabi",
            "-mcpu=cortex_r5", "-std=c11", "-O2",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-ffunction-sections", "-fdata-sections",
            "-Wall", "-Wextra", "-Werror",
            f"-I{CLUT_DIR / 'common'}",
            f"-I{CLUT_DIR / 'cp'}",
            f"-I{HERE / 'sdk'}",
            f"-I{HERE / 'native' / 'pilot'}",
            "-DA9CLUT_PILOT_RECORD=1",
            *(["-DA9OG_MOVIE_FRAMEWORK=1"] if experimental_open_gate else []),
            "-c", str(src), "-o", str(obj),
        ], f"compile {src.name}")
        objs.append(obj)

    asm_list = [
        (CLUT_DIR / "cp" / "boot_wrapper.S", "arm-freestanding-eabi"),
        (CLUT_DIR / "cp" / "cp_gates.S",     "thumb-freestanding-eabi"),
        (CLUT_DIR / "cp" / "evf_runtime.S",  "thumb-freestanding-eabi"),
        (CLUT_DIR / "cp" / "live_origin.S",  "thumb-freestanding-eabi"),
    ]
    if experimental_open_gate:
        asm_list.append((CLUT_DIR / "cp" / "og_gates.S", "thumb-freestanding-eabi"))
    for asm, target in asm_list:
        obj = obj_dir / f"{asm.stem}_asm.o"
        run_zig([
            sys.executable, "-m", "ziglang", "cc",
            "-target", target, "-mcpu=cortex_r5",
            "-c", str(asm), "-o", str(obj),
        ], f"assemble {asm.name}")
        objs.append(obj)

    out_elf = CLUT_DIR / "cp" / (
        "a9clut_cp_og_lens.elf" if (experimental_open_gate and with_lens_unlock) else
        "a9clut_cp_og.elf" if experimental_open_gate else
        "a9clut_cp_lens.elf" if with_lens_unlock else
        "a9clut_cp.elf"
    )
    run_zig([
        sys.executable, "-m", "ziglang", "cc",
        "-target", "arm-freestanding-eabi", "-mcpu=cortex_r5",
        "-nostdlib", "-Wl,--gc-sections",
        f"-Wl,-T,{CLUT_DIR / 'cp' / 'cp_layout.ld'}",
        "-o", str(out_elf),
        *[str(o) for o in objs],
    ], f"link {out_elf.name}")
    return _stamp_linked_cp(
        out_elf,
        experimental_open_gate=experimental_open_gate,
        with_lens_unlock=with_lens_unlock,
    )


def encode_arm64_b(src_va: int, dst_va: int, link: bool) -> bytes:
    delta = dst_va - src_va
    if delta % 4 != 0:
        raise ValueError(f"Unaligned A64 branch {hex(src_va)} -> {hex(dst_va)}")
    imm26 = delta >> 2
    if not (-(1 << 25) <= imm26 < (1 << 25)):
        raise ValueError(f"A64 branch out of range: {hex(src_va)} -> {hex(dst_va)}")
    op = 0x94000000 if link else 0x14000000
    return struct.pack("<I", op | (imm26 & 0x03FFFFFF))


def encode_arm32_bl(src_va: int, dst_va: int) -> bytes:
    delta = dst_va - (src_va + 8)
    if delta % 4 != 0 or not (-(1 << 25) <= delta < (1 << 25)):
        raise ValueError(f"ARM32 BL out of range: {hex(src_va)} -> {hex(dst_va)}")
    imm24 = (delta >> 2) & 0x00FFFFFF
    return struct.pack("<I", 0xEB000000 | imm24)


def encode_thumb_bw(src_va: int, dst_va: int, link: bool = False) -> bytes:
    delta = dst_va - (src_va + 4)
    if delta & 1 or not (-(1 << 24) <= delta < (1 << 24)):
        raise ValueError(f"Thumb B/BL.W out of range: {hex(src_va)} -> {hex(dst_va)}")
    s = 1 if delta < 0 else 0
    u = delta & 0x1FFFFFF
    i1 = (u >> 23) & 1
    i2 = (u >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (u >> 12) & 0x3FF
    imm11 = (u >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def encode_thumb_movw(rd: int, imm16: int) -> bytes:
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    hw1 = 0xF240 | (i << 10) | imm4
    hw2 = (imm3 << 12) | (rd << 8) | imm8
    return struct.pack("<HH", hw1, hw2)


def encode_thumb_movt(rd: int, imm16: int) -> bytes:
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    hw1 = 0xF2C0 | (i << 10) | imm4
    hw2 = (imm3 << 12) | (rd << 8) | imm8
    return struct.pack("<HH", hw1, hw2)


def va_to_file_off(va: int) -> int:
    if va < 0x04978D7D:
        return va
    if 0x04989158 <= va < 0x09573500:
        return va - PT1_DELTA
    raise ValueError(f"VA {hex(va)} outside stock PT_LOADs")


def extract_module_blobs(
    elf_path: Path, rx_va: int, rx_sz: int, rw_va: int, rw_sz: int,
    rw_custom_sec: str, rx_limit_va: int | None = None,
) -> tuple[bytearray, bytearray, dict[int, int], int, int]:
    rx_blob = bytearray(rx_sz)
    rw_blob = bytearray(rw_sz)
    rx_end_va = rx_va
    rw_end_va = rw_va
    relocs: dict[int, int] = {}

    with elf_path.open("rb") as fp:
        elf = ELFFile(fp)
        got = elf.get_section_by_name(".got")
        if got and got["sh_size"] > 0:
            raise RuntimeError(f"Non-empty .got ({got['sh_size']} B) in {elf_path.name}")

        for sec_name in (".text", ".rodata"):
            sec = elf.get_section_by_name(sec_name)
            if sec and sec["sh_size"] > 0:
                off = sec["sh_addr"] - rx_va
                if off < 0 or off + sec["sh_size"] > rx_sz:
                    raise RuntimeError(f"{elf_path.name} {sec_name} overflows RX segment")
                rx_blob[off:off + sec["sh_size"]] = sec.data()
                rx_end_va = max(rx_end_va, sec["sh_addr"] + sec["sh_size"])
        if rx_limit_va is not None and rx_end_va > rx_limit_va:
            raise RuntimeError(f"{elf_path.name} RX end {hex(rx_end_va)} exceeds {hex(rx_limit_va)}")

        for sec_name in (rw_custom_sec, ".data.rel.ro", ".got", ".data"):
            sec = elf.get_section_by_name(sec_name)
            if sec and sec["sh_size"] > 0:
                off = sec["sh_addr"] - rw_va
                if off < 0 or off + sec["sh_size"] > rw_sz:
                    raise RuntimeError(f"{elf_path.name} {sec_name} overflows RW segment")
                rw_blob[off:off + sec["sh_size"]] = sec.data()
                rw_end_va = max(rw_end_va, sec["sh_addr"] + sec["sh_size"])
        bss = elf.get_section_by_name(".bss")
        if bss and bss["sh_size"] > 0:
            if bss["sh_addr"] + bss["sh_size"] > rw_va + rw_sz:
                raise RuntimeError(f"{elf_path.name} .bss overflows RW segment")
            rw_end_va = max(rw_end_va, bss["sh_addr"] + bss["sh_size"])

        rela = elf.get_section_by_name(".rela.dyn")
        if rela is not None:
            for r in rela.iter_relocations():
                if r["r_info_type"] != R_AARCH64_RELATIVE:
                    raise RuntimeError(f"Unexpected reloc type {r['r_info_type']} in {elf_path.name}")
                if r["r_offset"] < rw_va:
                    raise RuntimeError(f"Unexpected RX reloc at {hex(r['r_offset'])} in {elf_path.name}")
                relocs[r["r_offset"]] = r["r_addend"]

    return rx_blob, rw_blob, relocs, rx_end_va - rx_va, rw_end_va - rw_va


def patch_appfw_combined(
    csnd_elf: Path, csnd_syms: dict[str, int],
    clut_elf: Path, clut_syms: dict[str, int],
    out_so: Path, *, library_only: bool = False, native_scalars: bool = False,
    experimental_open_gate: bool = False,
) -> dict:
    stock = STOCK_APPFW.read_bytes()
    sha_in = hashlib.sha256(stock).hexdigest()
    if sha_in != STOCK_APPFW_SHA:
        raise RuntimeError(f"Unexpected stock appFw.so sha256: {sha_in}")

    csnd_rx, csnd_rw, csnd_relocs, csnd_rx_used, csnd_rw_used = extract_module_blobs(
        csnd_elf, CSND_RX_VA, CSND_RX_SZ, CSND_RW_VA, CSND_RW_SZ,
        ".csnd_rw", rx_limit_va=RELOCATED_JMPREL_VA,
    )
    clut_rx, clut_rw, clut_relocs, clut_rx_used, clut_rw_used = extract_module_blobs(
        clut_elf, CLUT_RX_VA, CLUT_RX_SZ, CLUT_RW_VA, CLUT_RW_SZ,
        ".clut_rw",
    )

    new_relocs: dict[int, int] = {}
    new_relocs.update(csnd_relocs)
    for k, v in clut_relocs.items():
        if k in new_relocs:
            raise RuntimeError(f"Reloc collision at {hex(k)}")
        new_relocs[k] = v

    # Place relocated .rela.plt into csnd_rx @ 0x09590000
    jmprel_bytes = stock[STOCK_JMPREL_OFF:STOCK_JMPREL_OFF + STOCK_JMPREL_SZ]
    jmprel_off = RELOCATED_JMPREL_VA - CSND_RX_VA
    csnd_rx[jmprel_off:jmprel_off + STOCK_JMPREL_SZ] = jmprel_bytes

    # Extend file buffer to CLUT_RW_OFF + CLUT_RW_SZ (0x05D30000)
    out = bytearray(CLUT_RW_OFF + CLUT_RW_SZ)
    out[:len(stock)] = stock
    out[STOCK_JMPREL_OFF:STOCK_JMPREL_OFF + STOCK_JMPREL_SZ] = b"\x00" * STOCK_JMPREL_SZ

    # 1. Patch Screen[7] (Shutter/Silent): count 10 -> 12, rows 10..11 (a9csnd)
    s7_off = va_to_file_off(SCREEN7_VA)
    assert struct.unpack_from("<I", out, s7_off + 8)[0] == 10
    struct.pack_into("<I", out, s7_off + 8, 12)
    csnd_leaf_va = csnd_syms["a9_csnd_select_leaf"]
    csnd_sub_va = csnd_syms["a9_csnd_manage_subpage"]
    struct.pack_into("<QQQ", out, s7_off + 0x100, 0x59E, csnd_leaf_va, 0)
    struct.pack_into("<QQQ", out, s7_off + 0x118, 0x59F, 0, csnd_sub_va)
    new_relocs[SCREEN7_VA + 0x108] = csnd_leaf_va
    new_relocs[SCREEN7_VA + 0x128] = csnd_sub_va

    # 2. Patch Color/Tone screen (0x049B4EE0): count 7 -> 8, row 7 = 0x5A3 (a9clut)
    col_off = va_to_file_off(COLOR_SCR_VA)
    assert struct.unpack_from("<I", out, col_off + 8)[0] == 7
    assert struct.unpack_from("<QQQ", out, col_off + 0xB8) == (0, 0, 0)
    struct.pack_into("<I", out, col_off + 8, 8)
    clut_sub_va = clut_syms["a9clut_manage_subpage"]
    struct.pack_into("<QQQ", out, col_off + 0xB8, 0x5A3, 0, clut_sub_va)
    new_relocs[COLOR_SCR_VA + 0xC8] = clut_sub_va

    # 3. Widen profile_update max menu ID check: cmp w1, #0x2EA -> #0x5A6 (Screen 0x1B untouched!)
    assert struct.unpack_from("<I", out, 0x1C9C864)[0] == 0x710BA83F
    struct.pack_into("<I", out, 0x1C9C864, 0x7116983F)

    # 4. Patch .text bl/b hooks (chained a9clut -> a9csnd -> stock where shared)
    text_hooks = [
        # Startup std::map T1..T7 insertion calls (all 7 chained a9clut -> a9csnd -> stock!)
        (0x17D36A0, clut_syms["a9clut_tramp_t1_insert"], True),
        (0x17D36F0, clut_syms["a9clut_tramp_t2_insert"], True),
        (0x17D3734, clut_syms["a9clut_tramp_t3_insert"], True),
        (0x17D3774, clut_syms["a9clut_tramp_t4_insert"], True),
        (0x17D37B8, clut_syms["a9clut_tramp_t5_insert"], True),
        (0x17D37FC, clut_syms["a9clut_tramp_t6_insert"], True),
        (0x17D3840, clut_syms["a9clut_tramp_t7_insert"], True),
        # Menu route (chained a9clut -> a9csnd -> stock)
        (0x223EB14, clut_syms["a9clut_hook_menu_route"], True),
        # a9csnd scr7001_1005 cursor-hover preview (untouched)
        (0x22413FC, csnd_syms["a9_tramp_1005_cursor"],   True),
        (0x224142C, csnd_syms["a9_tramp_1005_cursor"],   True),
        # PCM process_event callers -> clean power-off / standby quiesce
        (0x1903C84, clut_syms["a9clut_tramp_pcm_event"], True),
        (0x1F60FBC, clut_syms["a9clut_tramp_pcm_event"], True),
        (0x1F61A4C, clut_syms["a9clut_tramp_pcm_event"], True),
        (0x1F61B94, clut_syms["a9clut_tramp_pcm_event"], True),
        # Shared scr7246 presenter updates (chained a9clut -> a9csnd -> stock)
        (0x1EEE0E0, clut_syms["a9clut_hook_slot_list_pres_update"], True),
        (0x1EEE960, clut_syms["a9clut_hook_file_pres_update"],      True),
        (0x1F255E4, csnd_syms["a9_hook_slot_action_pres_update"],   True),
        (0x1E18F94, clut_syms["a9clut_hook_confirm_pres_update"],   True),
        (0x1EEEB38, clut_syms["a9clut_hook_confirm_pres_update"],   True),
        (0x1EEEDA0, clut_syms["a9clut_hook_confirm_pres_update"],   True),
        (0x1E18C74, clut_syms["a9clut_hook_delall_pres_update"],    True),
        (0x1EF0250, clut_syms["a9clut_hook_delall_pres_update"],    True),
        (0x1E0182C, csnd_syms["a9_hook_file_pres_snapshot"],        False),
        # Creative Look 0xC6 (scr7036_0029 list) & 0xC7 (scr7036_0030 detail) presenter updates
        (0x1EC4598, clut_syms["a9clut_tramp_c6_pres"],              True),
        (0x1EC4F34, clut_syms["a9clut_tramp_c7_pres"],              True),
    ]
    if library_only:
        # Preserve the stock color, capture, PCM and Creative Look paths.
        omit = {0x1903C84, 0x1F60FBC, 0x1F61A4C,
                0x1F61B94, 0x1EC4598, 0x1EC4F34}
        text_hooks = [h for h in text_hooks if h[0] not in omit]
    if not library_only:
        # Scope the ruler decoration to registered C7 gauge instances. Other
        # screens take the native image renderer unchanged; both destructor
        # vtable entries release the optional string children before stock.
        if stock[0x1944fa4:0x1944fa8] != bytes.fromhex('7a1e0094'):
            raise ValueError('unexpected gauge ruler render call')
        text_hooks.append((0x1944fa4,clut_syms['a9clut_strength_ruler_render'],True))
        for site,expected in ((0x509a9f8,0x1944ea0),(0x509aa00,0x1944ef8)):
            if struct.unpack_from('<Q',stock,va_to_file_off(site))[0]!=expected:
                raise ValueError('unexpected gauge destructor')
            target=clut_syms['a9clut_strength_gauge_destroy']
            struct.pack_into('<Q',out,va_to_file_off(site),target)
            new_relocs[site]=target
        for site,expected in ((0x226d0e4,'dabce897'),(0x226d2e0,'5bbce897'),(0x226d4d4,'debbe897')):
            if stock[site:site+4]!=bytes.fromhex(expected):raise ValueError('unexpected C7 option lookup')
            text_hooks.append((site,clut_syms['a9clut_c7_option_raw'],True))
        # Only ordinary still-mode entry registers its private source object.
        if stock[0x31C9590:0x31C9594] != bytes.fromhex("07 f9 03 94"):
            raise ValueError("unexpected factory still-mode settings call")
        text_hooks.append((0x31C9590, clut_syms["a9clut_enter_still_settings"], True))
        if not native_scalars:
            for site, expected, hook in (
                (0x2FB97B4,"42 5d f6 97","a9clut_live_constructor"),
                (0x2FB9B04,"b0 b0 e2 97","a9clut_live_sample"),
                (0x325451C,"14 d5 01 94","a9clut_live_dispatch"),
                (0x33322BC,"85 cd ff 97","a9clut_live_style_wire"),
                (0x32544E0,"fd 7b ba a9","a9clut_live_nine_dispatch"),
                *((0x3254568+0x1c*i, b, f"a9clut_live_scalar_{i}") for i,b in enumerate((
                    "11 d5 01 94","1a d5 01 94","23 d5 01 94","2c d5 01 94",
                    "35 d5 01 94","3e d5 01 94","47 d5 01 94","50 d5 01 94"))),
            ):
                if stock[site:site+4]!=bytes.fromhex(expected):
                    raise ValueError(f"unexpected live style call at {site:#x}")
                text_hooks.append((site,clut_syms[hook],site!=0x32544E0))
            if stock[0x3320E58:0x3320E5C] != bytes.fromhex("ea 6d 92 97"):
                raise ValueError("unexpected ordinary imaging receive call")
            text_hooks.append((0x3320E58,clut_syms["a9clut_recv_imaging"],True))
            if stock[0x33276D8:0x33276DC]!=bytes.fromhex("7e f8 ff 97"):
                raise ValueError("unexpected ILCE-9M3 4.00 settings batch sender")
            text_hooks.append((0x33276D8,clut_syms["a9clut_still_batch_send"],True))
    if experimental_open_gate:
        # Movie Settings -> Record Setting (Screen 0x00, Key 0x23, leaves 0x2D..0x3C)
        # 9 entry-prologue hooks (every site displaces one `stp x29, x30, [sp, #-N]!`).
        # Includes commit_by_id (0x01C9C578), opt2raw (0x01C9C3B0), and XAVC S-I 4K
        # un-gray hooks is_leaf_prohibited (0x01C92504) & is_opt_prohibited (0x01C925B8).
        for site, expected, sym in (
            (0x01C9274C, "fd7bbba9", "a9og_hook_list"),
            (0x01C9C47C, "fd7bbca9", "a9og_hook_select_by_id"),
            (0x01C9C578, "fd7bbca9", "a9og_hook_commit_by_id"),
            (0x01C9C3B0, "fd7bbca9", "a9og_hook_opt2raw"),
            (0x01C895C4, "fd7bbca9", "a9og_hook_selected_option"),
            (0x01C928AC, "fd7bbda9", "a9og_hook_raw_only"),
            (0x01D4F634, "fd7bbda9", "a9og_hook_cb88"),
            (0x01C92504, "fd7bbea9", "a9og_hook_is_leaf_prohibited"),
            (0x01C925B8, "fd7bbea9", "a9og_hook_is_opt_prohibited"),
        ):
            if stock[site:site + 4] != bytes.fromhex(expected):
                raise ValueError(f"unexpected stock OG UI prologue at {site:#x}")
            text_hooks.append((site, clut_syms[sym], False))
    for site, target, is_bl in text_hooks:
        out[site:site + 4] = encode_arm64_b(site, target, is_bl)

    # 5. Update existing R_AARCH64_RELATIVE entries in .rela.dyn (and file words)
    rela_updates: dict[int, int] = {
        # a9csnd scr7001_1005 touch / cancel / exit
        0x5197250: csnd_syms["a9_tramp_1005_touch"],
        0x5197380: csnd_syms["a9_tramp_1005_cancel"],
        0x5197390: csnd_syms["a9_tramp_1005_exit"],
        # Power-on, power-off & cold-boot snd_init_worker
        0x5494AA8: clut_syms["a9clut_tramp_snd_init"],
        0x5459268: clut_syms["a9clut_tramp_power_on"],
        0x5459150: clut_syms["a9clut_tramp_power_off"],
        0x545CAE8: csnd_syms["a9_hook_sequence_set_audio_signals"],
        # Creative Look 0xC6 (scr7036_0029 list + 0x020F0001 touch) & 0xC7 (scr7036_0030 8+1 detail) vtable[2]
        0x5435C60: clut_syms["a9clut_tramp_c6_dispatch"],
        0x5435CC8: clut_syms["a9clut_tramp_c7_dispatch"],
        0x5440878: clut_syms["a9clut_hook_import_wait_dispatch"],
        0x5440A18: clut_syms["a9clut_hook_delete_wait_dispatch"],
        # scr7246 controller factories & dtors (a9csnd lifecycle; safely no-ops when a9clut owns flow)
        0x49C88B8: csnd_syms["a9_tramp_card_ctor"],
        0x49C8978: csnd_syms["a9_tramp_action_ctor"],
        0x49C8E58: csnd_syms["a9_tramp_file_ctor"],
        0x49C8F18: csnd_syms["a9_tramp_list_ctor"],
        0x49C91B8: csnd_syms["a9_tramp_confirm_ctor"],
        0x49C9338: csnd_syms["a9_tramp_delall_ctor"],
        0x49D07D8: csnd_syms["a9_tramp_wait_ctor"],
        0x49D0898: csnd_syms["a9_tramp_dwait_ctor"],
        0x5440730: csnd_syms["a9_tramp_card_dtor"],
        0x5440738: csnd_syms["a9_tramp_card_dtor_del"],
        0x5440798: csnd_syms["a9_tramp_file_dtor"],
        0x54407A0: csnd_syms["a9_tramp_file_dtor_del"],
        0x5440800: csnd_syms["a9_tramp_confirm_dtor"],
        0x5440808: csnd_syms["a9_tramp_confirm_dtor_del"],
        0x5440868: csnd_syms["a9_tramp_wait_dtor"],
        0x5440870: csnd_syms["a9_tramp_wait_dtor_del"],
        0x5440938: csnd_syms["a9_tramp_list_dtor"],
        0x5440940: csnd_syms["a9_tramp_list_dtor_del"],
        0x54409A0: csnd_syms["a9_tramp_delall_dtor"],
        0x54409A8: csnd_syms["a9_tramp_delall_dtor_del"],
        0x5440A08: csnd_syms["a9_tramp_dwait_dtor"],
        0x5440A10: csnd_syms["a9_tramp_dwait_dtor_del"],
        0x5440A70: csnd_syms["a9_tramp_action_dtor"],
        0x5440A78: csnd_syms["a9_tramp_action_dtor_del"],
        # Chained scr7246 controller handlers (a9clut -> a9csnd -> stock)
        0x5273010: clut_syms["a9clut_hook_card_confirm"],
        0x5273020: clut_syms["a9clut_hook_card_cancel"],
        0x5273490: clut_syms["a9clut_hook_file_confirm"],
        0x52734A0: clut_syms["a9clut_hook_file_cancel"],
        0x52734D0: csnd_syms["a9_aux_file_aux1"],
        0x52734E0: clut_syms["a9clut_hook_file_exit"],
        0x52734F0: csnd_syms["a9_hook_file_home"],
        0x5273500: csnd_syms["a9_hook_file_close_all"],
        0x5273510: csnd_syms["a9_aux_file_aux2"],
        0x5273520: csnd_syms["a9_aux_file_aux3"],
        0x52738B0: clut_syms["a9clut_hook_confirm_ok"],
        0x52738C0: clut_syms["a9clut_hook_confirm_cancel"],
        0x52738D0: csnd_syms["a9_aux_conf_aux0"],
        0x5273910: csnd_syms["a9_aux_conf_aux1"],
        0x5273920: csnd_syms["a9_aux_conf_aux2"],
        0x5190410: clut_syms["a9clut_hook_wait_tick"],
        0x5190420: csnd_syms["a9_aux_wait_aux0"],
        0x5190460: csnd_syms["a9_aux_wait_aux1"],
        0x5190470: csnd_syms["a9_aux_wait_aux2"],
        0x5190480: csnd_syms["a9_aux_wait_aux3"],
        0x5190490: csnd_syms["a9_aux_wait_aux4"],
        0x51904A0: csnd_syms["a9_aux_wait_aux5"],
        0x51904B0: csnd_syms["a9_aux_wait_aux6"],
        0x5273CE0: clut_syms["a9clut_hook_slot_list_up"],
        0x5273D00: clut_syms["a9clut_hook_slot_list_down"],
        0x5273D20: clut_syms["a9clut_hook_slot_list_confirm"],
        0x5273D30: clut_syms["a9clut_hook_slot_list_cancel"],
        0x5273D40: clut_syms["a9clut_hook_slot_list_touch0"],
        0x5273D50: clut_syms["a9clut_hook_slot_list_touch1"],
        0x5273D80: csnd_syms["a9_aux_list_aux0"],
        0x5273D90: csnd_syms["a9_aux_list_aux1"],
        0x5283990: clut_syms["a9clut_hook_delall_ok"],
        0x51906B0: clut_syms["a9clut_hook_delall_wait_tick"],
        0x51906E0: clut_syms["a9clut_hook_delall_wait_tick"],
        0x5274180: clut_syms["a9clut_hook_slot_action_confirm"],
        0x52741A0: clut_syms["a9clut_hook_slot_action_confirm"],
        0x5274190: clut_syms["a9clut_hook_slot_action_cancel"],
        0x52741D0: csnd_syms["a9_aux_act_aux0"],
        0x52741E0: csnd_syms["a9_aux_act_aux1"],
    }

    if library_only or native_scalars:
        rela_updates[0x5494AA8] = csnd_syms["a9_hook_snd_init_worker"]
        rela_updates[0x5459268] = csnd_syms["a9_hook_sequence_power_on"]
        del rela_updates[0x5459150]
    if library_only:
        del rela_updates[0x5435C60], rela_updates[0x5435CC8]
    updated_seen = set()
    wait_original = {0x5440878: 0x01A7587C, 0x5440A18: 0x01A7653C}
    rel_count = STOCK_RELA_SZ // 24
    rel_tail_off = STOCK_RELA_OFF + STOCK_RELACOUNT * 24
    rel_end_off = STOCK_RELA_OFF + STOCK_RELA_SZ
    for idx in range(rel_count):
        pos = STOCK_RELA_OFF + idx * 24
        r_off, r_info, _r_add = struct.unpack_from("<QQq", out, pos)
        if r_off in rela_updates:
            if r_off in wait_original:
                word, = struct.unpack_from("<Q", out, va_to_file_off(r_off))
                if (r_info != R_AARCH64_RELATIVE or word != wait_original[r_off]
                        or _r_add != word or r_off in updated_seen):
                    raise RuntimeError(f"Unexpected factory wait dispatcher at {r_off:#x}")
            if (r_info & 0xFFFFFFFF) != R_AARCH64_RELATIVE:
                raise RuntimeError(f"RELA slot {hex(r_off)} is not R_AARCH64_RELATIVE")
            new_val = rela_updates[r_off]
            struct.pack_into("<q", out, pos + 16, new_val)
            struct.pack_into("<Q", out, va_to_file_off(r_off), new_val)
            updated_seen.add(r_off)
    missing = set(rela_updates) - updated_seen
    if missing:
        raise RuntimeError(f"Missing RELA slots: {[hex(x) for x in sorted(missing)]}")

    # Append new R_AARCH64_RELATIVE entries into reclaimed old .rela.plt gap
    new_items = sorted(new_relocs.items())
    k_new = len(new_items)
    if k_new * 24 > STOCK_JMPREL_SZ:
        raise RuntimeError(f"Need {k_new * 24} B in .rela.dyn, only {STOCK_JMPREL_SZ} B available")

    tail_bytes = bytes(out[rel_tail_off:rel_end_off])
    for i, (r_off, r_add) in enumerate(new_items):
        struct.pack_into("<QQq", out, rel_tail_off + i * 24, r_off, R_AARCH64_RELATIVE, r_add)
    new_tail_off = rel_tail_off + k_new * 24
    out[new_tail_off:new_tail_off + len(tail_bytes)] = tail_bytes

    new_relasz = STOCK_RELA_SZ + k_new * 24
    new_relacount = STOCK_RELACOUNT + k_new

    # Write all 4 extension segments (a9csnd RX/RW + a9clut RX/RW)
    out[CSND_RX_OFF:CSND_RX_OFF + CSND_RX_SZ] = csnd_rx
    out[CSND_RW_OFF:CSND_RW_OFF + CSND_RW_SZ] = csnd_rw
    out[CLUT_RX_OFF:CLUT_RX_OFF + CLUT_RX_SZ] = clut_rx
    out[CLUT_RW_OFF:CLUT_RW_OFF + CLUT_RW_SZ] = clut_rw

    # Update .dynamic tags
    for pos in range(STOCK_DYNAMIC_OFF, STOCK_DYNAMIC_OFF + STOCK_DYNAMIC_SZ, 16):
        d_tag, _d_val = struct.unpack_from("<qQ", out, pos)
        if d_tag == 0:
            break
        if d_tag == DT_RELASZ:
            struct.pack_into("<Q", out, pos + 8, new_relasz)
        elif d_tag == DT_JMPREL:
            struct.pack_into("<Q", out, pos + 8, RELOCATED_JMPREL_VA)
        elif d_tag == DT_RELACOUNT:
            struct.pack_into("<Q", out, pos + 8, new_relacount)

    # Update .rela.dyn and .rela.plt section headers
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

    # Relocate & extend PHDR table (6 stock + 2 a9csnd + 2 a9clut = 10 PHDRs)
    orig_phoff = struct.unpack_from("<Q", stock, 32)[0]
    orig_phnum = struct.unpack_from("<H", stock, 56)[0]
    assert orig_phoff == 0x40 and orig_phnum == 6
    phdrs = bytearray(stock[orig_phoff:orig_phoff + orig_phnum * 56])
    for flags, foff, vaddr, sz in [
        (PF_R | PF_X, CSND_RX_OFF, CSND_RX_VA, CSND_RX_SZ),
        (PF_R | PF_W, CSND_RW_OFF, CSND_RW_VA, CSND_RW_SZ),
        (PF_R | PF_X, CLUT_RX_OFF, CLUT_RX_VA, CLUT_RX_SZ),
        (PF_R | PF_W, CLUT_RW_OFF, CLUT_RW_VA, CLUT_RW_SZ),
    ]:
        phdrs += struct.pack("<IIQQQQQQ", PT_LOAD, flags, foff, vaddr, vaddr, sz, sz, 0x10000)
    out[RELOCATED_PHDR_OFF:RELOCATED_PHDR_OFF + len(phdrs)] = phdrs
    struct.pack_into("<Q", out, 32, RELOCATED_PHDR_OFF)
    struct.pack_into("<H", out, 56, orig_phnum + 4)

    out_so.parent.mkdir(parents=True, exist_ok=True)
    out_so.write_bytes(out)
    return {
        "sha256_in": sha_in,
        "sha256_out": hashlib.sha256(out).hexdigest(),
        "bytes_out": len(out),
        "phnum": orig_phnum + 4,
        "csnd_rx_used": csnd_rx_used,
        "csnd_rw_used": csnd_rw_used,
        "clut_rx_used": clut_rx_used,
        "clut_rw_used": clut_rw_used,
        "new_relocs": k_new,
        "new_relocs_capacity": STOCK_JMPREL_SZ // 24,
        "updated_relocs": len(updated_seen),
        "text_hooks": len(text_hooks),
        "symbols": {
            "csnd_manage_subpage": hex(csnd_sub_va),
            "clut_manage_subpage": hex(clut_sub_va),
            "clut_menu_route":     hex(clut_syms["a9clut_hook_menu_route"]),
            "clut_c6_dispatch":    hex(clut_syms["a9clut_tramp_c6_dispatch"]),
            "clut_c7_dispatch":    hex(clut_syms["a9clut_tramp_c7_dispatch"]),
            "clut_c6_pres":        hex(clut_syms["a9clut_tramp_c6_pres"]),
            "clut_c7_pres":        hex(clut_syms["a9clut_tramp_c7_pres"]),
            **({} if library_only else {"clut_enter_still": hex(clut_syms["a9clut_enter_still_settings"])}),
            **({} if library_only or native_scalars else
               {"clut_still_send": hex(clut_syms["a9clut_still_batch_send"])}),
            "clut_power_on":       hex(clut_syms["a9clut_tramp_power_on"]),
            **({} if library_only or native_scalars else
               {"clut_power_off": hex(clut_syms["a9clut_tramp_power_off"])}),
            "clut_snd_init":       hex(clut_syms["a9clut_tramp_snd_init"]),
            **({"og_hook_list":            hex(clut_syms["a9og_hook_list"]),
                "og_hook_select_by_id":    hex(clut_syms["a9og_hook_select_by_id"]),
                "og_hook_commit_by_id":    hex(clut_syms["a9og_hook_commit_by_id"]),
                "og_hook_opt2raw":         hex(clut_syms["a9og_hook_opt2raw"]),
                "og_hook_selected_option": hex(clut_syms["a9og_hook_selected_option"]),
                "og_hook_raw_only":        hex(clut_syms["a9og_hook_raw_only"]),
                "og_hook_cb88":            hex(clut_syms["a9og_hook_cb88"]),
                "og_hook_leaf_prohib":     hex(clut_syms["a9og_hook_is_leaf_prohibited"]),
                "og_hook_opt_prohib":      hex(clut_syms["a9og_hook_is_opt_prohibited"]),
                "og_rec_options":          hex(clut_syms["a9og_rec_options"])}
               if experimental_open_gate else {}),
        },
    }


def _apply_c30_lens_unlock(out: bytearray, stock_cp: bytes) -> dict:
    """Stamp silicon-verified C30 Lens Unlock (Route 2..M4-34-FB2+C30) cleanly into
    LENS_RX [0x00119000, 0x0011A000) and its 14 pure-stock CP .text hook sites.
    Verifies ZERO collision against a9clut and Open Gate on every single byte!"""
    tools_dir = str(HERE / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import build_lens_afc_route2 as r2
    import build_lens_afc_route2_c30 as c30

    base_90632c7 = r2.BASE_FILE.read_bytes()
    c30_img = c30.assemble_c30(base_90632c7)[0]

    # Collect exact contiguous changed spans of C30 relative to 90632c7 base
    spans: list[tuple[int, int]] = []
    i, n = 0, len(c30_img)
    while i < n:
        if c30_img[i] != base_90632c7[i]:
            j = i + 1
            while j < n and c30_img[j] != base_90632c7[j]:
                j += 1
            spans.append((i, j))
            i = j
        else:
            i += 1

    total_bytes = 0
    lens_rx_bytes = 0
    text_hooks = []
    for off, end in spans:
        va = CP_LOAD_BASE + off
        sz = end - off
        # Strict orthogonality check: every C30 target byte MUST still match stock!
        if out[off:end] != stock_cp[off:end]:
            raise RuntimeError(
                f"C30 Lens Unlock collision at VA {va:#x}..{va+sz:#x} ({sz} B)"
            )
        out[off:end] = c30_img[off:end]
        total_bytes += sz
        if CP_LENS_RX_VA <= va and va + sz <= CP_LENS_RX_VA + CP_LENS_RX_SZ:
            lens_rx_bytes += sz
        else:
            text_hooks.append(hex(va))

    # Verify every C30 byte outside LENS_RX falls strictly inside its 14 verified .text hook windows
    c30_text_windows = (
        (0x0040D118, 0x0040D11C), (0x0040D130, 0x0040D134), (0x00435E78, 0x00435E7C),
        (0x004FAA5A, 0x004FAA5E), (0x00A27BC2, 0x00A27BC6), (0x00A8E2BA, 0x00A8E2BE),
        (0x00A92512, 0x00A92516), (0x00AA4058, 0x00AA405C), (0x00ACF974, 0x00ACF97E),
        (0x00AF65F4, 0x00AF65F8), (0x00AF714E, 0x00AF7152), (0x00B198A6, 0x00B198AA),
        (0x00B2FCBE, 0x00B2FCC2), (0x00BB1FB8, 0x00BB1FBC),
    )
    for off, end in spans:
        va = CP_LOAD_BASE + off
        sz = end - off
        if not (CP_LENS_RX_VA <= va and va + sz <= CP_LENS_RX_VA + CP_LENS_RX_SZ):
            if not any(lo <= va and va + sz <= hi for lo, hi in c30_text_windows):
                raise RuntimeError(f"Unexpected C30 byte outside verified hook windows: {va:#x}..{va+sz:#x}")
    if total_bytes != 3139:
        raise RuntimeError(f"Unexpected C30 overlay footprint: bytes={total_bytes}")
    return {
        "profile": "route2-l1-e1-c5r-p1-m41d-m434-fb2-c30",
        "source_c30_sha256": c30.C30_SHA,
        "total_bytes": total_bytes,
        "lens_rx_bytes": lens_rx_bytes,
        "text_hook_count": len(c30_text_windows),
        "text_hooks": [hex(lo) for lo, _ in c30_text_windows],
    }


def _swap16_ospi(data: bytes) -> bytes:
    if len(data) % 2 != 0:
        raise ValueError("OSPI image length must be even")
    raw = bytearray(len(data))
    raw[::2], raw[1::2] = data[1::2], data[::2]
    return bytes(raw)


def _render_cpapp_combined(
    clut_cp_elf: Path, clut_cp_syms: dict[str, int],
    base_cp_bytes: bytes | None = None,
    *,
    experimental_open_gate: bool = False,
    with_lens_unlock: bool = False,
) -> tuple[bytearray, dict]:
    """Patch cpapp-b.bin with a9clut + optional dual-pipeline Open Gate + optional C30 Lens Unlock.
    (a9csnd is AP-only since commit 44aa7a0; deprecated CP shutter hooks excluded.)"""
    stock_cp = base_cp_bytes if base_cp_bytes is not None else STOCK_CPAPP.read_bytes()
    out = bytearray(stock_cp)
    nop_w = struct.pack("<HH", 0xF3AF, 0x8000)

    # --- A. Inject a9clut CP SLACK (0x00108F20), CLUT_RX_LO (0x00112000..0x00119000),
    #        and optional OG_CTL_RX (0x00126F00..0x00128000); keep LENS_RX & CLUT_RX_HI zero ---
    slack_bytes_written = 0
    rx_bytes_written = 0
    og_ctl_bytes_written = 0
    rw_bytes_used = 0
    with clut_cp_elf.open("rb") as fp:
        elf = ELFFile(fp)
        for sec in elf.iter_sections():
            sh_addr = sec["sh_addr"]
            sh_size = sec["sh_size"]
            if sh_size == 0:
                continue
            if sec["sh_type"] == "SHT_NOBITS":
                if CP_CLUT_RW_VA <= sh_addr and sh_addr + sh_size <= CP_CLUT_RW_VA + CP_CLUT_RW_SZ:
                    rw_bytes_used = max(rw_bytes_used, (sh_addr + sh_size) - CP_CLUT_RW_VA)
                continue
            if not (sec["sh_flags"] & 0x2):  # SHF_ALLOC
                continue
            data = sec.data()
            if CP_CLUT_SLACK_VA <= sh_addr and sh_addr + sh_size <= CP_CLUT_SLACK_VA + CP_CLUT_SLACK_SZ:
                off = sh_addr - CP_LOAD_BASE
                assert out[off:off + sh_size] == b"\x00" * sh_size, f"SLACK not zero at {hex(sh_addr)}"
                out[off:off + sh_size] = data
                slack_bytes_written += sh_size
            elif CP_CLUT_RX_VA <= sh_addr and sh_addr + sh_size <= CP_CLUT_RX_LO_END:
                off = sh_addr - CP_LOAD_BASE
                assert out[off:off + sh_size] == b"\x00" * sh_size, f"CLUT_RX_LO not zero at {hex(sh_addr)}"
                out[off:off + sh_size] = data
                rx_bytes_written += sh_size
            elif CP_OG_CTL_RX_VA <= sh_addr and sh_addr + sh_size <= CP_OG_CTL_RX_VA + CP_OG_CTL_RX_SZ:
                off = sh_addr - CP_LOAD_BASE
                assert out[off:off + sh_size] == b"\x00" * sh_size, f"OG_CTL_RX not zero at {hex(sh_addr)}"
                out[off:off + sh_size] = data
                og_ctl_bytes_written += sh_size
            else:
                raise RuntimeError(f"Unexpected alloc section {sec.name} @ {hex(sh_addr)}..{hex(sh_addr+sh_size)} in {clut_cp_elf.name}")

    # Verify CLUT_RW & LENS_RX regions are completely zero before applying overlays
    rw_off = CP_CLUT_RW_VA - CP_LOAD_BASE
    assert out[rw_off:rw_off + CP_CLUT_RW_SZ] == b"\x00" * CP_CLUT_RW_SZ
    lens_off = CP_LENS_RX_VA - CP_LOAD_BASE
    assert out[lens_off:lens_off + CP_LENS_RX_SZ] == b"\x00" * CP_LENS_RX_SZ, "LENS_RX [0x119000..0x11A000) polluted!"

    # --- B. Patch ARM pre-MMU map hook @ 0x001086D0 & post-MMU init hook @ 0x00108758 ---
    pre_off = 0x001086D0 - CP_LOAD_BASE
    assert out[pre_off:pre_off + 4] == bytes.fromhex("240000eb"), f"Unexpected bytes at 0x1086D0: {out[pre_off:pre_off+4].hex()}"
    out[pre_off:pre_off + 4] = encode_arm32_bl(0x001086D0, clut_cp_syms["a9clut_pre_mmu_map"])

    post_off = 0x00108758 - CP_LOAD_BASE
    assert out[post_off:post_off + 8] == bytes.fromhex("000094e530ff2fe1")
    out[post_off:post_off + 4] = encode_arm32_bl(0x00108758, clut_cp_syms["a9clut_post_mmu_init"])

    # --- B2. SOLID RTOS MMU retention fix (sub_670A08 + memory map table [3] BOOT) ---
    # Stock sub_670A08 unmaps [0, 0x00128000) and loc_6679D8 remaps BOOT
    # [0x00108000, 0x00128000) with flags=12 (RW, XN=1), causing instant Prefetch Abort
    # when any hook enters CLUT_RX (0x00112000..0x00127FFF)! Shrink both to 0x0010A000.
    unmap_lo_off = 0x00670AAC - CP_LOAD_BASE
    unmap_hi_off = 0x00670AC0 - CP_LOAD_BASE
    boot_sz_off  = 0x0115114C - CP_LOAD_BASE
    assert out[unmap_lo_off:unmap_lo_off + 4] == bytes.fromhex("002008e3"), "Unexpected sub_670A08 MOVW R2"
    assert out[unmap_hi_off:unmap_hi_off + 4] == bytes.fromhex("122040e3"), "Unexpected sub_670A08 MOVT R2"
    assert out[boot_sz_off:boot_sz_off + 4]   == bytes.fromhex("00000200"), "Unexpected SOLID BOOT.sz"
    out[unmap_lo_off:unmap_lo_off + 4] = bytes.fromhex("00200ae3")  # MOVW R2, #0xA000
    out[unmap_hi_off:unmap_hi_off + 4] = bytes.fromhex("102040e3")  # MOVT R2, #0x0010
    out[boot_sz_off:boot_sz_off + 4]   = bytes.fromhex("00200000")  # BOOT.sz = 0x00002000 (0x108000..0x10A000)

    # Preserve the native color and Gamma row selectors and the capture copy.
    cp_gate_specs = [
        # (site_va, expected_8_bytes_hex, target_sym)
        (0x0038E2AC, "f0b503af2de9000b", "a9clut_gate_ipc"),
        (0x007AB8B4, "f0b503af2de9000b", "a9clut_gate_cc1_photo"),
        (0x007ABC0C, "f0b503af2de9000b", "a9clut_gate_cc1_live"),
        (0x007AB662, "f0b503af2de9000f", "a9clut_gate_blk13"),
    ]
    for site_va, exp_hex, target_sym in cp_gate_specs:
        off = site_va - CP_LOAD_BASE
        exp = bytes.fromhex(exp_hex)
        assert out[off:off + 8] == exp, f"Stock mismatch at {hex(site_va)}: {out[off:off+8].hex()} != {exp_hex}"
        out[off:off + 8] = encode_thumb_bw(site_va, clut_cp_syms[target_sym], link=False) + nop_w

    live_sites = [
        (0xB6E938,"9af80000","a9evf_runtime_gate"),
        (0x482F70,"002e0896","a9evf_runtime_main_gate"),
        (0x48324A,"0df14009","a9evf_runtime_sources_gate"),
        (0x48336A,"8ef81900","a9evf_runtime_direct_gate"),
        (0x48330E,"49f60071","a9evf_runtime_x_fallback_gate"),
        (0x4837CE,"c5f86014","a9evf_runtime_late_scalar_gate"),
        (0x483802,"05f51771","a9evf_runtime_late_curve_gate"),
        (0x48384E,"4ef6a810","a9evf_runtime_late_mode_gate"),
        (0x4839B6,"51f82340","a9evf_runtime_metadata_gate"),
        (0x38749C, "017a47f6c830", "a9clut_gate_live_style"),
        (0x384B58, "f0b503af", "a9clut_gate_live_init"),
        (0x384F7C, "b0b502af", "a9clut_gate_live_restore"),
        (0x95C99A, "b0b502af", "a9clut_gate_live_defaults"),
    ]
    for va, original, gate in live_sites:
        off, guard = va - CP_LOAD_BASE, bytes.fromhex(original)
        if out[off:off+len(guard)] != guard:
            raise ValueError(f"unexpected ordinary live instruction at {va:#x}")
        branch=encode_thumb_bw(va,clut_cp_syms[gate] & ~1)
        out[off:off+len(guard)]=branch + bytes.fromhex('00bf')*((len(guard)-4)//2)

    # --- D. Relocate 5 Gamma table base movw/movt pairs to a9clut_gamma_table ---
    gamma_tbl_va = clut_cp_syms["a9clut_gamma_table"]
    assert CP_CLUT_RW_VA <= gamma_tbl_va < CP_CLUT_RW_VA + CP_CLUT_RW_SZ
    lo16 = gamma_tbl_va & 0xFFFF
    hi16 = (gamma_tbl_va >> 16) & 0xFFFF
    gamma_refs = [
        # (movw_va, exp_movw, movt_va, exp_movt, rd)
        (0x00482F52, "49f2a84b", 0x00482F5C, "c0f23b1b", 11),
        (0x00483876, "49f2a841", 0x0048387E, "c0f23b11", 1),
        (0x004838C4, "49f2a841", 0x004838CC, "c0f23b11", 1),
        (0x004839AA, "49f2a840", 0x004839AE, "c0f23b10", 0),
        (0x00B70CCE, "49f2a841", 0x00B70CD6, "c0f23b11", 1),
    ]
    for w_va, exp_w, t_va, exp_t, rd in gamma_refs:
        w_off = w_va - CP_LOAD_BASE
        t_off = t_va - CP_LOAD_BASE
        assert out[w_off:w_off + 4] == bytes.fromhex(exp_w), f"Gamma movw mismatch @ {hex(w_va)}"
        assert out[t_off:t_off + 4] == bytes.fromhex(exp_t), f"Gamma movt mismatch @ {hex(t_va)}"
        out[w_off:w_off + 4] = encode_thumb_movw(rd, lo16)
        out[t_off:t_off + 4] = encode_thumb_movt(rd, hi16)

    # The separate extended-table reader may see published rows. The stock
    # mapper must keep its own original bounds for BOTH native row results.
    c_off = 0x00B70C9C - CP_LOAD_BASE
    assert out[c_off:c_off + 2] == b"\x34\x28", "unexpected extended-table reader bounds"
    out[c_off:c_off + 2] = b"\xb2\x28"

    # The selector emits a native pair of modes and also updates flags.
    # The snapshot copy does not need a hook while tables stay immutable.
    for site, expected, label in (
        (0x00248E94, "d0b502afd0e9003e", "color selector"),
        (0x00BA57AC, "d0f8ec1ac6f80c1b", "capture snapshot copy"),
        (0x00259B5C, "f0b503af2de9000f", "native photo metadata writer"),
    ):
        off, original = site - CP_LOAD_BASE, bytes.fromhex(expected)
        if stock_cp[off:off+8] != original or out[off:off+8] != original:
            raise ValueError(f"expected the original {label} in input and output")
    mapping = slice(0x482C20-CP_LOAD_BASE, 0x482E54-CP_LOAD_BASE)
    # Stock owns the grid descriptor, packed slot and disable transitions.
    grid = slice(0x245B78-CP_LOAD_BASE, 0x246C40-CP_LOAD_BASE)
    store=0x245CCA-CP_LOAD_BASE
    assert out[store:store+4]==bytes.fromhex('c5f88421')
    out[store:store+4]=encode_thumb_bw(0x245CCA,clut_cp_syms['a9clut_gate_grid405_store'])
    if out[grid.start:store]!=stock_cp[grid.start:store] or out[store+4:grid.stop]!=stock_cp[store+4:grid.stop]:
        raise ValueError("only the four-byte grid pointer store may change")
    if out[mapping] != stock_cp[mapping]:
        raise ValueError("factory Gamma mapping, overrides and both row checks must be preserved")
    og_hooks_patched = 0
    og_payload_info = None
    if experimental_open_gate:
        tools_dir = str(HERE / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import og_cp_payload

        # 1. Inject all 46 Thumb-2 runtime stubs + 42 immutable shadow tables in
        #    CLUT_RX_HI [0x11A000..0x126ECC) and 40 stock runtime hooks (0x323800 wrapped below).
        og_payload_info = og_cp_payload.apply_cp_og_payload(
            out, stock_cp, skip_sites={0x00323800},
        )
        # 2. Control Hook A @ 0x00323800 (4-byte BL -> a9og_gate_startset_wrap -> 0x11A100)
        ss_off = 0x00323800 - CP_LOAD_BASE
        if out[ss_off:ss_off + 4] != bytes.fromhex("c6f126f5"):
            raise ValueError("unexpected stock Start-Set BL at 0x00323800")
        out[ss_off:ss_off + 4] = encode_thumb_bw(
            0x00323800, clut_cp_syms["a9og_gate_startset_wrap"], link=True
        )
        # 3. Control Hook B @ 0x0052DC76 (4-byte BL replacing `bl #0xbc480a` for native same-raw reconfig)
        dc_off = 0x0052DC76 - CP_LOAD_BASE
        if out[dc_off:dc_off + 4] != bytes.fromhex("96f2c8f5"):
            raise ValueError("unexpected stock drive comparator BL at 0x0052DC76")
        out[dc_off:dc_off + 4] = encode_thumb_bw(
            0x0052DC76, clut_cp_syms["a9og_gate_drive_cmp"], link=True
        )
        # 3b. Control Hook B2 @ 0x0052DCC0 (4-byte BL replacing `bl #0xbc488e` to disallow hot-switch!)
        hs_off = 0x0052DCC0 - CP_LOAD_BASE
        if out[hs_off:hs_off + 4] != bytes.fromhex("96f2e5f5"):
            raise ValueError("unexpected stock hot-switch comparator BL at 0x0052DCC0")
        out[hs_off:hs_off + 4] = encode_thumb_bw(
            0x0052DCC0, clut_cp_syms["a9og_gate_hot_switch_cmp"], link=True
        )
        # 4. Control Hook C @ 0x00385360 (6-byte B.W+NOP gating PID_SET_MOVIE_FORMAT completion)
        fc_off = 0x00385360 - CP_LOAD_BASE
        if out[fc_off:fc_off + 6] != bytes.fromhex("c26892f8c43d"):
            raise ValueError("unexpected stock fmt completion prologue at 0x00385360")
        out[fc_off:fc_off + 6] = (
            encode_thumb_bw(0x00385360, clut_cp_syms["a9og_gate_fmt_complete"], link=False)
            + bytes.fromhex("00bf")
        )
        # 5. Control Hook D @ 0x001FE13A (4-byte BL replacing `ldr.w r0, [r8]` in DevCmdOutv::Execute
        #    for instant VDF black-bar / letterbox refresh on in-Movie OG <-> non-OG toggle)
        vo_off = 0x001FE13A - CP_LOAD_BASE
        if out[vo_off:vo_off + 4] != bytes.fromhex("d8f80000"):
            raise ValueError("unexpected stock DevCmdOutv::Execute instruction at 0x001FE13A")
        out[vo_off:vo_off + 4] = encode_thumb_bw(
            0x001FE13A, clut_cp_syms["a9og_gate_vdf_outv"], link=True
        )
        og_hooks_patched = og_payload_info["runtime_hooks_applied"] + 5

    lens_info = None
    if with_lens_unlock:
        lens_info = _apply_c30_lens_unlock(out, stock_cp)

    sha_in = hashlib.sha256(stock_cp).hexdigest()
    if sha_in != STOCK_CPAPP_SHA:
        raise ValueError("CP input is not the ILCE-9M3 4.00 factory component")
    assert len(out) == len(stock_cp)
    return out, {
        "sha256_in": sha_in,
        "sha256_out": hashlib.sha256(out).hexdigest(),
        "bytes_out": len(out),
        "a9csnd_cp_hooks": "excluded (a9csnd is AP-only since 44aa7a0)",
        "clut_slack_va": hex(CP_CLUT_SLACK_VA),
        "clut_slack_bytes": slack_bytes_written,
        "clut_rx_va": hex(CP_CLUT_RX_VA),
        "clut_rx_bytes": rx_bytes_written,
        "og_ctl_rx_bytes": og_ctl_bytes_written,
        "clut_rw_va": hex(CP_CLUT_RW_VA),
        "clut_rw_bytes": rw_bytes_used,
        "gamma_table_va": hex(gamma_tbl_va),
        "factory_gamma_mapper_preserved": True,
        "unified_st_consumers": {"cc1":"0x7ab8b4","matrix":"0x7ab662","grid_store":"0x245cca","photo_gamma":["0x482f70","0x4839b6"]},
        "gates_patched": len(cp_gate_specs) + len(live_sites) + 3 + og_hooks_patched,
        **({"open_gate_hooks": {
            "startset_site": "0x323800",
            "startset_target": hex(clut_cp_syms["a9og_gate_startset_wrap"]),
            "drive_cmp_site": "0x52dc76",
            "drive_cmp_target": hex(clut_cp_syms["a9og_gate_drive_cmp"]),
            "hot_switch_cmp_site": "0x52dcc0",
            "hot_switch_cmp_target": hex(clut_cp_syms["a9og_gate_hot_switch_cmp"]),
            "fmt_complete_site": "0x385360",
            "fmt_complete_target": hex(clut_cp_syms["a9og_gate_fmt_complete"]),
            "vdf_outv_site": "0x1fe13a",
            "vdf_outv_target": hex(clut_cp_syms["a9og_gate_vdf_outv"]),
            "state_va": hex(clut_cp_syms["g_a9og_cp"]),
            "ob_state_va": hex(clut_cp_syms["g_a9og_ob"]),
            "payload": og_payload_info,
        }} if experimental_open_gate else {}),
        **({"lens_unlock_c30": lens_info} if lens_info is not None else {}),
    }


def patch_cpapp_combined(
    clut_cp_elf: Path, clut_cp_syms: dict[str, int],
    out_cp: Path, base_cp_bytes: bytes | None = None,
    *,
    experimental_open_gate: bool = False,
    with_lens_unlock: bool = False,
) -> dict:
    out, info = _render_cpapp_combined(
        clut_cp_elf, clut_cp_syms, base_cp_bytes,
        experimental_open_gate=experimental_open_gate,
        with_lens_unlock=with_lens_unlock,
    )
    pos = clut_cp_syms["a9clut_cp_build_id"] - CP_LOAD_BASE
    if not 0 <= pos <= len(out) - 16:
        raise ValueError("CP build-ID field outside component")
    normalized = hashlib.sha256(memoryview(out)[:pos])
    normalized.update(bytes(16))
    normalized.update(memoryview(out)[pos+16:])
    build_id = normalized.digest()[:16]
    if build_id == bytes(16) or out[pos:pos+16] != build_id:
        raise ValueError("embedded CP build ID does not match normalized component")
    out_cp.parent.mkdir(parents=True, exist_ok=True)
    out_cp.write_bytes(out)
    ospi_info = {}
    if experimental_open_gate or with_lens_unlock:
        ospi_bytes = _swap16_ospi(bytes(out))
        ospi_path = out_cp.parent / "cpapp-b.ospi-bswap16.bin"
        ospi_path.write_bytes(ospi_bytes)
        ospi_info = {
            "ospi_bswap16_file": "cp/cpapp-b.ospi-bswap16.bin",
            "ospi_bswap16_sha256": hashlib.sha256(ospi_bytes).hexdigest(),
        }
    return {**info, "build_id": build_id.hex(), "build_id_file_offset": pos,
            "normalized_sha256": normalized.hexdigest(), **ospi_info}


# Shorter English fallback for banks whose 16-bit word offsets are almost full.
# Normal banks use the original translations. Keep every button and help ID.
UXC_SHORT_EN = {
    0xAB44: "Shutter Snd", 0xAB45: "Sound/Off.", 0xAB46: "Import Snd", 0xAB47: "Edit sounds.",
    0xAB48: "Sound A", 0xAB49: "Sound B", 0xAB4A: "Sound C", 0xAB4B: "Sound D",
    0xAB4C: "Import", 0xAB4D: "Card sounds.", 0xAB4E: "Del All", 0xAB4F: "Del sounds.",
    0xAB51: "Sound", 0xAB52: "Media", 0xAB54: "Del all?", 0xAB56: "Import?",
    0xAB57: "Delete?", 0xAB58: "Volume", 0xAB59: "Set vol.",
    0xAB5A: "Lv1", 0xAB5B: "Lv2", 0xAB5C: "Lv3",
    0xAB5E: "Custom LUT", 0xAB5F: "Photo looks.", 0xAB60: "Select LUT", 0xAB61: "Edit look.",
    0xAB62: "Import LUT", 0xAB63: "Card looks.", 0xAB64: "Del LUTs", 0xAB65: "Del looks.",
    0xAB66: "Strength", 0xAB67: "Del all?", 0xAB68: "Import?", 0xAB69: "Delete?",
    0xAB6A: "LUT", 0xAB6B: "File", 0xAB6C: "(Empty)", 0xAB6D: "Bad JSON.",
    0xAB6E: "Busy.", 0xAB6F: "I/O err.", 0xAB80: "Unknown.", 0xAB81: "Canceled.",
    0xAB88: "200M 422 OG", 0xAB89: "100M 422 OG", 0xAB8A: "50M 422 OG",
    0xAB8B: "140M 422 OG", 0xAB8C: "600M 422 OG", 0xAB8D: "500M 422 OG",
    0xAB8E: "300M 422 OG", 0xAB8F: "250M 422 OG", 0xAB90: "240M 422 OG",
}

SCALAR_LABELS = {
    0xAB5E: ("照片原生微调", "Still Photo Adjustments"),
    0xAB5F: ("从配方保存八项原生微调；重新进入照片模式时用于 ST。", "Save eight adjustments from a look for ST on still-mode entry."),
    0xAB60: ("选择/微调色彩", "Select / Adjust Look"),
    0xAB61: ("降低强度使八项参数接近出厂 ST；LUT 曲线不应用。", "Lower strength moves eight controls toward factory ST. LUT curves are not applied."),
    0xAB66: ("微调强度", "Adjustment strength"),
}
def patch_uxc_bank(raw: bytes, is_zh: bool, *, native_scalars=False, experimental_open_gate=False) -> bytes:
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
    while len(body) & 3:
        body.append(0)

    strings = UXC_STRINGS_WITH_OG if experimental_open_gate else UXC_STRINGS_ALL
    new_cnt = max(cnt, (strings[-1][0] - first_id) + 1)
    if new_cnt & 1:
        new_cnt += 1
    offs = old_offs + [0xFFFF] * (new_cnt - cnt)
    def records(compact):
        items = []
        for sid, zh, en in strings:
            idx = sid - first_id
            if offs[idx] != 0xffff:
                raise ValueError(f"UXC ID {sid:#x} already in use")
            txt = zh if is_zh else UXC_SHORT_EN.get(sid & 0xffff, en) if compact else en
            if native_scalars and (sid & 0xffff) in SCALAR_LABELS:
                cn, english = SCALAR_LABELS[sid & 0xffff]
                txt = cn if is_zh else english
                if compact and not is_zh:
                    txt = {0xab5f:"ST: still entry only.",0xab61:"ST controls; no LUT."}.get(sid & 0xffff,txt)
            data = struct.pack("<I", sid) + txt.encode("utf-8") + bytes(1)
            items.append((idx, data + bytes(-len(data) % 4)))
        return items

    items = records(False)
    tail = b""
    relocated = []
    if len(body) + sum(len(data) for _, data in items[:-1]) >= 4 * 0xffff:
        # Only record STARTS must fit. Move the longest original record to the
        # very end, preserving its complete bytes and every original reference.
        items = records(True)
        starts = sorted({4*w for w in old_offs if w != 0xffff})
        if not starts or starts[-1] >= len(body):
            raise ValueError("Invalid UXC record offsets")
        left, right = max(zip(starts, starts[1:] + [len(body)]), key=lambda ab: ab[1]-ab[0])
        tail = body[left:right]
        del body[left:right]
        for i, w in enumerate(old_offs):
            if w * 4 == left: relocated.append(i)
            elif w != 0xffff and w * 4 >= right: offs[i] -= len(tail) // 4
    for idx, data in items:
        offs[idx] = len(body) // 4
        if offs[idx] >= 0xffff: raise ValueError("UXC custom record offset overflow")
        body.extend(data)
    if tail:
        if len(body) // 4 >= 0xffff: raise ValueError("UXC stock record offset overflow")
        for i in relocated: offs[i] = len(body) // 4
        body.extend(tail)

    new_base = 16 + 2 * new_cnt
    assert new_base == 16 + (((new_cnt * 0x1001) >> 11) & 0x7FFC)
    hdr = bytearray(raw[:16])
    struct.pack_into("<I", hdr, 12, new_cnt * 0x1001)
    idx_bytes = struct.pack(f"<{new_cnt}H", *offs)
    return bytes(hdr) + idx_bytes + bytes(body)


def patch_all_uxc(
    out_app_dir: Path,
    *,
    expected_hashes: dict[str, str] | None = None,
    native_scalars=False,
    experimental_open_gate: bool = False,
) -> int:
    out_app_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    for src in sorted(STOCK_APP_DIR.glob("string_*_*.uxc")):
        name = src.name
        if not (name.endswith("_horizontal.uxc") or name.endswith("_vertical.uxc")):
            continue
        is_zh = ("simplifiedchinese" in name) or ("traditionalchinese" in name)
        payload = patch_uxc_bank(
            src.read_bytes(), is_zh,
            native_scalars=native_scalars,
            experimental_open_gate=experimental_open_gate,
        )
        if expected_hashes is not None:
            expected_hashes[name] = hashlib.sha256(payload).hexdigest()
        (out_app_dir / name).write_bytes(payload)
        count += 1
    return count


def build_pilot_library(out_dir: Path, paired_ap: Path) -> tuple[dict, dict]:
    # Keep probes and the standalone CP object out of the component tree.
    pilot.BUILD.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=pilot.BUILD) as tmp, redirect_stdout(sys.stderr):
        dist = pilot.build(Path(tmp), paired_ap=paired_ap)
        shutil.copyfile(Path(tmp) / pilot.LIB, out_dir / PILOT_FILE)
    return {"file": PILOT_FILE, **dist["files"][pilot.LIB]}, dist['cp_record']


def verify_component_files(out_dir: Path, manifest: dict) -> None:
    library = out_dir / PILOT_FILE
    if "pilot_lib" in manifest or library.exists() or library.is_symlink():
        if (library.is_symlink() or not library.is_file() or
                manifest.get("pilot_lib") != {"file": PILOT_FILE, **pilot.inspect(library)}):
            raise ValueError(f"Pilot library readback differs: {PILOT_FILE}")
    if "replay_elf_sha256" in manifest:
        names = ("a9clut_ap.elf","a9clut_cp.elf")
        if set(manifest["replay_elf_sha256"]) != set(names):
            raise ValueError("expected both AP and CP replay ELFs")
        for name in names:
            with (out_dir / "replay-symbols" / name).open("rb") as src:
                if hashlib.file_digest(src,"sha256").hexdigest() != manifest["replay_elf_sha256"][name]:
                    raise ValueError(f"replay ELF differs: {name}")
    # Compare disk content with hashes computed from the in-memory build.
    checks = [("appFw", "lib/appFw.so"), ("cpapp", "cp/cpapp-b.bin")]
    if "libmpr" in manifest:
        checks.append(("libmpr", "lib/libmpr.so"))
    if "avcam" in manifest:
        checks.append(("avcam", "av/av-cam.bin"))
    for field, rel in checks:
        path = out_dir / rel
        info = manifest[field]
        with path.open("rb") as src:
            if path.stat().st_size != info["bytes_out"] or hashlib.file_digest(src, "sha256").hexdigest() != info["sha256_out"]:
                raise ValueError(f"component readback differs: {rel}")
    resources = manifest["uxc_sha256"]
    directory = out_dir / "share/app"
    actual = {p.name for p in directory.glob("*.uxc")}
    horizontal = {n.removesuffix("_horizontal.uxc") for n in actual if n.endswith("_horizontal.uxc")}
    vertical = {n.removesuffix("_vertical.uxc") for n in actual if n.endswith("_vertical.uxc")}
    if actual != set(resources) or len(actual) != 68 or horizontal != vertical or len(horizontal) != 34:
        raise ValueError("expected a horizontal and vertical resource for each of 34 languages")
    for name, expected in resources.items():
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"language resource readback differs: {name}")


def require_committed_source(expected: str) -> None:
    """Verify tracked sources for a build attributed to a specific commit."""
    head = subprocess.check_output(["git","rev-parse","HEAD"],cwd=HERE,text=True).strip()
    if head != expected:
        raise ValueError(f"requested component source {expected}, found {head}")
    subprocess.run(["git","diff","--quiet","HEAD","--","."],cwd=HERE,check=True)


def build_all(
    out_dir: Path | None = None,
    *,
    source_commit: str | None = None,
    experimental_open_gate: bool = False,
    with_lens_unlock: bool = False,
) -> dict:
    if source_commit is not None:
        require_committed_source(source_commit)
    if out_dir is None:
        COMPONENT_BUILDS.mkdir(parents=True, exist_ok=True)
        out_dir = Path(tempfile.mkdtemp(prefix="build-", dir=COMPONENT_BUILDS))
    else:
        # Even an empty existing directory may belong to a previous build.
        out_dir.mkdir(parents=True, exist_ok=False)
    csnd_ap_elf, csnd_ap_syms = compile_a9csnd_ap()
    chain_ld = CLUT_DIR / "ap" / "a9csnd_chain.ld"
    write_chain_ld(csnd_ap_syms, chain_ld)
    clut_ap_elf, clut_ap_syms = compile_a9clut_ap(
        chain_ld, experimental_open_gate=experimental_open_gate,
    )
    clut_cp_elf, clut_cp_syms = compile_a9clut_cp(
        experimental_open_gate=experimental_open_gate,
        with_lens_unlock=with_lens_unlock,
    )
    # Pin full-table requests to the CP that contains these exact live hooks.
    # A stock or older CP may share the transport API without the consumers.
    with clut_cp_elf.open("rb") as cp, clut_ap_elf.open("r+b") as ap:
        cpos, = ELFFile(cp).address_offsets(clut_cp_syms["a9clut_cp_build_id"],16)
        cp.seek(cpos)
        expected=cp.read(16)
        apos, = ELFFile(ap).address_offsets(clut_ap_syms["a9clut_expected_cp_id"],16)
        ap.seek(apos)
        if len(expected)!=16 or not any(expected) or ap.read(16)!=bytes(16):
            raise ValueError("invalid AP/CP pairing fields")
        ap.seek(apos)
        ap.write(expected)

    appfw_info = patch_appfw_combined(
        csnd_ap_elf, csnd_ap_syms, clut_ap_elf, clut_ap_syms,
        out_dir / "lib" / "appFw.so",
        experimental_open_gate=experimental_open_gate,
    )
    cpapp_info = patch_cpapp_combined(
        clut_cp_elf, clut_cp_syms,
        out_dir / "cp" / "cpapp-b.bin",
        experimental_open_gate=experimental_open_gate,
        with_lens_unlock=with_lens_unlock,
    )

    mpr_info = None
    avcam_info = None
    if experimental_open_gate:
        tools_dir = str(HERE / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import og_mpr_payload
        import og_av_payload

        mpr_bytes, mpr_info = og_mpr_payload.build_libmpr_og(STOCK_LIBMPR.read_bytes())
        mpr_path = out_dir / "lib" / "libmpr.so"
        mpr_path.parent.mkdir(parents=True, exist_ok=True)
        mpr_path.write_bytes(mpr_bytes)

        av_bytes, avcam_info = og_av_payload.build_avcam_og(STOCK_AVCAM.read_bytes())
        av_path = out_dir / "av" / "av-cam.bin"
        av_path.parent.mkdir(parents=True, exist_ok=True)
        av_path.write_bytes(av_bytes)

    resources: dict[str, str] = {}
    uxc_count = patch_all_uxc(
        out_dir / "share" / "app",
        expected_hashes=resources,
        experimental_open_gate=experimental_open_gate,
    )

    symbols = out_dir / "replay-symbols"
    symbols.mkdir()
    replay_sha = {}
    for canonical_name, elf in (("a9clut_ap.elf", clut_ap_elf), ("a9clut_cp.elf", clut_cp_elf)):
        linked = elf.read_bytes()
        (symbols / canonical_name).write_bytes(linked)
        replay_sha[canonical_name] = hashlib.sha256(linked).hexdigest()

    pilot_lib, cp_record = build_pilot_library(out_dir, clut_ap_elf)
    if cp_record['cp_build_id'] != cpapp_info['build_id']:
        raise ValueError('Pilot record build ID mismatch')
    active_uxc = UXC_STRINGS_WITH_OG if experimental_open_gate else UXC_STRINGS_ALL
    parts = ["photo looks", "shutter sounds"]
    if experimental_open_gate:
        parts.append("dual-pipeline 4K 3:2 Open Gate (Record Setting OG menu + libmpr + av-cam)")
    if with_lens_unlock:
        parts.append("C30 third-party lens burst unlock")
    manifest = {
        "target": "ILCE-9M3 4.00",
        "source_commit": source_commit,
        "replay_elf_sha256": replay_sha,
        "profile": "research-components: " + ", ".join(parts),
        "device_image": None,
        "lens_unlock": with_lens_unlock,
        "photo_lut_verified": False,
        "viewfinder_lut_verified": False,
        **({"experimental_open_gate": True} if experimental_open_gate else {}),
        "uxc_sha256": resources,
        "appFw": appfw_info,
        **({"libmpr": mpr_info} if mpr_info is not None else {}),
        **({"avcam": avcam_info} if avcam_info is not None else {}),
        "pilot_lib": pilot_lib,
        "cp_record": cp_record,
        "cpapp": cpapp_info,
        "uxc_banks_patched": uxc_count,
        "uxc_string_count": len(active_uxc),
        "uxc_strings_clut": [
            {"resource_id": hex(sid - 0x1C000000), "zh": zh, "en": en}
            for sid, zh, en in UXC_STRINGS_CLUT
        ],
        **({"uxc_strings_og": [
            {"resource_id": hex(sid - 0x1C000000), "zh": zh, "en": en}
            for sid, zh, en in UXC_STRINGS_OG if en
        ]} if experimental_open_gate else {}),
    }
    verify_component_files(out_dir, manifest)
    if source_commit is not None:
        require_committed_source(source_commit)
    (out_dir / "build-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return {**manifest, "output_directory": str(out_dir.resolve())}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", help="full HEAD hash for a clean, commit-specific build")
    parser.add_argument(
        "--experimental-open-gate",
        action="store_true",
        help="bundle dual-pipeline 4K 3:2 Open Gate (Record Setting OG menu + libmpr + av-cam + CP 6F/70 + OB tracker)",
    )
    parser.add_argument(
        "--with-lens-unlock",
        action="store_true",
        help="integrate silicon-verified C30 third-party lens burst unlock into LENS_RX [0x119000..0x11A000)",
    )
    parser.add_argument(
        "--full-custom",
        action="store_true",
        help="shortcut for --experimental-open-gate --with-lens-unlock",
    )
    args = parser.parse_args()
    og = args.experimental_open_gate or args.full_custom
    lens = args.with_lens_unlock or args.full_custom
    commit = args.commit
    suffix = ("-og-c30" if (og and lens) else "-og" if og else "-c30" if lens else "")
    out_dir = COMPONENT_BUILDS / f"{commit[:7]}{suffix}" if commit else None
    manifest = build_all(
        out_dir,
        source_commit=commit,
        experimental_open_gate=og,
        with_lens_unlock=lens,
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
