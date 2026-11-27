#!/usr/bin/env python3
"""Build patched A9M3 (4.00) nflasha8 (CP cpapp-b.bin) to unlock third-party
E-mount AF-C continuous shooting speed (>15 fps) and AF drive frequency.

V2 unlocks both:
  A) Sony's third-party LensID gate (0xC000..0xFFFE -> 0xb2fdd4 / 0xb2fe16 /
     0xb2887c), which previously stripped cmd 0x07/0x08/0x3d capability bits,
     blocked customFps_af_ok (0xb2fc7c), blocked LENS_DRIVE_FREQUENCY_A
     (0x45382e), and stripped AF packets.
  B) Body-side high-speed AF-C capability checks in 0xb2xxxx & 0x4505c4 for
     third-party lenses that do not advertise Sony's proprietary cmd 0x3d /
     cmd 0x08 capability bits in their own MCU ROM (while still respecting
     cmd 0x5b/0x5a lens-command support checks so unsupported UART opcodes
     are never transmitted to the lens).
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIVE_NFLASH8 = HERE / "output" / "live-backup" / "nflasha8_live.bin"
EXPECTED_NFLASH8_SHA256 = "3ca245920c003321b41e3615e8e48e75c2456a48ddc62d33999a332232c1b00a"

OUT_DIR = HERE / "output" / "a9m3-lens-unlock"
OUT_CPAPP = OUT_DIR / "cpapp-b.bin"
OUT_MANIFEST = OUT_DIR / "build-manifest.json"
OUT_IMG = HERE / "output" / "fastboot-flash" / "nflasha8_lens_unlock.bin"

CP_LOAD_BASE = 0x00108000
CP_PART_OFF = 0x238000
CP_SIZE = 20_872_312
CP_FIRST_CLUS = 140
CP_CLUS_BYTES = 16384

PATCHES = [
    # --- A. Disable 3rd-party LensID detection (0xC000..0xFFFE) ---
    {
        "name": "init_third_party_lens_id_return_0",
        "va": 0x00B2FDE0,
        "expected": bytes.fromhex("4af24062"),  # movw r2, #0xa640
        "patched":  bytes.fromhex("704700bf"),  # bx lr; nop
    },
    {
        "name": "is_third_party_lens_id_return_0",
        "va": 0x00B2FE16,
        "expected": bytes.fromhex("41f22830"),  # movw r0, #0x1328
        "patched":  bytes.fromhex("00207047"),  # movs r0, #0; bx lr
    },
    {
        "name": "lens_cap_0xb2887c_allow_c000_plus",
        "va": 0x00B288BA,
        "expected": bytes.fromhex("38bf"),      # it lo
        "patched":  bytes.fromhex("00bf"),      # nop (always movs r5, #1)
    },

    # --- B. Unlock body-side AF-C high-speed & drive-freq capability gates ---
    {
        "name": "lens_cap_0xb28810_return_1_when_attached",
        "va": 0x00B28820,
        "expected": bytes.fromhex("3d20"),      # movs r0, #0x3d
        "patched":  bytes.fromhex("2ae0"),      # b #0xb28878 (movs r0, #1; pop)
    },
    {
        "name": "lens_cap_0xb2e8e8_set_2",
        "va": 0x00B2E8F4,
        "expected": bytes.fromhex("48bf"),      # it mi
        "patched":  bytes.fromhex("00bf"),      # nop (always movs r0, #2)
    },
    {
        "name": "dsp_sync_0xb289f0_force_hs_path",
        "va": 0x00B28A7E,
        "expected": bytes.fromhex("43d4"),      # bmi #0xb28b08
        "patched":  bytes.fromhex("43e0"),      # b #0xb28b08
    },
    {
        "name": "dsp_sync_0xb28b1c_skip_0x52_check",
        "va": 0x00B28B1C,
        "expected": bytes.fromhex("16d1"),      # bne #0xb28b4c
        "patched":  bytes.fromhex("00bf"),      # nop
    },
    {
        "name": "dsp_sync_0xb28b3e_force_bit3",
        "va": 0x00B28B3E,
        "expected": bytes.fromhex("18bf082118bf201d"),  # it ne; movne r1,#8; it ne; addne r0,r4,#4
        "patched":  bytes.fromhex("00bf082100bf201d"),  # nop; movs r1,#8; nop; adds r0,r4,#4
    },
    {
        "name": "dsp_sync_0xb28b8a_force_byte3_bit2",
        "va": 0x00B28B8A,
        "expected": bytes.fromhex("0ed1"),      # bne #0xb28baa
        "patched":  bytes.fromhex("0ee0"),      # b #0xb28baa
    },
    {
        "name": "dsp_sync_0xb28bf0_force_byte3_bit3",
        "va": 0x00B28BF0,
        "expected": bytes.fromhex("21d5"),      # bpl #0xb28c36
        "patched":  bytes.fromhex("00bf"),      # nop
    },
    {
        "name": "dsp_sync_0xb28c38_force_byte3_bit4",
        "va": 0x00B28C38,
        "expected": bytes.fromhex("13d5"),      # bpl #0xb28c62
        "patched":  bytes.fromhex("00bf"),      # nop
    },
    {
        "name": "dsp_sync_0xb28c64_force_byte4_bit0",
        "va": 0x00B28C64,
        "expected": bytes.fromhex("03d5"),      # bpl #0xb28c6e
        "patched":  bytes.fromhex("00bf"),      # nop
    },
    {
        "name": "dsp_sync_0xb28c7c_force_byte3_bit5",
        "va": 0x00B28C7C,
        "expected": bytes.fromhex("48bf"),      # it mi
        "patched":  bytes.fromhex("00bf"),      # nop
    },
    {
        "name": "dsp_sync_0xb28ca8_force_byte3_bit6",
        "va": 0x00B28CA8,
        "expected": bytes.fromhex("02dc"),      # bgt #0xb28cb0
        "patched":  bytes.fromhex("00bf"),      # nop
    },
    {
        "name": "dsp_sync_0xb28cda_force_byte9_bit7",
        "va": 0x00B28CDA,
        "expected": bytes.fromhex("05d5"),      # bpl #0xb28ce8
        "patched":  bytes.fromhex("00bf"),      # nop
    },
    {
        "name": "dsp_sync_0xb28d2c_force_bytea_bit1",
        "va": 0x00B28D2C,
        "expected": bytes.fromhex("0dd0"),      # beq #0xb28d4a
        "patched":  bytes.fromhex("00bf"),      # nop
    },
    {
        "name": "dsp_sync_0xb28d4c_force_bytea_bit2",
        "va": 0x00B28D4C,
        "expected": bytes.fromhex("03d5"),      # bpl #0xb28d56
        "patched":  bytes.fromhex("00bf"),      # nop
    },
    {
        "name": "lens_cap_0xb28974_return_1",
        "va": 0x00B28982,
        "expected": bytes.fromhex("c0f3c010"),  # ubfx r0, r0, #7, #1
        "patched":  bytes.fromhex("01207047"),  # movs r0, #1; bx lr
    },
    {
        "name": "lens_cap_0xb2f074_return_1_when_afc",
        "va": 0x00B2F0BA,
        "expected": bytes.fromhex("03db"),      # blt #0xb2f0c4
        "patched":  bytes.fromhex("03e0"),      # b #0xb2f0c4
    },
    {
        "name": "lens_cap_0xb2f0cc_return_3",
        "va": 0x00B2F0E8,
        "expected": bytes.fromhex("c0f3c100"),  # ubfx r0, r0, #3, #2
        "patched":  bytes.fromhex("032080bd"),  # movs r0, #3; pop {r7, pc}
    },
    {
        "name": "lens_drive_freq_0x4505c4_no_clamp",
        "va": 0x0045060E,
        "expected": bytes.fromhex("b8bf1946"),  # it lt; movlt r1, r3
        "patched":  bytes.fromhex("00bf00bf"),  # nop; nop
    },
    {
        "name": "lens_cap_0xb28922_return_1",
        "va": 0x00B2892E,
        "expected": bytes.fromhex("90f86b01"),  # ldrb.w r0, [r0, #0x16b]
        "patched":  bytes.fromhex("01207047"),  # movs r0, #1; bx lr
    },
    {
        "name": "lens_cap_0xb2e120_skip_0x51_bit4",
        "va": 0x00B2E13C,
        "expected": bytes.fromhex("c80604d5"),  # lsls r0, r1, #0x1b; bpl #0xb2e14a
        "patched":  bytes.fromhex("00bf00bf"),  # nop; nop
    },
    {
        "name": "lens_cap_0xb2e1b0_skip_0x51_bit4",
        "va": 0x00B2E1DC,
        "expected": bytes.fromhex("c80605d4"),  # lsls r0, r1, #0x1b; bmi #0xb2e1ec
        "patched":  bytes.fromhex("00bf05e0"),  # nop; b #0xb2e1ec
    },
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_fat12_cpapp(img: bytes) -> None:
    if len(img) != 64 * 1024 * 1024:
        raise ValueError(f"Unexpected nflasha8 size: {len(img)}")
    bps, spc, rsc, nfats, rde, _, _, fat_sz = struct.unpack_from("<HBHBHHBH", img, 11)
    if (bps, spc, rsc, nfats, rde, fat_sz) != (512, 32, 32, 2, 512, 32):
        raise ValueError(f"Unexpected FAT12 geometry: {(bps, spc, rsc, nfats, rde, fat_sz)}")
    root_off = (rsc + nfats * fat_sz) * bps
    data_off = root_off + rde * 32
    found = None
    for off in range(root_off, root_off + rde * 32, 32):
        ent = img[off:off + 32]
        if ent[0] in (0x00, 0xE5) or ent[11] == 0x0F:
            continue
        if ent[:11] == b"CPAPP-B BIN":
            clus = struct.unpack_from("<H", ent, 26)[0]
            size = struct.unpack_from("<I", ent, 28)[0]
            found = (clus, size)
            break
    if found != (CP_FIRST_CLUS, CP_SIZE):
        raise ValueError(f"Unexpected CPAPP-B.BIN entry: {found}")
    expected_off = data_off + (CP_FIRST_CLUS - 2) * CP_CLUS_BYTES
    if expected_off != CP_PART_OFF:
        raise ValueError(f"Unexpected CPAPP-B.BIN data offset: {hex(expected_off)}")

    fat_off = rsc * bps
    def get_fat12(c: int) -> int:
        w = struct.unpack_from("<H", img, fat_off + (c * 3) // 2)[0]
        return (w >> 4) if (c & 1) else (w & 0xFFF)

    chain = []
    c = CP_FIRST_CLUS
    while c < 0xFF8:
        chain.append(c)
        c = get_fat12(c)
    expected_clusters = (CP_SIZE + CP_CLUS_BYTES - 1) // CP_CLUS_BYTES
    if chain != list(range(CP_FIRST_CLUS, CP_FIRST_CLUS + expected_clusters)):
        raise ValueError(f"CPAPP-B.BIN FAT12 chain is not contiguous: len={len(chain)}")


def build() -> dict:
    if not LIVE_NFLASH8.is_file():
        raise FileNotFoundError(f"Missing live backup: {LIVE_NFLASH8}")
    live = LIVE_NFLASH8.read_bytes()
    live_sha = sha256(live)
    if live_sha != EXPECTED_NFLASH8_SHA256:
        raise ValueError(f"nflasha8_live.bin SHA mismatch: {live_sha} != {EXPECTED_NFLASH8_SHA256}")

    verify_fat12_cpapp(live)

    cp = bytearray(live[CP_PART_OFF : CP_PART_OFF + CP_SIZE])
    applied = []
    for p in PATCHES:
        file_off = p["va"] - CP_LOAD_BASE
        n = len(p["expected"])
        cur = bytes(cp[file_off : file_off + n])
        if cur != p["expected"]:
            raise ValueError(
                f"Patch {p['name']} @ {hex(p['va'])} mismatch: got {cur.hex()}, expected {p['expected'].hex()}"
            )
        cp[file_off : file_off + n] = p["patched"]
        applied.append({
            "name": p["name"],
            "va": hex(p["va"]),
            "cpapp_offset": hex(file_off),
            "nflasha8_offset": hex(CP_PART_OFF + file_off),
            "before": p["expected"].hex(),
            "after": p["patched"].hex(),
        })

    img_out = bytearray(live)
    img_out[CP_PART_OFF : CP_PART_OFF + CP_SIZE] = cp

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_IMG.parent.mkdir(parents=True, exist_ok=True)
    OUT_CPAPP.write_bytes(bytes(cp))
    OUT_IMG.write_bytes(bytes(img_out))

    manifest = {
        "target": "ILCE-9M3 4.00 CP (cpapp-b.bin / nflasha8) V2",
        "source_nflasha8": str(LIVE_NFLASH8),
        "source_nflasha8_sha256": live_sha,
        "output_cpapp": str(OUT_CPAPP),
        "output_cpapp_sha256": sha256(bytes(cp)),
        "output_nflasha8": str(OUT_IMG),
        "output_nflasha8_sha256": sha256(bytes(img_out)),
        "patches": applied,
    }
    OUT_MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


if __name__ == "__main__":
    m = build()
    print(json.dumps(m, indent=2))
