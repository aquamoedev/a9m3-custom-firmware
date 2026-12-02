#!/usr/bin/env python3
"""Offline ILCE-9M3 4.00 CP research builder. No device or partition access.

This is NOT a proven 15-fps unlock. The optional one-byte experiment removes
only the ID-dependent contribution to the native 33-ms cadence floor. The
separate table floor (including 66 ms) remains. Default output is stock.
See docs/lens-burst-unlock-analysis.md before using experimental artifacts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
STOCK_CPAPP = HERE.parent / "unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin"
STOCK_AP = HERE.parent / "unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so"
EXPECTED_CP_SHA256 = "5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe"
EXPECTED_AP_SHA256 = "81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d"
CP_LOAD_BASE = 0x108000
CP_SIZE = 20_872_312
OSPI_CP_OFFSET = 0x200000
OSPI_SIZE = 64 * 1024 * 1024
SECTOR_SIZE = 4096
OUT_DIR = HERE / "output/a9m3-lens-unlock-offline"
PROFILE = "experimental-id-cadence-only"
PATCHES = ({
    "name": "remove_id_contribution_to_33ms_floor_only",
    "va": 0xB2FC9C,
    "expected": bytes.fromhex("0ed1"),  # bne 0xb2fcbc
    "patched": bytes.fromhex("0ee0"),   # b   0xb2fcbc
},)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_stock(data: bytes) -> None:
    if len(data) != CP_SIZE or sha256(data) != EXPECTED_CP_SHA256:
        raise ValueError("Requires exact official ILCE-9M3 4.00 cpapp-b.bin; live/modified inputs are refused")


def bswap16(data: bytes) -> bytes:
    if len(data) % 2:
        raise ValueError("bswap16 requires even byte length")
    out = bytearray(len(data))
    out[0::2], out[1::2] = data[1::2], data[0::2]
    return bytes(out)


def apply_patches(stock: bytes, profile: str = "stock", *, acknowledge_experimental: bool = False) -> bytes:
    verify_stock(stock)
    if profile not in ("stock", PROFILE):
        raise ValueError(f"Unknown profile: {profile}")
    if profile == "stock":
        return stock
    if not acknowledge_experimental:
        raise ValueError("Experimental profile requires explicit acknowledgement; not hardware-ready or a proven 15-fps unlock")
    result = bytearray(stock)
    occupied = set()
    for p in PATCHES:
        off = p["va"] - CP_LOAD_BASE
        old, new = p["expected"], p["patched"]
        if not old or len(old) != len(new) or off < 0 or off + len(old) > len(stock):
            raise ValueError("Invalid in-place patch bounds/length")
        locations = set(range(off, off + len(old)))
        if locations & occupied:
            raise ValueError("Overlapping patches")
        occupied.update(locations)
        if stock[off:off + len(old)] != old:
            raise ValueError(f"Stock bytes mismatch at {p['va']:#x}")
        result[off:off + len(old)] = new
    return bytes(result)


def describe_delta(stock: bytes, patched: bytes) -> dict:
    if len(stock) != len(patched):
        raise ValueError("In-place images must have equal lengths")
    # Compare sectors first: avoids per-byte Python work on 20 MiB unchanged data.
    offsets = []
    for off in range(0, len(stock), SECTOR_SIZE):
        before, after = stock[off:off + SECTOR_SIZE], patched[off:off + SECTOR_SIZE]
        if before != after:
            offsets.extend(off + i for i, (a, b) in enumerate(zip(before, after)) if a != b)
    raw_offsets = [OSPI_CP_OFFSET + (off ^ 1) for off in offsets]
    sectors = sorted({off // SECTOR_SIZE for off in raw_offsets})
    return {
        "changed_byte_count": len(offsets),
        "cp_offsets": [hex(x) for x in offsets],
        "cp_vas": [hex(CP_LOAD_BASE + x) for x in offsets],
        "ospi_raw_offsets": [hex(x) for x in raw_offsets],
        "dirty_4k_sector_count": len(sectors),
        "ospi_sector_indices": sectors,
        "ospi_sector_offsets": [hex(x * SECTOR_SIZE) for x in sectors],
    }


def build(source: Path = STOCK_CPAPP, output_dir: Path = OUT_DIR, *, profile: str = "stock",
          acknowledge_experimental: bool = False) -> dict:
    """Emit logical CP + swapped CP payload, NEVER a 64-MiB NOR or eMMC image.

    Directory must not exist, preventing accidental overwrite of unrelated or
    protected artifacts. No camera, keys, live backups or networking is used.
    """
    source = Path(source).resolve()
    private_root = (HERE / "ssh-channel").resolve()
    if source == private_root or private_root in source.parents:
        raise ValueError("Private key/channel directory is never a firmware input")
    if not source.is_file() or source.stat().st_size != CP_SIZE:
        raise ValueError("Source must be a regular file of the exact official CP size")
    stock = source.read_bytes()
    patched = apply_patches(stock, profile, acknowledge_experimental=acknowledge_experimental)
    output_dir = Path(output_dir).resolve()
    protected = [HERE / p for p in ("tmp", "ssh-channel", "output/live-backup",
                 "output/pre-clut-backup", "output/photo-look-experimental")]
    if any(output_dir == p.resolve() or p.resolve() in output_dir.parents for p in protected):
        raise ValueError("Protected output directory")
    if output_dir.exists():
        raise FileExistsError(f"Refusing existing output directory: {output_dir}")
    raw_payload = bswap16(patched)
    if OSPI_CP_OFFSET + len(raw_payload) > OSPI_SIZE:
        raise ValueError("CP payload exceeds declared NOR bounds")
    delta = describe_delta(stock, patched)
    manifest = {
        "target": "ILCE-9M3 4.00", "profile": profile,
        "status": "offline experiment only; 15-fps unlock and hardware safety NOT established",
        "hardware_ready": False, "ap_patch_required": "not established; no AP modifications emitted",
        "source_cpapp_sha256": sha256(stock), "source_cpapp_size": len(stock),
        "output_cpapp": "cpapp-b.bin", "output_cpapp_sha256": sha256(patched),
        "output_ospi_payload": "cpapp-b.ospi-bswap16.bin",
        "output_ospi_payload_sha256": sha256(raw_payload),
        "stock_ospi_payload_sha256": sha256(bswap16(stock)),
        "ospi": {"cp_raw_offset": hex(OSPI_CP_OFFSET), "capacity": OSPI_SIZE,
                 "byte_order": "bswap16", "sector_size": SECTOR_SIZE,
                 "authority": "user-supplied hardware context, not measured by this offline build",
                 "payload_only": True, "preserve_all_other_nor_bytes": True,
                 "sector_count_basis": "delta against official stock CP, NOT current physical NOR"},
        "patches": [{**p, "va": hex(p["va"]), "expected": p["expected"].hex(),
                     "patched": p["patched"].hex()} for p in PATCHES] if profile != "stock" else [],
        "delta": delta,
        "preserved": ["lens ID classifier", "lens information packet filtering", "declared capability fields",
                      "command support", "IS shift cycle clamp", "AF/motor/aperture routines",
                      "cadence table floor", "other 33-ms floor flag", "MMU and boot code", "AP"],
        "preservation_scope": "Code bytes and local declared fields only; not global runtime timing equivalence",
        "indirect_effects": (["Nominal interval can cross <=32-ms capture-init threshold and select sequencer mode 2 instead of 1",
                              "Downstream wait code is unchanged but selected runtime policy can change"]
                             if profile != "stock" else []),
        "limitations": ["No measured third-party lens metadata", "No full AF-C/hardware timing simulation",
                        "No proven 66-ms vendor-only patch", "No flash instructions or device operations"],
    }
    output_dir.mkdir(parents=True, exist_ok=False)
    (output_dir / "cpapp-b.bin").write_bytes(patched)
    (output_dir / "cpapp-b.ospi-bswap16.bin").write_bytes(raw_payload)
    (output_dir / "build-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=STOCK_CPAPP)
    parser.add_argument("--output", type=Path, default=OUT_DIR)
    parser.add_argument("--profile", choices=("stock", PROFILE), default="stock")
    parser.add_argument("--acknowledge-experimental", action="store_true")
    args = parser.parse_args()
    print(json.dumps(build(args.source, args.output, profile=args.profile,
                           acknowledge_experimental=args.acknowledge_experimental), indent=2))


if __name__ == "__main__":
    main()
