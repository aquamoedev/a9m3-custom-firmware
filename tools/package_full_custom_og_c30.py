#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern (https://github.com/ArcaneLantern)
# Copyright (C) 2026 A9M3 Custom Firmware Contributors
"""Offline partition packager for the full ILCE-9M3 4.00 custom firmware:
  - nflasha15_full_custom.bin : ext2 (/lib/appFw.so + /lib/libmpr.so + /lib/libpilot_a9m3.so + 68 UXC)
  - nflasha3_open_gate.bin    : FAT12 (/av-cam.bin with 16 KiB 0x00FF0000 OG dispatcher)
  - nflasha8_cp_staging.bin   : FAT staging (/cpapp-b.bin; physical CP boots from Cetus OSPI-NOR)
  - cpapp-b.bin & cpapp-b.ospi-bswap16.bin : logical + OSPI-NOR bswap16 CP images

Runs inside Linux/WSL (requires libext2fs.so.2, debugfs, e2fsck, mcopy, fsck.vfat).
Strictly offline — never opens a hardware device or mounts a filesystem.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from package_ap_library import (
    BASE,
    BASE_SHA,
    BASE_SO,
    PILOT_PATH,
    ROOT,
    install_pilot,
    menu_resources,
    overwrite_existing,
    pilot_component,
    pilot_metadata,
    sha,
)

STOCK_DEV = ROOT.parent / "unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev"
STOCK_NFLASHA3 = STOCK_DEV / "nflasha3"
STOCK_NFLASHA3_SHA = "49a7815f1243a30b6c6c7d514cfdb643f90ac93216a970919a6bbbeeb077ecd1"
STOCK_AVCAM_SHA = "a0b15e2573eff03e57c9d5c976bd99fd1e5b8b6a037c27a3ad338f0f215cfb27"
STOCK_LIBMPR_SHA = "b06e09a6bccb70e5a18fd3210a9b27717c932e16ee38b24e8539bb38d7c9aefd"
PREV_NFLASHA8 = ROOT / "output/photo-look-experimental/e412fd3-og/nflasha8_cp_staging.bin"
PREV_NFLASHA8_SHA = "966a72f2e6feef7d7cd7063056c1046f8ab23db5c398e03140ed27b197b489df"
PREV_CPAPP_SHA = "83df59a6561e8023c72c6badb26157a44398f6b62243c13dcdcdae1cee82f028"

NFLASHA3_COMPANIONS = (
    "adam_app.bin",
    "bonobo.bin",
    "btfw32.tlv",
    "btfw32a.tlv",
    "btnv32.bin",
    "initrd.img",
    "vmlinux.bin",
    "wole_app.bin",
)


def _bswap16(data: bytes) -> bytes:
    if len(data) & 1:
        raise ValueError("bswap16 requires even length")
    out = bytearray(len(data))
    out[0::2] = data[1::2]
    out[1::2] = data[0::2]
    return bytes(out)


def _pack_nflasha15(
    work: Path,
    so: Path,
    libmpr: Path,
    banks: list[tuple[str, Path]],
    pilot: dict,
    manifest: dict,
) -> tuple[Path, int]:
    if not BASE.is_file() or BASE.stat().st_size != 847_249_408 or sha(BASE) != BASE_SHA:
        raise ValueError(f"Unexpected nflasha15 baseline: {BASE}")
    img = work / "nflasha15_full_custom.bin"
    extracted = work / "ext2_readback.tmp"
    shutil.copyfile(BASE, img)

    def read_file(path: str) -> str:
        extracted.unlink(missing_ok=True)
        subprocess.run(
            ["/usr/sbin/debugfs", "-R", f"dump {path} {extracted.name}", str(img.resolve())],
            cwd=work,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return sha(extracted)

    if read_file("/lib/appFw.so") != BASE_SO:
        raise ValueError("nflasha15 baseline /lib/appFw.so SHA-256 mismatch")
    if read_file("/lib/libmpr.so") != STOCK_LIBMPR_SHA:
        raise ValueError("nflasha15 baseline /lib/libmpr.so SHA-256 mismatch")

    targets = [("/lib/appFw.so", so), ("/lib/libmpr.so", libmpr), *banks]
    expected = {path: sha(src) for path, src in targets}
    if expected["/lib/appFw.so"] != manifest["appFw"]["sha256_out"]:
        raise ValueError("appFw.so manifest SHA-256 mismatch")
    if expected["/lib/libmpr.so"] != manifest["libmpr"]["sha256_out"]:
        raise ValueError("libmpr.so manifest SHA-256 mismatch")

    changed = [(path, src) for path, src in targets if read_file(path) != expected[path]]
    install_pilot(img, work, so.with_name("libpilot_a9m3.so"), pilot)
    expected[PILOT_PATH] = pilot["sha256"]

    overwrite_existing(img, changed)
    subprocess.run(["/usr/sbin/e2fsck", "-fn", str(img)], check=True)

    for path, want in expected.items():
        got = read_file(path)
        if got != want:
            raise ValueError(f"nflasha15 readback mismatch on {path}: {got} != {want}")
    extracted.unlink(missing_ok=True)

    if img.stat().st_size != BASE.stat().st_size:
        raise ValueError("nflasha15 partition size changed")
    return img, len(changed) + 1


def _pack_nflasha3(work: Path, av_cam: Path, manifest: dict) -> Path:
    if not STOCK_NFLASHA3.is_file() or STOCK_NFLASHA3.stat().st_size != 32_360_448:
        raise ValueError(f"Unexpected stock nflasha3: {STOCK_NFLASHA3}")
    if sha(STOCK_NFLASHA3) != STOCK_NFLASHA3_SHA:
        raise ValueError("Stock nflasha3 SHA-256 mismatch")
    if av_cam.stat().st_size != 13_358_856 or sha(av_cam) != manifest["avcam"]["sha256_out"]:
        raise ValueError("av-cam.bin manifest mismatch")

    img = work / "nflasha3_open_gate.bin"
    shutil.copyfile(STOCK_NFLASHA3, img)

    def mread(name: str) -> str:
        tmp = work / ("fat3_" + name)
        tmp.unlink(missing_ok=True)
        subprocess.run(["mcopy", "-i", str(img), f"::/{name}", str(tmp)], check=True)
        digest = sha(tmp)
        tmp.unlink(missing_ok=True)
        return digest

    if mread("av-cam.bin") != STOCK_AVCAM_SHA:
        raise ValueError("Stock nflasha3 ::/av-cam.bin preimage mismatch")
    companions_before = {name: mread(name) for name in NFLASHA3_COMPANIONS}

    subprocess.run(["mcopy", "-o", "-i", str(img), str(av_cam), "::/av-cam.bin"], check=True)
    subprocess.run(["/usr/sbin/fsck.vfat", "-n", str(img)], check=True)

    if mread("av-cam.bin") != manifest["avcam"]["sha256_out"]:
        raise ValueError("nflasha3 ::/av-cam.bin readback mismatch")
    for name, before_sha in companions_before.items():
        if mread(name) != before_sha:
            raise ValueError(f"nflasha3 companion file mutated: {name}")
    if img.stat().st_size != STOCK_NFLASHA3.stat().st_size:
        raise ValueError("nflasha3 partition size changed")
    return img


def _pack_nflasha8(work: Path, cpapp: Path, manifest: dict) -> Path:
    if not PREV_NFLASHA8.is_file() or PREV_NFLASHA8.stat().st_size != 67_108_864:
        raise ValueError(f"Unexpected baseline nflasha8 (64 MiB eMMC geometry): {PREV_NFLASHA8}")
    if sha(PREV_NFLASHA8) != PREV_NFLASHA8_SHA:
        raise ValueError("Baseline nflasha8 SHA-256 mismatch")
    if cpapp.stat().st_size != 20_872_312 or sha(cpapp) != manifest["cpapp"]["sha256_out"]:
        raise ValueError("cpapp-b.bin manifest mismatch")

    img = work / "nflasha8_cp_staging.bin"
    shutil.copyfile(PREV_NFLASHA8, img)

    tmp = work / "fat8_cp.bin"
    subprocess.run(["mcopy", "-i", str(img), "::/cpapp-b.bin", str(tmp)], check=True)
    if sha(tmp) != PREV_CPAPP_SHA:
        raise ValueError("Baseline nflasha8 ::/cpapp-b.bin preimage mismatch")
    tmp.unlink(missing_ok=True)

    subprocess.run(["mcopy", "-o", "-i", str(img), str(cpapp), "::/cpapp-b.bin"], check=True)
    subprocess.run(["/usr/sbin/fsck.vfat", "-n", str(img)], check=True)

    subprocess.run(["mcopy", "-i", str(img), "::/cpapp-b.bin", str(tmp)], check=True)
    got_sha = sha(tmp)
    tmp.unlink(missing_ok=True)
    if got_sha != manifest["cpapp"]["sha256_out"]:
        raise ValueError("nflasha8 ::/cpapp-b.bin readback mismatch")
    if img.stat().st_size != PREV_NFLASHA8.stat().st_size:
        raise ValueError("nflasha8 partition size changed")
    return img


def package(src: Path, dst: Path) -> dict:
    manifest = json.loads((src / "build-manifest.json").read_text(encoding="utf-8"))
    if (
        manifest.get("target") != "ILCE-9M3 4.00"
        or manifest.get("experimental_open_gate") is not True
        or manifest.get("lens_unlock") is not True
    ):
        raise ValueError("Expected --full-custom (--experimental-open-gate --with-lens-unlock) build")
    if dst.exists():
        raise FileExistsError(f"Destination already exists: {dst}")

    so = src / "lib/appFw.so"
    libmpr = src / "lib/libmpr.so"
    av_cam = src / "av/av-cam.bin"
    cpapp = src / "cp/cpapp-b.bin"
    cpapp_ospi = src / "cp/cpapp-b.ospi-bswap16.bin"
    banks = menu_resources(src / "share/app")
    if {p.name: sha(p) for _, p in banks} != manifest["uxc_sha256"]:
        raise ValueError("UXC banks disagree with build-manifest.json")
    pilot = pilot_component(src, manifest)
    if pilot is None:
        raise ValueError("Missing Pilot library component")
    if _bswap16(cpapp.read_bytes()) != cpapp_ospi.read_bytes():
        raise ValueError("cpapp-b.ospi-bswap16.bin is not exact bswap16(cpapp-b.bin)")

    dst.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dst.parent, prefix=".pack-full-") as td:
        work = Path(td)
        release = work / "release"
        release.mkdir()

        img15, updated_paths = _pack_nflasha15(work, so, libmpr, banks, pilot, manifest)
        img3 = _pack_nflasha3(work, av_cam, manifest)
        img8 = _pack_nflasha8(work, cpapp, manifest)

        out15 = release / img15.name
        out3 = release / img3.name
        out8 = release / img8.name
        out_av = release / "av-cam.bin"
        out_cp = release / "cpapp-b.bin"
        out_ospi = release / "cpapp-b.ospi-bswap16.bin"
        img15.rename(out15)
        img3.rename(out3)
        img8.rename(out8)
        shutil.copyfile(av_cam, out_av)
        shutil.copyfile(cpapp, out_cp)
        shutil.copyfile(cpapp_ospi, out_ospi)

        rows = [
            dict(file=out15.name, partition="nflasha15", bytes=out15.stat().st_size, sha256=sha(out15)),
            dict(file=out3.name, partition="nflasha3", bytes=out3.stat().st_size, sha256=sha(out3)),
            dict(file=out_av.name, partition="nflasha3:/system/av-cam.bin", bytes=out_av.stat().st_size, sha256=sha(out_av)),
            dict(file=out8.name, partition="nflasha8", bytes=out8.stat().st_size, sha256=sha(out8)),
            dict(file=out_ospi.name, partition="cetus-ospi-nor@0x200000", bytes=out_ospi.stat().st_size, sha256=sha(out_ospi)),
            dict(file=out_cp.name, partition="cpapp-logical", bytes=out_cp.stat().st_size, sha256=sha(out_cp)),
        ]
        meta = {
            "target": manifest["target"],
            "source_commit": manifest.get("source_commit"),
            "profile": "full-custom-open-gate-c30",
            "experimental_open_gate": True,
            "lens_unlock": True,
            "lens_unlock_profile": "route2+l1+e1+c5r+p1+m4-1d+m4-34+m4-34-fb+m4-34-fb2+c30",
            "images": rows,
            "ap_base_sha256": BASE_SHA,
            "nflasha3_base_sha256": STOCK_NFLASHA3_SHA,
            "appfw_sha256": manifest["appFw"]["sha256_out"],
            "libmpr_sha256": manifest["libmpr"]["sha256_out"],
            "avcam_sha256": manifest["avcam"]["sha256_out"],
            "cpapp_sha256": manifest["cpapp"]["sha256_out"],
            "cp_build_id": manifest["cpapp"]["build_id"],
            "verified_uxc": len(banks),
            "updated_nflasha15_paths": updated_paths,
            **pilot_metadata(pilot),
            "cp_record": manifest["cp_record"],
            "e2fsck_fn_exit": 0,
            "fsck_vfat_nflasha3_exit": 0,
            "fsck_vfat_nflasha8_exit": 0,
            "required_partitions": ["nflasha15", "nflasha3", "nflasha8", "cetus-ospi-nor"],
            "cp_partition_role": "nflasha8 is FAT staging only; physical CP boots from Cetus OSPI-NOR",
            "camera_tested": False,
        }
        (release / "images.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        (release / "SHA256SUMS.txt").write_text(
            "".join(f"{r['sha256']}  {r['file']}\n" for r in rows), encoding="utf-8"
        )
        shutil.copyfile(src / "build-manifest.json", release / "component-manifest.json")
        release.rename(dst)
        print(json.dumps(meta, indent=2), flush=True)
        return meta


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("components_dir", type=Path, help="Output directory from build_a9m3_combined.py --full-custom")
    ap.add_argument("release_dir", type=Path, help="New destination directory for flashable partition images")
    args = ap.parse_args()
    package(args.components_dir, args.release_dir)
