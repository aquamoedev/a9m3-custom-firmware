#!/usr/bin/env python3
"""Independent, on-disk verifier for the four lens-burst CP/OSPI-NOR test packages.

This is deliberately separate from ``build_lens_burst_test_packages.verify_package``:
it re-reads only what is on disk and recomputes every claim from the read-only
reference images, so a stale or hand-edited package cannot pass by trusting its
own manifest. It is 100% offline (no camera, fastboot, SSH, or network).

Checks per package ``<root>/<tier>``:

* ``cpapp-b.bin`` is exactly ``CP_SIZE`` bytes and its halfword-swapped form equals
  ``cpapp-b.ospi-bswap16.bin`` (``bswap16`` is an involution);
* every exported ``nor_<hex8>.bin`` sector is 4 KiB and equals the matching slice
  of the swapped payload at raw OSPI offset ``0x00200000``;
* the exported dirty-sector file *set* equals the sector set recomputed from the
  on-disk ``cpapp-b.bin`` versus the read-only Custom-LUT base and stock images;
* every ``SHA256SUMS.txt`` entry matches the file bytes and covers every artifact;
* the embedded Custom-LUT ``BUILD_ID`` is present and byte-identical;
* the tier's exact patch bytes are present at each declared VA;
* the manifest reports ``hardware_ready == false`` and the expected changed-byte
  / dirty-sector counts;
* no tier patch overlaps the stock-vs-Custom-LUT diff (zero-overlap).

Run::

    ..\\a9m3-looks-port\\.venv\\Scripts\\python.exe -B \\
        tools/verify_lens_burst_test_packages.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

import build_lens_burst_test_packages as b  # noqa: E402

SECTOR = b.SECTOR_SIZE
OSPI = b.OSPI_CP_OFFSET
EXPECTED = {
    b.TIER_A: {"changed": 1, "sectors": ["nor_00c27000.bin"]},
    b.TIER_B: {"changed": 3, "sectors": ["nor_00548000.bin", "nor_00c27000.bin"]},
    b.TIER_C1: {"changed": 4, "sectors": ["nor_00c27000.bin"]},
    b.TIER_C2: {"changed": 5, "sectors": ["nor_00c20000.bin", "nor_00c27000.bin"]},
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def bswap16(data: bytes) -> bytes:
    if len(data) % 2:
        raise ValueError("odd length")
    out = bytearray(len(data))
    out[0::2], out[1::2] = data[1::2], data[0::2]
    return bytes(out)


def _sector_names(ref: bytes, img: bytes) -> list[str]:
    names = []
    for off in range(0, len(ref), SECTOR):
        if ref[off:off + SECTOR] != img[off:off + SECTOR]:
            names.append(f"nor_{OSPI + off:08x}.bin")
    return names


def verify_package(pkg: Path, base: bytes, stock: bytes, custom_diff: set[int]) -> dict:
    tier = pkg.name
    fail = []
    cp = (pkg / "cpapp-b.bin").read_bytes()
    ospi = (pkg / "cpapp-b.ospi-bswap16.bin").read_bytes()
    if len(cp) != b.CP_SIZE:
        fail.append(f"cpapp-b.bin size {len(cp)} != {b.CP_SIZE}")
    if len(ospi) != b.CP_SIZE:
        fail.append(f"ospi size {len(ospi)} != {b.CP_SIZE}")
    if bswap16(cp) != ospi:
        fail.append("bswap16(cpapp-b.bin) != ospi payload")

    # BUILD_ID present + preserved in the on-disk image.
    if cp[b.BUILD_ID_OFFSET:b.BUILD_ID_OFFSET + 16].hex() != b.EXPECTED_BUILD_ID:
        fail.append("BUILD_ID missing/altered at 0x10100")

    # Exact patch bytes at each declared VA.
    for p in b.TIERS[tier]["patches"]:
        off = p["va"] - b.CP_LOAD_BASE
        want = bytes.fromhex(p["patched"])
        if cp[off:off + len(want)] != want:
            fail.append(f"patch {p['name']} not applied at {p['va']:#x}")

    # Zero overlap of patch offsets with the stock-vs-Custom-LUT diff.
    overlap = custom_diff & b.patch_offsets(tier)
    if overlap:
        fail.append(f"patch overlaps Custom-LUT diff at {sorted(overlap)}")

    # On-disk dirty sectors recomputed from the actual image.
    rec_custom = _sector_names(base, cp)
    rec_stock = _sector_names(stock, cp)
    changed_custom = len(b.diff_offsets(base, cp))
    changed_stock = len(b.diff_offsets(stock, cp))
    got_custom = sorted(f.name for f in (pkg / "nor-delta-vs-custom-lut").glob("nor_*.bin"))
    got_stock = sorted(f.name for f in (pkg / "nor-delta-vs-stock").glob("nor_*.bin"))
    if sorted(rec_custom) != got_custom:
        fail.append(f"custom-lut sector set {got_custom} != recomputed {sorted(rec_custom)}")
    if sorted(rec_stock) != got_stock:
        fail.append(f"stock sector set {got_stock} != recomputed {sorted(rec_stock)}")

    # Each exported sector must equal the swapped payload slice.
    for sub in ("nor-delta-vs-custom-lut", "nor-delta-vs-stock"):
        for f in sorted((pkg / sub).glob("nor_*.bin")):
            data = f.read_bytes()
            if len(data) != SECTOR:
                fail.append(f"{sub}/{f.name} not 4 KiB")
                continue
            nor_off = int(f.stem[4:], 16)
            cp_off = nor_off - OSPI
            if ospi[cp_off:cp_off + SECTOR] != data:
                fail.append(f"{sub}/{f.name} != ospi slice")

    # SHA256SUMS.txt must match on-disk bytes and cover every artifact.
    sums = {}
    for line in (pkg / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        if line.strip():
            d, rel = line.split("  ", 1)
            sums[rel] = d
    artifacts = set()
    for path in b._iter_artifacts(pkg):
        rel = path.relative_to(pkg).as_posix()
        artifacts.add(rel)
        if rel not in sums:
            fail.append(f"SHA256SUMS missing {rel}")
        elif sha256(path.read_bytes()) != sums[rel]:
            fail.append(f"SHA256SUMS mismatch {rel}")
    if artifacts != set(sums):
        fail.append("SHA256SUMS lists files not on disk")

    # Manifest declared facts.
    man = json.loads((pkg / "manifest.json").read_text(encoding="utf-8"))
    if man.get("hardware_ready") is not False:
        fail.append("manifest hardware_ready is not false")
    exp = EXPECTED[tier]
    if man["diff_vs_custom_lut"]["changed_byte_count"] != exp["changed"]:
        fail.append("manifest changed-byte count wrong")
    if changed_custom != exp["changed"]:
        fail.append(f"on-disk changed bytes {changed_custom} != {exp['changed']}")
    if changed_stock != man["diff_vs_stock"]["changed_byte_count"]:
        fail.append("manifest stock changed-byte count wrong")
    declared = sorted(Path(x).name for x in man["diff_vs_custom_lut"]["nor_sector_files"])
    if declared != exp["sectors"]:
        fail.append(f"manifest nor_sector_files {declared} != {exp['sectors']}")

    return {
        "tier": tier,
        "passed": not fail,
        "failures": fail,
        "cpapp_sha256": sha256(cp),
        "ospi_sha256": sha256(ospi),
        "changed_bytes_vs_custom": changed_custom,
        "changed_bytes_vs_stock": changed_stock,
        "dirty_sectors_vs_custom": rec_custom,
        "dirty_sectors_vs_stock_count": len(rec_stock),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=b.ALLOWED_ROOT,
                    help="packages root (default output/lens-burst-test-packages)")
    args = ap.parse_args(argv)
    root = args.root.resolve()
    base = b.CUSTOM_LUT_CP.read_bytes()
    stock = b.STOCK_CP.read_bytes()
    b.validate_custom_lut(base)
    b.validate_stock(stock)
    custom_diff = set(b.diff_offsets(stock, base))
    rows = []
    ok = True
    for tier in b.TIER_ORDER:
        pkg = root / tier
        if not pkg.is_dir():
            rows.append({"tier": tier, "passed": False, "failures": ["missing package dir"]})
            ok = False
            continue
        r = verify_package(pkg, base, stock, custom_diff)
        rows.append(r)
        ok = ok and r["passed"]
    result = {"root": str(root), "all_passed": ok, "packages": rows}
    print(json.dumps(result, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
