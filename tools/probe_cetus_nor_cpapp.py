#!/usr/bin/env python3
"""Read-only probe: which cpapp-b.bin does Cetus OSPI-NOR actually hold?

Why: the running CP program is loaded from Cetus OSPI-NOR at 0x00200000, not
from eMMC nflasha8:/cp/cpapp-b.bin (see a9m3-looks-port/analysis/
CP_LOAD_PATH_FINDING.md). Writing the FAT file cannot show which CP runs.

This probe reads the union of sectors that differ between the stock image and
each candidate, then reports which candidate (if any) matches the live bytes.
It never erases, writes, stages, or runs the dry-run self-test.

    python tools/probe_cetus_nor_cpapp.py \
        --candidate a2eb1ce=.../a2eb1ce/cp/cpapp-b.bin \
        --candidate combined=.../a9m3-combined/cp/cpapp-b.bin

Leaves the camera in the fastboot-nor payload; run `fastboot reboot` after.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import flash_cetus_nor as nor  # noqa: E402

FW = HERE.parent
DEFAULT_STOCK = nor.STOCK_CPAPP
DEFAULT_CANDIDATES = {
    "a2eb1ce": FW / "output/research/photo-look-components/a2eb1ce/cp/cpapp-b.bin",
    "634175c": FW / "output/research/photo-look-components/634175c/cp/cpapp-b.bin",
    "combined": FW / "output/a9m3-combined/cp/cpapp-b.bin",
}


def load(label: str, path: Path) -> bytes:
    if not path.is_file():
        raise SystemExit(f"[!] {label}: missing {path}")
    data = path.read_bytes()
    if len(data) != nor.STOCK_CPAPP.stat().st_size:
        raise SystemExit(f"[!] {label}: unexpected length {len(data)}")
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--candidate", action="append", default=[],
                    metavar="LABEL=PATH", help="extra candidate cpapp-b.bin")
    ap.add_argument("--no-defaults", action="store_true",
                    help="only use --candidate entries")
    ap.add_argument("--attempts", type=int, default=10)
    args = ap.parse_args()

    stock = DEFAULT_STOCK.read_bytes()
    cands: dict[str, bytes] = {}
    if not args.no_defaults:
        for label, path in DEFAULT_CANDIDATES.items():
            cands[label] = load(label, path)
    for spec in args.candidate:
        label, _, p = spec.partition("=")
        cands[label] = load(label, Path(p))

    # Union of sectors that differ from stock in at least one candidate.
    offsets: set[int] = set()
    for data in cands.values():
        for rel in nor.compute_dirty_sectors(stock, data):
            offsets.add(rel)
    ordered = sorted(offsets)
    print(f"[*] {len(cands)} candidate(s), {len(ordered)} sector(s) to read")

    if not nor.enter_nor_fastboot(args.attempts):
        return 1
    nor.check_cetus_and_jedec()

    matches = {label: 0 for label in cands}
    stock_hits = 0
    rows = []
    for rel in ordered:
        live = nor.read_nor_sector(nor.CPAPP_NOR_BASE + rel)
        hit = []
        if live == nor.bswap16(stock[rel:rel + nor.SECTOR_SIZE]):
            stock_hits += 1
            hit.append("stock")
        for label, data in cands.items():
            want = nor.bswap16(data[rel:rel + nor.SECTOR_SIZE])
            if live == want:
                matches[label] += 1
                hit.append(label)
        rows.append((nor.CPAPP_NOR_BASE + rel, nor.sha256_bytes(live)[:16],
                     ",".join(hit) if hit else "NO-MATCH"))
        print(f"  {rows[-1][0]:#010x}  sha={rows[-1][1]}  {rows[-1][2]}")

    print("\n=== summary ===")
    print(f"stock 4.00      : {stock_hits}/{len(ordered)} sectors match")
    for label in cands:
        print(f"{label:<15} : {matches[label]}/{len(ordered)} sectors match")

    print("\n[*] camera left in fastboot-nor payload (no writes performed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())