#!/usr/bin/env python3
"""Verify (and optionally repair) the whole Cetus OSPI-NOR CP region against one
cpapp-b.bin image, comparing EVERY sector that differs from stock.

Why this exists: `flash_cetus_nor.py` only visits sectors in the *target's*
stock-diff list. Reverting from a build that touched MORE sectors (e.g. tier-b ->
tier-a) leaves the extra sectors stale, and the tool reports "verified 21/21".

This script reads all stock-diff sectors of the target image (default) plus an
optional extra list, compares the live NOR bytes to `bswap16(image[slice])`, and
with --write repairs only the sectors that differ.

    python tools/verify_nor_matches_cpapp.py --custom <cpapp-b.bin>
    python tools/verify_nor_matches_cpapp.py --custom <cpapp-b.bin> --write --reboot
    python tools/verify_nor_matches_cpapp.py --custom X --extra 0x00548000

Read-only unless --write. Never touches 0x000000-0x1FFFFF.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import flash_cetus_nor as nor  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--custom", required=True, help="cpapp-b.bin (plain, not bswap16)")
    ap.add_argument("--extra", action="append", default=[],
                    help="extra NOR sector offsets to check, e.g. 0x00548000")
    ap.add_argument("--write", action="store_true", help="repair mismatching sectors")
    ap.add_argument("--reboot", action="store_true", help="reboot after a clean fix")
    ap.add_argument("--skip-self-test", action="store_true")
    ap.add_argument("--attempts", type=int, default=10)
    args = ap.parse_args()

    image = Path(args.custom).read_bytes()
    stock = nor.STOCK_CPAPP.read_bytes()
    if len(image) != len(stock):
        raise SystemExit("[!] image length differs from stock cpapp")

    rels = set(nor.compute_dirty_sectors(stock, image))
    for e in args.extra:
        rels.add(int(e, 16) - nor.CPAPP_NOR_BASE)
    rels = sorted(r for r in rels if r >= 0)

    print(f"[*] {len(rels)} sector(s) to compare against {Path(args.custom).name}")

    if not nor.enter_nor_fastboot(args.attempts):
        return 1
    nor.check_cetus_and_jedec()
    if args.write and not args.skip_self_test:
        nor.run_dry_run_self_test()

    bad = []
    for rel in rels:
        off = nor.CPAPP_NOR_BASE + rel
        want = nor.bswap16(image[rel:rel + nor.SECTOR_SIZE])
        live = nor.read_nor_sector(off)
        ok = live == want
        print(f"  {off:#010x}  {'MATCH' if ok else 'DIFF '}  live={nor.sha256_bytes(live)[:16]}")
        if not ok:
            bad.append((off, live, want))

    if not bad:
        print(f"[+] all {len(rels)} sector(s) match the image")
        if args.reboot:
            nor.fb("reboot", timeout=60)
            print("[+] reboot sent")
        return 0

    print(f"[!] {len(bad)} sector(s) differ")
    if not args.write:
        print("[*] read-only run; pass --write to repair")
        return 1

    for off, live, want in bad:
        bak = nor.BACKUP_DIR / f"nor_{off:08x}.bin"
        nor.BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        if not bak.exists():
            bak.write_bytes(live)
        print(f"[*] writing {off:#010x} (backup {bak.name})")
        nor.write_and_verify_nor_sector(off, want)
        if nor.read_nor_sector(off) != want:
            raise SystemExit(f"[!] readback mismatch at {off:#x}")
    print(f"[+] repaired {len(bad)} sector(s)")

    # final full re-check
    for rel in rels:
        off = nor.CPAPP_NOR_BASE + rel
        if nor.read_nor_sector(off) != nor.bswap16(image[rel:rel + nor.SECTOR_SIZE]):
            raise SystemExit(f"[!] post-repair mismatch at {off:#x}")
    print(f"[+] verified all {len(rels)} sector(s) after repair")
    if args.reboot:
        nor.fb("reboot", timeout=60)
        print("[+] reboot sent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
