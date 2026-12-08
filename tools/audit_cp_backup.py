"""Compare the archived ILCE-9M3 4.00 CP program and saved sectors offline."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT.parent / "a9m3-unbrick/backups/nor_full_64M.bin"
SECTORS = ROOT / "output/pre-clut-backup/cetus-nor-dirty"
STOCK = ROOT.parent / "unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin"
STOCK_SHA256 = "5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe"
ARCHIVE_SIZE, START, LENGTH, SECTOR = 64 << 20, 0x200000, 20872312, 4096


def regular(path, size):
    if not path.is_file() or path.stat().st_size != size:
        raise ValueError(f"expected a regular {size}-byte file: {path}")
    return path


def audit(archive, stock, sectors):
    regular(archive, ARCHIVE_SIZE)
    regular(stock, LENGTH)
    with stock.open("rb") as inp:
        reference = hashlib.sha256()
        for block in iter(lambda: inp.read(1 << 20), b""):
            reference.update(block)
        stock_sha = reference.hexdigest()
    if stock_sha != STOCK_SHA256:
        raise ValueError("reference file does not match factory ILCE-9M3 4.00 CP")
    # The full archive and per-sector backups contain raw storage-order bytes.
    # Only the CP interval is normalized; sector comparisons use the raw bytes.
    digest = hashlib.sha256()
    with archive.open("rb") as src:
        src.seek(START)
        remaining = LENGTH
        while remaining:
            block = src.read(min(1 << 20, remaining))
            if not block or len(block) % 2:
                raise ValueError("truncated CP interval")
            words = bytearray(len(block))
            words[::2], words[1::2] = block[1::2], block[::2]
            digest.update(words)
            remaining -= len(block)
        paths = sorted(sectors.glob("nor_*.bin"))
        if not paths:
            raise ValueError("no saved pre-write sectors")
        seen, matched = set(), 0
        for p in paths:
            name = re.fullmatch(r"nor_([0-9a-fA-F]{8})[.]bin", p.name)
            if not name:
                raise ValueError(f"invalid sector filename: {p.name}")
            offset = int(name[1], 16)
            if offset in seen or offset % SECTOR or not START <= offset < START + LENGTH:
                raise ValueError(f"duplicate or invalid CP sector: {p.name}")
            seen.add(offset)
            src.seek(offset)
            matched += src.read(SECTOR) == regular(p, SECTOR).read_bytes()
    digest = digest.hexdigest()
    return {"scope": "archived files only", "archive_bytes": ARCHIVE_SIZE,
            "cp_bytes": LENGTH, "archived_cp_sha256": digest,
            "factory_sha256": stock_sha, "factory_match": digest == stock_sha,
            "saved_sectors": len(paths), "matching_sectors": matched}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=ARCHIVE)
    parser.add_argument("--stock", type=Path, default=STOCK)
    parser.add_argument("--sectors", type=Path, default=SECTORS)
    args = parser.parse_args()
    try:
        result = audit(args.archive, args.stock, args.sectors)
    except (OSError, ValueError) as e:
        print(e, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return int(not (result["factory_match"] and result["saved_sectors"] == result["matching_sectors"]))


if __name__ == "__main__":
    sys.exit(main())
