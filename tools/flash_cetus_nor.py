#!/usr/bin/env python3
"""Guarded Cetus OSPI-NOR Dirty-Sector Updater for Sony A9M3 (ILCE-9M3, 4.00).

Why this exists:
  Sony A9M3 Cetus CP boots cpapp-b.bin from Cetus's dedicated 64 MiB OSPI-NOR
  flash at raw offset 0x00200000 (bswap16 halfword order from DDR octal mode),
  NOT from eMMC nflasha8:/cpapp-b.bin.

Hard Safety Guardrails:
  1. First 2 MiB (0x00000000..0x001FFFFF: EXBL/DGU/LdrBkup/loader_nor/MIS) is
     hard-blocked in BOTH host script AND Mira fastboot.c AND Cetus ospi.c.
  2. Verifies JEDEC ID (Micron 2C 5B 1A or Macronix C2 80 3A) and byte-exact
     bswap16 alignment at 0x00200000 before any write.
  3. Only plan is offline. The dry-run self-test writes and erases an
     initially blank sector at 0x03FF0000. Do not use it as an offline check.
  4. Snapshot the union of target, known previous and historical sectors.
  5. Verify the entire union before reboot. Rollback restores pre-session bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

HERE = Path(__file__).resolve().parent
FW_DIR = HERE.parent
ROOT = FW_DIR.parent

FASTBOOT_EXE = ROOT / "a9m3-unbrick" / "tools" / "platform-tools" / "fastboot.exe"
PUSH_SCRIPT  = ROOT / "a9m3-unbrick" / "push_payload_win.py"
VENV_PYTHON  = ROOT / "a9m3-looks-port" / ".venv" / "Scripts" / "python.exe"
NOR_PAYLOAD  = FW_DIR / "build" / "fastboot-nor" / "build" / "fastboot.bin"

STOCK_CPAPP  = (
    ROOT / "unpacked" / "a9m3_fw" / "firmware.tar_unpacked" /
    "0700_part_image" / "dev" / "nflasha8_unpacked" / "cpapp-b.bin"
)
CUSTOM_CPAPP = FW_DIR / "output" / "a9m3-combined" / "cp" / "cpapp-b.bin"
BACKUP_DIR   = FW_DIR / "output" / "pre-clut-backup" / "cetus-nor-dirty"

CPAPP_NOR_BASE    = 0x00200000
NOR_PROTECTED_END = 0x00200000
NOR_FLASH_SIZE    = 0x04000000
DRYRUN_OFFSET     = 0x03FF0000
SECTOR_SIZE       = 0x1000

CPAPP_SIZE = 20_872_312
STOCK_SHA256 = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
SESSION_ROOT = FW_DIR / 'output/cetus-nor-backups'
LEDGER_PATH = FW_DIR / 'output/cetus-nor-state/touched-sectors.json'

ALLOWED_JEDEC = {
    (0x2C, 0x5B, 0x1A): "Micron MT35XU512ABA (64 MiB Octal NOR)",
    (0xC2, 0x80, 0x3A): "Macronix MX25UM51245G (64 MiB Octal NOR)",
}


def bswap16(data: bytes) -> bytes:
    if len(data) & 1:
        raise ValueError("bswap16 requires even length")
    out = bytearray(len(data))
    out[0::2] = data[1::2]
    out[1::2] = data[0::2]
    return bytes(out)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fb(*args: str, timeout: int = 120) -> tuple[int, str]:
    proc = subprocess.run(
        [str(FASTBOOT_EXE), *args],
        capture_output=True, text=False, timeout=timeout,
    )
    out = (proc.stdout + proc.stderr).decode("utf-8", "replace")
    return proc.returncode, out


def device_present() -> bool:
    _, out = fb("devices", timeout=20)
    return "fastboot" in out


def enter_nor_fastboot(attempts: int = 10) -> bool:
    """Push our guarded fastboot-nor payload via RP2040 and confirm fastboot UP."""
    if not NOR_PAYLOAD.exists():
        raise SystemExit(f"[!] fastboot-nor payload not built: {NOR_PAYLOAD}")
    if device_present():
        # Verify the running payload actually supports `oem cetus norwrite:`!
        _, out = fb("oem", "cetus", "norerase:0", timeout=20)
        if "bad norerase offset" in out:
            print("[*] fastboot-nor payload already active and verified")
            return True
        print("[!] Standard fastboot is active (without norwrite); please power-cycle/reset camera or run enter after reset.")
        return False

    py = str(VENV_PYTHON if VENV_PYTHON.exists() else sys.executable)
    for attempt in range(1, attempts + 1):
        print(f"[*] pushing fastboot-nor payload (attempt {attempt}/{attempts})...", flush=True)
        r = subprocess.run(
            [py, str(PUSH_SCRIPT), str(NOR_PAYLOAD),
             "--expect", "[mira] fastboot ready", "--expect-timeout", "15"],
            capture_output=True, text=False, timeout=180,
        )
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        if "fastboot ready" in out:
            for _ in range(10):
                if device_present():
                    _, chk = fb("oem", "cetus", "norerase:0", timeout=20)
                    if "bad norerase offset" in chk:
                        print("[+] FASTBOOT-NOR UP and verified!")
                        return True
                time.sleep(1)
        print(f"[!] attempt {attempt} failed: {out.strip()[-200:]}")
        time.sleep(2)
    return False


def check_cetus_and_jedec() -> tuple[int, int, int]:
    """Verify Cetus monitor payload is up and JEDEC ID is a supported 64 MiB flash."""
    _, state = fb("oem", "cetus", timeout=30)
    print(f"[*] oem cetus:\n    " + "\n    ".join(state.strip().splitlines()))
    rc, out = fb("oem", "cetus", "norcmd:9f:3", timeout=30)
    if rc != 0 or "OKAY" not in out:
        raise RuntimeError(f"JEDEC RDID failed: {out.strip()}")
    # Parse "(bootloader) 2c 5b 1a"
    hex_bytes: list[int] = []
    for line in out.splitlines():
        if "(bootloader)" in line:
            toks = line.split("(bootloader)", 1)[1].strip().split()
            if len(toks) >= 3:
                try:
                    hex_bytes = [int(t, 16) for t in toks[:3]]
                    break
                except ValueError:
                    pass
    if len(hex_bytes) != 3:
        raise RuntimeError(f"Could not parse JEDEC ID from:\n{out}")
    jedec = (hex_bytes[0], hex_bytes[1], hex_bytes[2])
    name = ALLOWED_JEDEC.get(jedec)
    if not name:
        raise RuntimeError(f"Unsupported JEDEC ID {jedec!r}; refusing to write!")
    print(f"[+] JEDEC ID: {jedec[0]:02X} {jedec[1]:02X} {jedec[2]:02X} -> {name}")
    return jedec


def read_nor_sector(offset: int) -> bytes:
    """Read exact 4096 bytes from Cetus OSPI-NOR via dumpnor + get_staged."""
    if offset < 0 or offset + SECTOR_SIZE > NOR_FLASH_SIZE or (offset & 0xFFF):
        raise ValueError(f"Invalid NOR read offset {offset:#x}")
    rc, out = fb("oem", "cetus", f"dumpnor:{offset:x}:{SECTOR_SIZE:x}", timeout=30)
    if rc != 0 or "OKAY" not in out:
        raise RuntimeError(f"dumpnor {offset:#x} failed: {out.strip()}")
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tf:
        tmp = Path(tf.name)
    try:
        rc, out = fb("get_staged", str(tmp), timeout=60)
        if rc != 0 or not tmp.exists() or tmp.stat().st_size != SECTOR_SIZE:
            raise RuntimeError(f"get_staged {offset:#x} failed: {out.strip()}")
        return tmp.read_bytes()
    finally:
        if tmp.exists():
            tmp.unlink()


def erase_nor_sector(offset: int) -> None:
    if offset < NOR_PROTECTED_END or offset + SECTOR_SIZE > NOR_FLASH_SIZE or (offset & 0xFFF):
        raise ValueError(f"BLOCKED: erase offset {offset:#x} outside [0x200000, 0x4000000)")
    rc, out = fb("oem", "cetus", f"norerase:{offset:x}", timeout=30)
    if rc != 0 or "OKAY" not in out:
        raise RuntimeError(f"norerase {offset:#x} failed: {out.strip()}")


def write_and_verify_nor_sector(offset: int, raw_4k: bytes) -> None:
    if len(raw_4k) != SECTOR_SIZE:
        raise ValueError(f"Expected 4096 B, got {len(raw_4k)}")
    if offset < NOR_PROTECTED_END or offset + SECTOR_SIZE > NOR_FLASH_SIZE or (offset & 0xFFF):
        raise ValueError(f"BLOCKED: write offset {offset:#x} outside [0x200000, 0x4000000)")
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tf:
        tf.write(raw_4k)
        tmp = Path(tf.name)
    try:
        rc, out = fb("stage", str(tmp), timeout=30)
        if rc != 0 or "OKAY" not in out:
            raise RuntimeError(f"fastboot stage failed: {out.strip()}")
    finally:
        if tmp.exists():
            tmp.unlink()

    rc, out = fb("oem", "cetus", f"norwrite:{offset:x}", timeout=60)
    if rc != 0 or "OKAY" not in out:
        raise RuntimeError(f"norwrite {offset:#x} failed: {out.strip()}")

    # Mandatory host-side SHA-256 readback verify!
    got = read_nor_sector(offset)
    if got != raw_4k:
        raise RuntimeError(
            f"HOST READBACK MISMATCH @ {offset:#x}: "
            f"expected {sha256_bytes(raw_4k)[:16]}, got {sha256_bytes(got)[:16]}"
        )


def run_dry_run_self_test() -> None:
    """Physical write/verify/erase self-test on empty 0x03FF0000 before touching 0x200000+."""
    print(f"\n[*] === MANDATORY DRY-RUN SELF-TEST @ {DRYRUN_OFFSET:#x} ===")
    ff = b"\xff" * SECTOR_SIZE
    orig = read_nor_sector(DRYRUN_OFFSET)
    if orig != ff:
        raise RuntimeError(f"Dry-run sector {DRYRUN_OFFSET:#x} is NOT empty 0xFF! Aborting safely.")
    print(f"  [1/4] Verified {DRYRUN_OFFSET:#x} is erased 0xFF")

    # Deterministic 4 KiB pattern covering all byte/halfword patterns
    pattern = bytearray()
    seed = b"A9M3-OSPI-DRYRUN-V1"
    while len(pattern) < SECTOR_SIZE:
        seed = hashlib.sha256(seed).digest()
        pattern.extend(seed)
    pat_bytes = bytes(pattern[:SECTOR_SIZE])

    write_and_verify_nor_sector(DRYRUN_OFFSET, pat_bytes)
    print(f"  [2/4] Wrote & SHA-256 verified 4 KiB pattern ({sha256_bytes(pat_bytes)[:16]}...)")

    erase_nor_sector(DRYRUN_OFFSET)
    print(f"  [3/4] Erased {DRYRUN_OFFSET:#x} back to 0xFF")

    after = read_nor_sector(DRYRUN_OFFSET)
    if after != ff:
        raise RuntimeError(f"Post-erase check @ {DRYRUN_OFFSET:#x} NOT all 0xFF! Aborting safely.")
    print(f"  [4/4] Verified {DRYRUN_OFFSET:#x} restored 100% to 0xFF -> DRY-RUN PASSED!\n")


def compute_dirty_sectors(stock_bytes: bytes, custom_bytes: bytes) -> list[int]:
    if len(stock_bytes) != len(custom_bytes):
        raise ValueError(f"cpapp-b.bin length mismatch: {len(stock_bytes)} vs {len(custom_bytes)}")
    dirty: list[int] = []
    for rel in range(0, len(stock_bytes), SECTOR_SIZE):
        if stock_bytes[rel:rel + SECTOR_SIZE] != custom_bytes[rel:rel + SECTOR_SIZE]:
            dirty.append(rel)
    return dirty


def cmd_enter(args: argparse.Namespace) -> int:
    if not enter_nor_fastboot(args.attempts):
        return 1
    check_cetus_and_jedec()
    return 0


def cmd_dry_run(args: argparse.Namespace) -> int:
    if not enter_nor_fastboot(args.attempts):
        return 1
    check_cetus_and_jedec()
    run_dry_run_self_test()
    return 0


def _offset(value: int, length: int) -> int:
    """Validate absolute NOR sector starts, including the partial final sector."""
    if (type(value) is not int or value % SECTOR_SIZE or
            not CPAPP_NOR_BASE <= value < CPAPP_NOR_BASE + length or
            value + SECTOR_SIZE > NOR_FLASH_SIZE):
        raise ValueError(f"Invalid absolute CP NOR sector: {value!r}")
    return value


def compute_union_dirty_sectors(stock, target, previous_images=(), extra_nor_offsets=(),
                                ledger_nor_offsets=()) -> list[int]:
    """Return sorted CP-relative offsets. Extra and ledger offsets are absolute."""
    if not 0 < len(stock) <= NOR_FLASH_SIZE - CPAPP_NOR_BASE:
        raise ValueError("Invalid CP region size")
    rels = set(compute_dirty_sectors(stock, target))
    for previous in previous_images:
        rels.update(compute_dirty_sectors(stock, previous))
        rels.update(compute_dirty_sectors(previous, target))
    for off in (*extra_nor_offsets, *ledger_nor_offsets):
        rels.add(_offset(off, len(stock)) - CPAPP_NOR_BASE)
    for rel in rels:
        _offset(CPAPP_NOR_BASE + rel, len(stock))
    return sorted(rels)


def order_sectors_for_write(rels, reverse_trampoline=False) -> list[int]:
    """Install the low region first. Detach higher redirects first on undo."""
    offsets = set()
    for rel in rels:
        if type(rel) is not int:
            raise ValueError("Sector offsets must be integers")
        _offset(CPAPP_NOR_BASE + rel, CPAPP_SIZE)
        offsets.add(rel)
    return sorted(offsets, key=lambda rel: ((rel < 0x20000) if reverse_trampoline else
                                            (rel >= 0x20000), rel))


def _image(path: Path) -> bytes:
    data = path.read_bytes()
    if len(data) != CPAPP_SIZE:
        raise ValueError(f"{path}: expected {CPAPP_SIZE} bytes, got {len(data)}")
    return data


def _stock() -> bytes:
    data = _image(STOCK_CPAPP)
    if sha256_bytes(data) != STOCK_SHA256:
        raise ValueError("Wrong stock CP SHA-256, expected Sony ILCE-9M3 4.00")
    return data


def _utc() -> str:
    return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')


def _sync_dir(path: Path) -> None:
    if os.name == 'posix':
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as fp:
        tmp = Path(fp.name)
        try:
            fp.write(data)
            fp.flush()
            os.fsync(fp.fileno())
        except BaseException:
            fp.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, path)
        _sync_dir(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def _checksum(obj: dict) -> str:
    # Detect accidental edits/truncation. This is not a signature.
    return sha256_bytes(json.dumps(obj, sort_keys=True, separators=(',', ':')).encode())


def _save_json(path: Path, obj: dict) -> None:
    payload = dict(obj, integrity_sha256=_checksum(obj))
    _atomic(path, (json.dumps(payload, indent=2) + '\n').encode())


def _unique_keys(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError('Duplicate JSON key')
    return obj


def _load_json(path: Path, kind: str) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'Expected regular file: {path}')
    obj = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_keys)
    if (not isinstance(obj, dict) or obj.get('schema') != kind or
            obj.get('stock_sha256') != STOCK_SHA256):
        raise ValueError(f'Wrong schema or stock identity in {path}')
    signature = obj.pop('integrity_sha256', None)
    if signature != _checksum(obj):
        raise ValueError(f'Corrupt JSON checksum in {path}')
    return obj


def _read_ledger(path: Path | None) -> set[int]:
    if path is None or (not path.exists() and not path.is_symlink()):
        return set()
    offsets = _load_json(path, 'cetus-touched-v1').get('touched_sectors')
    if not isinstance(offsets, list):
        raise ValueError('Missing touched_sectors in ledger')
    return {_offset(off, CPAPP_SIZE) for off in offsets}


def _reserve(path: Path | None, touched: set[int], off: int) -> None:
    # Write-ahead: even loss of power during the first erase must leave a trace.
    if path is None or off in touched:
        return
    touched.add(_offset(off, CPAPP_SIZE))
    _save_json(path, dict(schema='cetus-touched-v1', stock_sha256=STOCK_SHA256,
                          updated_utc=_utc(), touched_sectors=sorted(touched)))


def _ledger_path(args) -> Path | None:
    if getattr(args, 'no_ledger', False):
        return None
    path = Path(getattr(args, 'ledger_path', None) or LEDGER_PATH)
    if path.resolve().is_relative_to(BACKUP_DIR.resolve()):
        raise ValueError('The legacy backup directory cannot hold a writable ledger')
    return path


def _slice(image: bytes, rel: int) -> bytes:
    return image[rel:rel + SECTOR_SIZE]


def _diff_bytes(a: bytes, b: bytes) -> int:
    return sum(x != y for x, y in zip(a, b, strict=True))


@dataclass(repr=False)
class Plan:
    stock: bytes
    custom: bytes
    target: bytes
    previous: list[tuple[str, bytes]]
    ledger_path: Path | None
    ledger: set[int]
    order: list[int]
    reverse: bool

    def identities(self) -> dict:
        return dict(stock_sha256=STOCK_SHA256, custom_sha256=sha256_bytes(self.custom),
                    target_sha256=sha256_bytes(self.target),
                    previous=[dict(path=p, sha256=sha256_bytes(data)) for p, data in self.previous])

    def describe(self) -> dict:
        rows = []
        for rel in self.order:
            off = CPAPP_NOR_BASE + rel
            goal = _slice(self.target, rel)
            rows.append(dict(nor_offset=off, nor_hex=f'{off:#010x}', relative_offset=rel,
                             image_bytes=len(goal), stock_diff_bytes=_diff_bytes(_slice(self.stock, rel), goal),
                             custom_diff_bytes=_diff_bytes(_slice(self.custom, rel), goal),
                             previous_diff_bytes=[_diff_bytes(_slice(b, rel), goal) for _, b in self.previous],
                             in_ledger=off in self.ledger))
        order = [row['nor_offset'] for row in rows]
        return dict(**self.identities(), offline=True, sector_count=len(rows),
                    ledger_path=str(self.ledger_path) if self.ledger_path else None,
                    reverse_trampoline=self.reverse, union_nor_offsets=sorted(order),
                    write_order=order, sectors=rows)


def _plan(args) -> Plan:
    stock = _stock()
    restore = getattr(args, 'restore_stock', False) or getattr(args, 'target', '') == 'stock'
    custom_arg = getattr(args, 'custom', None)
    # For stock recovery the custom file denotes the outgoing image. A ledger
    # or explicit previous image also works when no default build exists.
    custom = (stock if restore and custom_arg is None and not CUSTOM_CPAPP.exists()
              else _image(Path(custom_arg or CUSTOM_CPAPP)))
    target = stock if restore else custom
    previous = [(str(p), _image(Path(p))) for p in getattr(args, 'previous', ())]
    swapped_header = bswap16(stock[:16])
    if any(img[:16] == swapped_header for img in (custom, *(b for _, b in previous))):
        raise ValueError('Expected logical cpapp-b.bin; received a bswap16 NOR payload')
    path = _ledger_path(args)
    ledger = _read_ledger(path)
    sources = [b for _, b in previous]
    if restore:
        sources.append(custom)
    rels = compute_union_dirty_sectors(stock, target, sources, getattr(args, 'extra_sector', ()), ledger)
    # Also detach first when retiring the known Tier D / Route 2 RX page on a
    # return to an unmodified 90632c7 pair, including a ledger-only recovery.
    retiring_rx = 0x11000 in rels and _slice(target, 0x11000) == _slice(stock, 0x11000)
    reverse = restore or getattr(args, 'reverse_trampoline', False) or retiring_rx
    return Plan(stock, custom, target, previous, path, ledger,
                order_sectors_for_write(rels, reverse), reverse)


def cmd_plan(args: argparse.Namespace) -> int:
    info = _plan(args).describe()
    if args.json:
        print(json.dumps(info, indent=2))
        return 0
    print(f"Offline plan: {info['sector_count']} sectors, target SHA-256 {info['target_sha256']}")
    print('Redirects first' if info['reverse_trampoline'] else 'Trampolines first')
    print('NOR offset  different bytes vs stock / custom / previous inputs (no live reads)')
    for row in info['sectors']:
        print(f"{row['nor_hex']}  {row['stock_diff_bytes']} / {row['custom_diff_bytes']} / "
              f"{row['previous_diff_bytes']}")
    return 0


def _read_sector(off: int) -> bytes:
    data = read_nor_sector(_offset(off, CPAPP_SIZE))
    if len(data) != SECTOR_SIZE:
        raise RuntimeError(f'Short read at {off:#010x}')
    return data


def _raw_target(image: bytes, rel: int, live: bytes) -> bytes:
    # The last 904 bytes of the final erase block belong outside cpapp-b.bin.
    portion = bswap16(_slice(image, rel))
    return portion + live[len(portion):]


def cmd_verify(args: argparse.Namespace) -> int:
    plan = _plan(args)
    if not plan.order:
        raise ValueError('Empty verification set: supply --previous, --extra-sector or ledger history')
    if not enter_nor_fastboot(args.attempts):
        return 1
    check_cetus_and_jedec()
    mismatches = 0
    candidates = [('stock', plan.stock), ('custom', plan.custom)] + [
        (f'previous[{i}]={p}', data) for i, (p, data) in enumerate(plan.previous)]
    for rel in plan.order:
        off = CPAPP_NOR_BASE + rel
        live = _read_sector(off)
        if live == _raw_target(plan.target, rel, live):
            result = 'MATCH'
        else:
            mismatches += 1
            hits = [label for label, img in candidates if live == _raw_target(img, rel, live)]
            result = 'DIFF matches=' + (', '.join(hits) or 'unknown')
        print(f'  {off:#010x} (rel {rel:#08x}): {result} sha={sha256_bytes(live)}')
    print(f'[*] Union verification: {mismatches}/{len(plan.order)} sectors differ')
    return int(bool(mismatches))


@contextmanager
def _writer_lock():
    """Serialize local writers. A process exit releases the OS lock."""
    SESSION_ROOT.mkdir(parents=True, exist_ok=True)
    with (SESSION_ROOT / '.writer.lock').open('a+b') as fp:
        fp.seek(0)
        if os.name == 'nt':
            import msvcrt
            msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fp, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def _filename(off: int) -> str:
    return f'nor_{off:08x}.bin'


def _jedec() -> str:
    jedec = check_cetus_and_jedec()
    if jedec not in ALLOWED_JEDEC:
        raise ValueError(f'Unsupported JEDEC: {jedec!r}')
    return bytes(jedec).hex()


def _snapshot(plan: Plan, jedec: str, tag: str) -> tuple[Path, dict, dict[int, bytes]]:
    utc = _utc()
    name = f'{utc}-{tag}-{uuid4().hex[:10]}'
    folder = SESSION_ROOT / name
    manifest = dict(schema='cetus-session-v1', utc=utc, tag=tag, jedec_id=jedec,
                    byte_order='raw-bswap16', cp_base=CPAPP_NOR_BASE, cp_size=CPAPP_SIZE,
                    sector_size=SECTOR_SIZE, sector_count=len(plan.order),
                    reverse_trampoline=plan.reverse, state='prepared', sectors=[], **plan.identities())
    desired = {}
    with tempfile.TemporaryDirectory(dir=SESSION_ROOT, prefix='.preparing-') as tmp:
        stage = Path(tmp)/'session'
        stage.mkdir()
        for rel in plan.order:
            off = CPAPP_NOR_BASE + rel
            before = _read_sector(off)
            if rel == 0 and not any(before == bswap16(data[:SECTOR_SIZE]) for data in
                                    (plan.stock, plan.custom, *(img for _, img in plan.previous))):
                raise RuntimeError('Unknown NOR base sector; check byte order and --previous')
            after = _raw_target(plan.target, rel, before)
            desired[off] = after
            filename = _filename(off)
            _atomic(stage/filename, before)
            if (stage/filename).read_bytes() != before:
                raise RuntimeError(f'Host backup mismatch at {off:#x}')
            manifest['sectors'].append(dict(nor_offset=off, file=filename,
                before_sha256=sha256_bytes(before), target_sha256=sha256_bytes(after),
                after_sha256=None, status='pending' if before != after else 'skipped'))
        _save_json(stage/'session-manifest.json', manifest)
        stage.rename(folder)
        _sync_dir(SESSION_ROOT)
    print(f'[+] Complete pre-write backup: {folder}', flush=True)
    # Keep the original write-once backup contract for the two legacy tools.
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    for row in manifest['sectors']:
        path = BACKUP_DIR / row['file']
        try:
            with path.open('xb') as fp:
                fp.write((folder/row['file']).read_bytes())
        except FileExistsError:
            pass
    return folder, manifest, desired


def _digest(value) -> bool:
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def _load_backup(folder: Path) -> tuple[dict, dict[int, bytes]]:
    """Validate the entire rollback input and retain immutable bytes before device entry."""
    manifest = _load_json(folder/'session-manifest.json', 'cetus-session-v1')
    rows = manifest.get('sectors')
    previous = manifest.get('previous')
    if (manifest.get('byte_order') != 'raw-bswap16' or manifest.get('cp_base') != CPAPP_NOR_BASE or
            manifest.get('sector_size') != SECTOR_SIZE or manifest.get('cp_size') != CPAPP_SIZE or
            manifest.get('jedec_id') not in {bytes(j).hex() for j in ALLOWED_JEDEC} or
            manifest.get('state') not in {'prepared', 'applying', 'verified'} or
            not _digest(manifest.get('target_sha256')) or not _digest(manifest.get('custom_sha256')) or
            not isinstance(previous, list) or not all(isinstance(item, dict) and _digest(item.get('sha256'))
                                                      for item in previous) or
            not isinstance(rows, list) or not rows or len(rows) != manifest.get('sector_count')):
        raise ValueError('Invalid backup identity, geometry or sector list')
    sectors = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('Invalid sector entry')
        off = _offset(row.get('nor_offset'), CPAPP_SIZE)
        name = _filename(off)
        if (off in sectors or row.get('file') != name or not _digest(row.get('before_sha256')) or
                not _digest(row.get('target_sha256')) or
                row.get('status') not in {'pending', 'writing', 'written', 'skipped'} or
                row.get('after_sha256') not in (None, row['target_sha256'])):
            raise ValueError(f'Invalid or duplicate sector metadata at {off:#x}')
        if manifest['state'] == 'verified' and (row['status'] not in {'written', 'skipped'} or
                                                row['after_sha256'] != row['target_sha256']):
            raise ValueError(f'Incomplete verified session at {off:#x}')
        path = folder / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size != SECTOR_SIZE:
            raise ValueError(f'Invalid backup file: {name}')
        data = path.read_bytes()
        if len(data) != SECTOR_SIZE or sha256_bytes(data) != row['before_sha256']:
            raise ValueError(f'Backup SHA-256 mismatch: {name}')
        sectors[off] = data
    if {p.name for p in folder.glob('nor_*.bin')} != {_filename(off) for off in sectors}:
        raise ValueError('Unindexed or missing backup sector')
    return manifest, sectors


def _apply(args, desired: dict[int, bytes], live: dict[int, bytes], order: list[int],
           ledger_path: Path | None, ledger: set[int], session=None) -> int:
    # order is CP-relative. Every data buffer here is one raw NOR sector.
    offsets = [_offset(CPAPP_NOR_BASE + rel, CPAPP_SIZE) for rel in order]
    if (not offsets or set(offsets) != desired.keys() or desired.keys() != live.keys() or
            len(offsets) != len(desired) or any(len(b) != SECTOR_SIZE for b in desired.values())):
        raise ValueError('Invalid or incomplete transaction')
    if session:
        folder, manifest = session
        index = {row['nor_offset']: row for row in manifest['sectors']}
        manifest['state'] = 'applying'
        _save_json(folder/'session-manifest.json', manifest)
    if not args.skip_dry_run and live != desired:
        run_dry_run_self_test()
    written = 0
    for off in offsets:
        if live[off] == desired[off]:
            print(f'  {off:#010x}: skipped')
            continue
        if _read_sector(off) != live[off]:
            raise RuntimeError(f'Live sector changed after snapshot at {off:#x}; reboot blocked')
        _reserve(ledger_path, ledger, off)
        if session:
            index[off]['status'] = 'writing'
            _save_json(folder/'session-manifest.json', manifest)
        write_and_verify_nor_sector(off, desired[off])
        if _read_sector(off) != desired[off]:
            raise RuntimeError(f'Immediate readback failed at {off:#x}; reboot blocked')
        if session:
            index[off].update(status='written', after_sha256=sha256_bytes(desired[off]))
            _save_json(folder/'session-manifest.json', manifest)
        written += 1
        print(f'  {off:#010x}: written and verified')

    # Verify skipped sectors too, after all writes. A later write could have
    # corrupted an earlier sector even if its own immediate check succeeded.
    bad = []
    for off in offsets:
        got = sha256_bytes(_read_sector(off))
        if got != sha256_bytes(desired[off]):
            bad.append(f'{off:#010x}')
        elif session:
            index[off]['after_sha256'] = got
    if bad:
        raise RuntimeError(f'Final union verification failed: {", ".join(bad)}; reboot blocked')
    if session:
        manifest.update(state='verified', verified_utc=_utc(), written=written, skipped=len(order)-written)
        _save_json(folder/'session-manifest.json', manifest)
    print(f'[+] Verified {len(offsets)} union sectors, written={written}, skipped={len(order)-written}')
    if args.reboot:
        rc, output = fb('reboot', timeout=60)
        if rc:
            raise RuntimeError(f'Verified, but reboot failed: {output.strip()}')
        print('[+] Reboot requested after successful verification')
    return 0


def cmd_flash(args: argparse.Namespace) -> int:
    with _writer_lock():
        plan = _plan(args)
        if not plan.order:
            raise ValueError('Empty flash plan; specify the previous image or ledger')
        tag = getattr(args, 'tag', None) or ('stock' if args.restore_stock else sha256_bytes(plan.target)[:12])
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,48}', tag):
            raise ValueError('Invalid session tag')
        if not enter_nor_fastboot(args.attempts):
            return 1
        jedec = _jedec()
        if 0 not in plan.order:
            if _read_sector(CPAPP_NOR_BASE) != bswap16(plan.stock[:SECTOR_SIZE]):
                raise RuntimeError('Unexpected first sector outside union; specify --previous')
        folder, manifest, desired = _snapshot(plan, jedec, tag)
        persisted, before = _load_backup(folder)
        if persisted != manifest:
            raise RuntimeError('Pre-write manifest readback failed')
        return _apply(args, desired, before, plan.order, plan.ledger_path, plan.ledger,
                      (folder, manifest))


def cmd_rollback(args: argparse.Namespace) -> int:
    with _writer_lock():
        _stock()
        manifest, desired = _load_backup(Path(args.backup_dir))
        path = _ledger_path(args)
        ledger = _read_ledger(path)
        rels = order_sectors_for_write((off-CPAPP_NOR_BASE for off in desired), True)
        if not enter_nor_fastboot(args.attempts):
            return 1
        if _jedec() != manifest['jedec_id']:
            raise ValueError('Backup JEDEC does not match current NOR')
        live = {off: _read_sector(off) for off in desired}
        for off, raw in desired.items():
            size = CPAPP_NOR_BASE + CPAPP_SIZE - off
            if size < SECTOR_SIZE and live[off][size:] != raw[size:]:
                raise ValueError('Refusing to overwrite changed bytes beyond CP image')
        return _apply(args, desired, live, rels, path, ledger)


def _ledger_options(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--no-ledger', action='store_true', help='disable ledger reads and registration')
    group.add_argument('--ledger-path', type=Path, help='override the touched-sector ledger')


def _write_options(parser):
    parser.add_argument('--skip-dry-run', action='store_true', help='skip the physical write/erase self-test')
    parser.add_argument('--reboot', action='store_true', help='only after full union verification')


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description='Sony ILCE-9M3 4.00 Cetus OSPI-NOR updater')
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name, func, help_text in (
        ('enter', cmd_enter, 'enter fastboot-nor and verify JEDEC'),
        ('dry-run', cmd_dry_run, 'HARDWARE write/verify/erase self-test at 0x03FF0000'),
        ('plan', cmd_plan, 'fully offline image and sector comparison'),
        ('verify', cmd_verify, 'read and compare the selected NOR union'),
        ('flash', cmd_flash, 'backup, write, then verify every selected sector'),
        ('rollback', cmd_rollback, 'restore one verified or interrupted session backup'),
    ):
        p = sub.add_parser(name, help=help_text)
        p.set_defaults(func=func)
        if name != 'plan':
            p.add_argument('--attempts', type=int, default=10)
        if name in ('plan', 'verify', 'flash', 'rollback'):
            _ledger_options(p)
        if name in ('plan', 'verify', 'flash'):
            p.add_argument('--custom', help=f'logical CP image, never bswap16 (default: {CUSTOM_CPAPP})')
            p.add_argument('--previous', action='append', default=[], metavar='IMAGE', help='previous logical CP (repeatable)')
            p.add_argument('--extra-sector', type=lambda v: int(v, 16), action='append', default=[],
                           metavar='HEX', help='absolute aligned NOR offset (repeatable)')
            p.add_argument('--restore-stock', action='store_true', help='target stock, include the outgoing custom image')
        if name in ('plan', 'flash'):
            p.add_argument('--reverse-trampoline', action='store_true', help='restore redirects before the low RX region')
        if name in ('flash', 'rollback'):
            _write_options(p)
        if name == 'plan':
            p.add_argument('--json', action='store_true')
        elif name == 'verify':
            p.add_argument('--target', choices=('custom', 'stock'), default='custom')
        elif name == 'flash':
            p.add_argument('--tag', help='optional backup label (letters, digits, hyphen or underscore)')
        elif name == 'rollback':
            p.add_argument('--backup-dir', required=True, type=Path)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f'[!] {exc}') from exc
