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
  3. Runs a mandatory non-destructive dry-run self-test on empty 0x03FF0000
     (assert all 0xFF -> write 4 KiB pattern -> verify SHA-256 -> erase ->
     assert all 0xFF) before modifying a single byte of 0x00200000+.
  4. Only erases/writes the ~13 dirty 4 KiB sectors (~52 KiB) that differ
     between stock and custom cpapp-b.bin, with CRC32 SPI transfer check +
     on-chip readback + host SHA-256 readback verify on EVERY sector.
  5. `--restore-stock` restores stock 4.00 cpapp-b.bin to OSPI-NOR in ~5s.
"""
from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import tempfile
import time
from pathlib import Path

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
    """Mandatory non-destructive self-test on empty 0x03FF0000 before touching 0x200000+."""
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


def cmd_verify(args: argparse.Namespace) -> int:
    if not enter_nor_fastboot(args.attempts):
        return 1
    check_cetus_and_jedec()
    stock = STOCK_CPAPP.read_bytes()
    custom = Path(args.custom).read_bytes()
    target = stock if args.target == "stock" else custom
    dirty = compute_dirty_sectors(stock, custom)
    print(f"[*] Verifying {len(dirty)} dirty sectors against {args.target} cpapp-b.bin...")
    mismatches = 0
    for rel in dirty:
        nor_off = CPAPP_NOR_BASE + rel
        want = bswap16(target[rel:rel + SECTOR_SIZE])
        got = read_nor_sector(nor_off)
        ok = (got == want)
        if not ok:
            mismatches += 1
        print(f"  {nor_off:#010x} (rel {rel:#08x}): {'MATCH' if ok else 'DIFF '} sha={sha256_bytes(got)[:16]}")
    if mismatches:
        print(f"[!] {mismatches}/{len(dirty)} sectors differ from {args.target}")
        return 1
    print(f"[+] ALL {len(dirty)} sectors match {args.target} 100%!")
    return 0


def cmd_flash(args: argparse.Namespace) -> int:
    if not enter_nor_fastboot(args.attempts):
        return 1
    check_cetus_and_jedec()

    stock = STOCK_CPAPP.read_bytes()
    custom = Path(args.custom).read_bytes()
    target = stock if args.restore_stock else custom
    mode_name = "STOCK 4.00" if args.restore_stock else "CUSTOM a9clut"
    dirty = compute_dirty_sectors(stock, custom)
    if not dirty:
        print("[!] Zero dirty sectors found between stock and custom cpapp-b.bin!")
        return 1

    print(f"[*] Target: {mode_name} ({len(dirty)} dirty 4 KiB sectors = {len(dirty) * 4} KiB)")

    # Verify NOR base 0x00200000 alignment & bswap16 format before touching anything
    live0 = read_nor_sector(CPAPP_NOR_BASE)
    s0_stock  = bswap16(stock[:SECTOR_SIZE])
    s0_custom = bswap16(custom[:SECTOR_SIZE])
    if live0 != s0_stock and live0 != s0_custom:
        raise RuntimeError(
            "Live NOR @ 0x00200000 matches NEITHER stock nor custom cpapp-b.bin! "
            "Refusing to write to protect NOR integrity."
        )
    print(f"[+] Live NOR @ 0x00200000 matches {'STOCK' if live0 == s0_stock else 'CUSTOM'} cpapp-b.bin (bswap16 verified!)")

    if not args.skip_dry_run:
        run_dry_run_self_test()

    # Save live backup of dirty sectors (never overwrite existing stock backups)
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    written = 0
    skipped = 0
    for idx, rel in enumerate(dirty, 1):
        nor_off = CPAPP_NOR_BASE + rel
        # Pad final partial sector if ever needed (cpapp-b.bin dirty sectors are well inside)
        raw_sec = target[rel:rel + SECTOR_SIZE]
        if len(raw_sec) < SECTOR_SIZE:
            raw_sec = raw_sec + b"\xff" * (SECTOR_SIZE - len(raw_sec))
        want_nor = bswap16(raw_sec)

        live_sec = read_nor_sector(nor_off)
        bak_path = BACKUP_DIR / f"nor_{nor_off:08x}.bin"
        if not bak_path.exists():
            bak_path.write_bytes(live_sec)

        if live_sec == want_nor:
            skipped += 1
            print(f"  [{idx:02d}/{len(dirty):02d}] {nor_off:#010x}: already matches target (skipped)")
            continue

        write_and_verify_nor_sector(nor_off, want_nor)
        written += 1
        print(f"  [{idx:02d}/{len(dirty):02d}] {nor_off:#010x}: WROTE + SHA-256 VERIFIED ({sha256_bytes(want_nor)[:16]}...)")

    # Final safety assertion: re-check sector 0x00200000
    assert read_nor_sector(CPAPP_NOR_BASE) == bswap16(target[:SECTOR_SIZE])
    print(f"\n[+] CETUS OSPI-NOR {mode_name} COMPLETE in {time.time() - t0:.1f}s "
          f"(written={written}, skipped={skipped}, verified={len(dirty)}/{len(dirty)})!")

    if args.reboot:
        print("[*] Rebooting camera...", flush=True)
        _, out = fb("reboot", timeout=60)
        print(f"[+] {out.strip().splitlines()[0] if out.strip() else 'reboot sent'}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Guarded Sony A9M3 Cetus OSPI-NOR dirty-sector updater")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ent = sub.add_parser("enter", help="push fastboot-nor payload and verify Cetus + JEDEC ID")
    p_ent.add_argument("--attempts", type=int, default=10)
    p_ent.set_defaults(func=cmd_enter)

    p_dry = sub.add_parser("dry-run", help="run non-destructive 0x03FF0000 write/verify/erase self-test")
    p_dry.add_argument("--attempts", type=int, default=10)
    p_dry.set_defaults(func=cmd_dry_run)

    p_ver = sub.add_parser("verify", help="read-only verify dirty sectors against stock or custom cpapp-b.bin")
    p_ver.add_argument("--target", choices=("custom", "stock"), default="custom")
    p_ver.add_argument("--custom", default=str(CUSTOM_CPAPP))
    p_ver.add_argument("--attempts", type=int, default=10)
    p_ver.set_defaults(func=cmd_verify)

    p_fl = sub.add_parser("flash", help="dry-run + backup + dirty-sector flash + mandatory SHA-256 verify")
    p_fl.add_argument("--custom", default=str(CUSTOM_CPAPP))
    p_fl.add_argument("--restore-stock", action="store_true", help="restore stock 4.00 cpapp-b.bin to OSPI-NOR")
    p_fl.add_argument("--skip-dry-run", action="store_true", help="skip 0x03FF0000 self-test (only if already run)")
    p_fl.add_argument("--reboot", action="store_true", help="reboot camera only after 100% SHA-256 verify")
    p_fl.add_argument("--attempts", type=int, default=10)
    p_fl.set_defaults(func=cmd_flash)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
