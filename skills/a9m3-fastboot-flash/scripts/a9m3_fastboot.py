#!/usr/bin/env python3
"""A9M3 (ILCE-9M3) fastboot helper: enter / backup / flash+verify / reboot.

Read SKILL.md in the parent directory for the full method, the partition
table, and the hard safety rules before running anything that writes.

Every write path is:  dump readback -> SHA-256 -> compare -> only then reboot.

    python a9m3_fastboot.py status
    python a9m3_fastboot.py enter
    python a9m3_fastboot.py backup nflasha15
    python a9m3_fastboot.py flash  nflasha15 --image <image.bin> --reboot
    python a9m3_fastboot.py verify nflasha15 --image <image.bin>
    python a9m3_fastboot.py reboot
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import time
from pathlib import Path

# ---------------------------------------------------------------- environment

FASTBOOT_EXE = Path("a9m3-unbrick") / "tools" / "platform-tools" / "fastboot.exe"
VENV_PYTHON = Path("a9m3-looks-port") / ".venv" / "Scripts" / "python.exe"

# Partition sizes in bytes (4.00 firmware, 1,864 MiB eMMC).
PARTITIONS = {
    "nflasha2": 20_971_520,    # /setting      vfat rw   (Backup.bin, csnd_*)
    "nflasha5": 314_572_800,   # WBI warm-boot snapshot set
    "nflasha7": 16_777_216,    # /             ext2 ro   (real root)
    "nflasha8": 67_108_864,    # /cp           vfat rw   (cpapp-b.bin = CP app)
    "nflasha15": 847_249_408,  # /usr          ext2 ro   (appFw.so + 68 uxc banks)
}


def find_repo_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / FASTBOOT_EXE).exists():
            return candidate
    raise SystemExit(f"cannot locate repo root: {FASTBOOT_EXE} not found above {start}")


HERE = Path(__file__).resolve().parent
ROOT = find_repo_root(HERE)
FB = ROOT / FASTBOOT_EXE
UNBRICK = ROOT / "a9m3-unbrick"
VENV = ROOT / VENV_PYTHON
LIVE_BACKUP = ROOT / "a9m3-custom-firmware" / "output" / "live-backup"
FLASH_DIR = ROOT / "a9m3-custom-firmware" / "output" / "fastboot-flash"

FLASH_TIMEOUT = 3600
READBACK_TIMEOUT = 3600


# --------------------------------------------------------------------- helpers

def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fb(*args: str, timeout: int = 300) -> tuple[int, str]:
    """Run fastboot. Decode manually: Windows pipes raise GBK decode errors."""
    proc = subprocess.run(
        [str(FB), *args], capture_output=True, text=False, timeout=timeout
    )
    combined = proc.stdout + proc.stderr
    return proc.returncode, combined.decode("utf-8", "replace")


def device_present() -> bool:
    _, out = fb("devices", timeout=30)
    return "fastboot" in out


def ensure_device(attempts: int = 30) -> bool:
    """Establish fastboot, pushing the RP2040 payload when the device is absent."""
    if device_present():
        print("[*] fastboot already up")
        return True
    if not VENV.exists():
        print(f"[!] venv python missing: {VENV}")
        return False
    for attempt in range(1, attempts + 1):
        print(f"[*] pushing fastboot payload (attempt {attempt}/{attempts})...", flush=True)
        subprocess.run(
            [str(VENV), str(UNBRICK / "fastboot_enter.py"), "1"],
            capture_output=True,
            text=False,
            timeout=300,
        )
        if device_present():
            print("[+] FASTBOOT-UP")
            return True
        time.sleep(2)
    print("[!] FASTBOOT-DOWN: could not enter fastboot")
    return False


def readback(part: str, out_path: Path) -> str | None:
    """`oem partition dump` stages the partition; `get_staged` pulls it back."""
    code, out = fb("oem", "partition", "dump", part, timeout=120)
    if "hint" not in out:
        print(f"[!] dump command failed: {out.strip()[:400]}")
        return None
    if out_path.exists():
        out_path.unlink()
    print(f"[*] readback {part} -> {out_path.name} (this takes a while)...", flush=True)
    _, out = fb("get_staged", str(out_path), timeout=READBACK_TIMEOUT)
    if not out_path.exists() or out_path.stat().st_size == 0:
        print(f"[!] get_staged failed: {out.strip()[:400]}")
        return None
    return sha256(out_path)


# -------------------------------------------------------------------- commands

def cmd_status(_: argparse.Namespace) -> int:
    present = device_present()
    print(f"fastboot: {'UP' if present else 'DOWN'}")
    if present:
        _, out = fb("devices", timeout=30)
        print(f"device:   {out.strip()}")
        _, out = fb("getvar", "max-download-size", timeout=60)
        print(f"maxdl:    {out.strip().splitlines()[0] if out.strip() else 'unknown'}")
    return 0 if present else 1


def cmd_enter(args: argparse.Namespace) -> int:
    return 0 if ensure_device(args.attempts) else 1


def cmd_backup(args: argparse.Namespace) -> int:
    if not ensure_device(args.attempts):
        return 1
    out_path = Path(args.out) if args.out else (LIVE_BACKUP / f"{args.partition}_live.bin")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    digest = readback(args.partition, out_path)
    if digest is None:
        return 1
    size = out_path.stat().st_size
    print(f"[+] backup {args.partition}: {out_path} ({size:,} B)")
    print(f"[+] sha256: {digest}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    if not ensure_device(args.attempts):
        return 1
    image = Path(args.image).resolve()
    expect = sha256(image)
    out_path = Path(args.out) if args.out else (FLASH_DIR / f"{args.partition}_readback.bin")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    got = readback(args.partition, out_path)
    if got is None:
        return 1
    print(f"[*] expected {expect}")
    print(f"[*] readback {got}")
    if got != expect:
        print("[!] MISMATCH: installed bytes differ from the image")
        return 1
    print(f"[+] VERIFIED: {args.partition} matches {image.name}")
    return 0


def preflight_image(part: str, image: Path, allow_wbi2: bool, force_size: bool) -> bool:
    if not image.exists():
        print(f"[!] image not found: {image}")
        return False
    size = image.stat().st_size
    expected = PARTITIONS.get(part)
    if expected is None:
        print(f"[!] unknown partition {part!r}; known: {', '.join(sorted(PARTITIONS))}")
        return False
    if size != expected and not force_size:
        print(f"[!] {part} expects {expected:,} B but image is {size:,} B")
        print("    pass --force-size only if you know the image is a partial write")
        return False
    # Custom appFw.so only loads when the stored warm-boot snapshot is invalidated.
    if part == "nflasha5" and size >= 4:
        magic = image.open("rb").read(4)
        if magic == b"WBI2" and not allow_wbi2:
            print("[!] nflasha5 image is WBI2: the camera would restore the factory")
            print("    RAM snapshot and never load the patched appFw.so.")
            print("    Use WBI3 (see SKILL.md) or pass --allow-wbi2 on purpose.")
            return False
    return True


def cmd_flash(args: argparse.Namespace) -> int:
    part = args.partition
    image = Path(args.image).resolve()
    if not preflight_image(part, image, args.allow_wbi2, args.force_size):
        return 1
    if not ensure_device(args.attempts):
        return 1

    expect = sha256(image)
    size_mb = image.stat().st_size / (1024 * 1024)
    print(f"[*] image    {image.name} ({size_mb:.1f} MB)")
    print(f"[*] sha256   {expect}")
    _, out = fb("getvar", f"partition-size:{part}", timeout=60)
    first = out.strip().splitlines()[0] if out.strip() else "unknown"
    print(f"[*] {first}")

    print(f"[*] flashing {part} ...", flush=True)
    started = time.time()
    _, out = fb("flash", part, str(image), timeout=FLASH_TIMEOUT)
    if "OKAY" not in out:
        print(f"[!] FLASH FAILED:\n{out[-800:]}")
        return 1
    print(f"[+] flash OKAY in {time.time() - started:.1f}s")

    if not args.no_verify:
        if not device_present() and not ensure_device(args.attempts):
            print("[!] device dropped after flash; cannot verify")
            return 1
        out_path = Path(args.readback) if args.readback else (
            FLASH_DIR / f"{part}_readback.bin"
        )
        out_path.parent.mkdir(parents=True, exist_ok=True)
        got = readback(part, out_path)
        if got is None:
            return 1
        print(f"[*] readback {got}")
        if got != expect:
            print("[!] MISMATCH: readback differs from the image; DO NOT reboot yet")
            return 1
        print("[+] READBACK VERIFIED")
        if not args.keep_readback and out_path.exists():
            out_path.unlink()

    if args.reboot:
        print("[*] rebooting camera...", flush=True)
        _, out = fb("reboot", timeout=60)
        print(f"[+] {out.strip().splitlines()[0] if out.strip() else 'reboot sent'}")
    return 0


def cmd_reboot(_: argparse.Namespace) -> int:
    if not device_present():
        print("[!] no fastboot device")
        return 1
    _, out = fb("reboot", timeout=60)
    print(out.strip() or "reboot sent")
    return 0


# ------------------------------------------------------------------------ main

def main() -> int:
    parser = argparse.ArgumentParser(
        description="A9M3 fastboot: enter / backup / flash+verify / reboot.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="report fastboot device presence")
    p_status.set_defaults(func=cmd_status)

    p_enter = sub.add_parser("enter", help="establish fastboot via the RP2040 payload")
    p_enter.add_argument("--attempts", type=int, default=30)
    p_enter.set_defaults(func=cmd_enter)

    p_backup = sub.add_parser("backup", help="dump a partition to a local image")
    p_backup.add_argument("partition", choices=sorted(PARTITIONS))
    p_backup.add_argument("--out", help="destination file (default output/live-backup/)")
    p_backup.add_argument("--attempts", type=int, default=30)
    p_backup.set_defaults(func=cmd_backup)

    p_verify = sub.add_parser("verify", help="read a partition back and compare to an image")
    p_verify.add_argument("partition", choices=sorted(PARTITIONS))
    p_verify.add_argument("--image", required=True)
    p_verify.add_argument("--out", help="readback path (default output/fastboot-flash/)")
    p_verify.add_argument("--attempts", type=int, default=30)
    p_verify.set_defaults(func=cmd_verify)

    p_flash = sub.add_parser("flash", help="flash an image, then read back and verify")
    p_flash.add_argument("partition", choices=sorted(PARTITIONS))
    p_flash.add_argument("--image", required=True)
    p_flash.add_argument("--reboot", action="store_true", help="reboot only after verification")
    p_flash.add_argument("--no-verify", action="store_true", help="skip the readback check")
    p_flash.add_argument("--keep-readback", action="store_true")
    p_flash.add_argument("--readback", help="readback path")
    p_flash.add_argument("--allow-wbi2", action="store_true",
                         help="permit a WBI2 nflasha5 image (disables custom appFw)")
    p_flash.add_argument("--force-size", action="store_true")
    p_flash.add_argument("--attempts", type=int, default=30)
    p_flash.set_defaults(func=cmd_flash)

    p_reboot = sub.add_parser("reboot", help="leave fastboot and boot the camera")
    p_reboot.set_defaults(func=cmd_reboot)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())