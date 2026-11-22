#!/usr/bin/env python3
"""Preflight, set WBI3, and install A9M3 custom shutter sounds over USB Jiritsu.

Usage:
    python install_a9m3_custom_sounds.py --preflight
    python install_a9m3_custom_sounds.py --wbi3
    python install_a9m3_custom_sounds.py --install [--all-uxc]
    python install_a9m3_custom_sounds.py --revert
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TRANSPORT_ROOT = ROOT / "a7c2-fl23-research" / "src" / "fl23"
LOOKS_ROOT = ROOT / "a7c2-v3.0.2" / "src" / "looks"
OUT_ROOT = HERE / "output" / "a9m3-custom-sounds"
STOCK_FW = (
    ROOT / "unpacked" / "a9m3_fw" / "firmware.tar_unpacked" /
    "0700_part_image" / "dev" / "nflasha15_unpacked"
)

CHUNK_SIZE = 512 * 1024
REQ_FMT = struct.Struct("<8sIIQQII32s256s")
REP_FMT = struct.Struct("<8sIIqq8sQQ32sqII")
WBI_REP_FMT = struct.Struct("<8sIIqI8s8sqqqq")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def build_flash_worker(build_dir: Path) -> Path:
    sys.path.insert(0, str(LOOKS_ROOT))
    from looktool import nativebuild  # type: ignore
    build_dir.mkdir(parents=True, exist_ok=True)
    header = build_dir / "manifest.private.h"
    header.write_text("/* a9csnd_flash_worker */\n", encoding="ascii")
    worker = build_dir / "a9csnd_flash_worker.so"
    if not worker.is_file():
        nativebuild.compile_worker(
            HERE / "native" / "a9csnd_flash_worker.c", header, worker, fingerprints=False
        )
    return worker


def build_wbi_worker(mode: str, build_dir: Path) -> Path:
    sys.path.insert(0, str(LOOKS_ROOT))
    from looktool import nativebuild  # type: ignore
    build_dir.mkdir(parents=True, exist_ok=True)
    write = 1 if mode == "write" else 0
    header = build_dir / "manifest.private.h"
    header.write_text(f"#define CSND_WBI_WRITE {write}\n", encoding="ascii")
    worker = build_dir / ("csnd_wbi_write.so" if write else "csnd_wbi_verify.so")
    if not worker.is_file():
        nativebuild.compile_worker(
            HERE / "native" / "csnd_wbi_marker.c", header, worker, fingerprints=False
        )
    return worker


def connect(normal_pid: int):
    sys.path.insert(0, str(TRANSPORT_ROOT))
    sys.path.insert(0, str(TRANSPORT_ROOT / "vendor"))
    import core  # type: ignore
    import transport  # type: ignore
    core.MODEL = "ILCE-9M3"
    transport.core.MODEL = "ILCE-9M3"
    sys.path.insert(0, str(TRANSPORT_ROOT.parent / "looks"))
    from looktool import usbservice  # type: ignore

    original = transport.get_device

    def get_device(pid: int):
        return original(normal_pid if pid == 0x0E8A else pid)

    transport.get_device = get_device
    try:
        session = transport.Session()
        session.__enter__()
        return session
    except transport.ReadinessFailure as exc:
        if not usbservice.allowed_initial_busy(transport, exc):
            raise
        return usbservice.open_service(transport)


def temp_read(session, name: str, missing: bool = False):
    return session.read("/tmp/jiritsu/" + name, missing)


def temp_write(session, name: str, data: bytes):
    session.select("/tmp/jiritsu/" + name)
    session.jiritsu(16, b"\0\xff\0" + data)


def temp_remove(session, name: str):
    session.select("/tmp/jiritsu/" + name)
    session.jiritsu(18, b"\0\xff")


def run_flash_cmd(session, worker_bytes: bytes, cmd: int, target: str = "",
                  chunk: bytes = b"", offset: int = 0, total_size: int = 0,
                  truncate_flag: int = 0, expected_sha: bytes = b"\x00" * 32):
    for nm in ("a9csnd.request", "a9csnd.result", "a9csnd.chunk", "libJit.so"):
        if temp_read(session, nm, True) is not None:
            temp_remove(session, nm)
    if chunk:
        temp_write(session, "a9csnd.chunk", chunk)
    t_bytes = target.encode("utf-8")[:255]
    req = REQ_FMT.pack(
        b"A9CSFL1\x00", cmd, len(chunk), offset, total_size,
        truncate_flag, 0, expected_sha, t_bytes
    )
    temp_write(session, "a9csnd.request", req)
    temp_write(session, "libJit.so", worker_bytes)

    deadline = time.monotonic() + 60.0
    raw = b""
    while time.monotonic() < deadline:
        cand = temp_read(session, "a9csnd.result", True)
        if cand is not None and len(cand) == REP_FMT.size:
            raw = cand
            break
        time.sleep(0.1)
    if len(raw) != REP_FMT.size:
        raise RuntimeError(f"Timeout waiting for a9csnd.result on cmd={cmd}")

    for nm in ("a9csnd.request", "a9csnd.result", "a9csnd.chunk"):
        if temp_read(session, nm, True) is not None:
            temp_remove(session, nm)

    magic, ver, r_cmd, status, euid, pid, wbi, usr_free, t_sz, t_sha, remount_res, m_rw, _ = REP_FMT.unpack(raw)
    if magic != b"A9CSFL1\x00":
        raise RuntimeError(f"Bad report magic {magic!r}")
    return {
        "cmd": r_cmd, "status": status, "euid": euid, "pid": pid,
        "wbi": wbi[:4].decode("ascii", "replace"), "wbi_hex": wbi.hex(),
        "usr_free_bytes": usr_free, "target_size": t_sz,
        "target_sha256": t_sha.hex(), "remount_res": remount_res, "mount_rw": m_rw,
    }


def run_wbi_flip(session, write_worker: bytes) -> dict:
    for nm in ("csnd-wbi.result", "libJit.so"):
        if temp_read(session, nm, True) is not None:
            temp_remove(session, nm)
    temp_write(session, "libJit.so", write_worker)
    deadline = time.monotonic() + 30.0
    raw = b""
    while time.monotonic() < deadline:
        cand = temp_read(session, "csnd-wbi.result", True)
        if cand is not None and len(cand) == WBI_REP_FMT.size:
            raw = cand
            break
        time.sleep(0.1)
    if temp_read(session, "csnd-wbi.result", True) is not None:
        temp_remove(session, "csnd-wbi.result")
    if temp_read(session, "libJit.so", True) is not None:
        temp_remove(session, "libJit.so")
    if len(raw) != WBI_REP_FMT.size:
        raise RuntimeError("Timeout waiting for csnd-wbi.result")
    magic, ver, mode, status, have, before, after, wr_st, vf_st, euid, pid = WBI_REP_FMT.unpack(raw)
    return {
        "magic": magic.decode("ascii", "replace"), "mode": mode, "status": status,
        "before": before[:4].decode("ascii", "replace"),
        "after": after[:4].decode("ascii", "replace"),
        "euid": euid, "pid": pid,
    }


def stream_replace_file(session, worker_bytes: bytes, target: str, data: bytes) -> None:
    total = len(data)
    digest = hashlib.sha256(data).digest()
    off = 0
    while off < total:
        chunk = data[off:off + CHUNK_SIZE]
        is_last = 1 if (off + len(chunk) == total) else 0
        res = run_flash_cmd(
            session, worker_bytes, cmd=3, target=target, chunk=chunk,
            offset=off, total_size=total, truncate_flag=is_last
        )
        if res["status"] != 0:
            raise RuntimeError(f"WRITE_CHUNK failed for {target} @{off}: {res}")
        off += len(chunk)
        if total > 10 * 1024 * 1024 and (off % (16 * 1024 * 1024) == 0 or is_last):
            print(f"    {target}: {off}/{total} B ({100*off//total}%)")
    v = run_flash_cmd(
        session, worker_bytes, cmd=4, target=target, total_size=total, expected_sha=digest
    )
    if v["status"] != 0:
        raise RuntimeError(f"HASH_VERIFY failed for {target}: {v}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--normal-pid", type=lambda v: int(v, 0), default=0x0E7E)
    ap.add_argument("--preflight", action="store_true")
    ap.add_argument("--wbi3", action="store_true")
    ap.add_argument("--install", action="store_true")
    ap.add_argument("--revert", action="store_true")
    ap.add_argument("--all-uxc", action="store_true",
                    help="install all 68 UXC banks (default installs zh+en+all 68)")
    args = ap.parse_args()
    if not (args.preflight or args.wbi3 or args.install or args.revert):
        args.preflight = True

    build_dir = HERE / "build" / "a9csnd-flash"
    flash_worker = build_flash_worker(build_dir).read_bytes()
    wbi_write_worker = build_wbi_worker("write", build_dir / "wbi-write").read_bytes()

    session = connect(args.normal_pid)
    try:
        pf = run_flash_cmd(session, flash_worker, cmd=1, target="/usr/lib/appFw.so")
        print("[preflight]", json.dumps(pf, indent=2))
        if args.preflight and not (args.wbi3 or args.install or args.revert):
            return 0

        if args.wbi3 or args.install:
            if pf["wbi"] == "WBI2":
                wr = run_wbi_flip(session, wbi_write_worker)
                print("[wbi3]", json.dumps(wr, indent=2))
                if wr["status"] != 0 or wr["after"] != "WBI3":
                    raise RuntimeError(f"WBI3 flip failed: {wr}")
            elif pf["wbi"] == "WBI3":
                print("[wbi3] /dev/nflasha5 already WBI3")
            else:
                raise RuntimeError(f"Unexpected /dev/nflasha5 marker: {pf['wbi']!r}")

        if args.install or args.revert:
            src_root = OUT_ROOT if args.install else STOCK_FW
            uxc_names = sorted(p.name for p in (OUT_ROOT / "share" / "app").glob("string_*_*.uxc"))
            uxc_files = [src_root / "share" / "app" / nm for nm in uxc_names]
            appfw_bytes = (src_root / "lib" / "appFw.so").read_bytes()
            if pf["usr_free_bytes"] < 2 * 1024 * 1024:
                raise RuntimeError(f"Insufficient /usr free space: {pf['usr_free_bytes']}")

            rw = run_flash_cmd(session, flash_worker, cmd=2)
            if rw["status"] != 0:
                raise RuntimeError(f"Remount RW failed: {rw}")
            try:
                for p in uxc_files:
                    tgt = "/usr/share/app/" + p.name
                    stream_replace_file(session, flash_worker, tgt, p.read_bytes())
                print(f"[{'install' if args.install else 'revert'}] verified {len(uxc_files)} UXC files")
                stream_replace_file(session, flash_worker, "/usr/lib/appFw.so", appfw_bytes)
                print(f"[{'install' if args.install else 'revert'}] verified /usr/lib/appFw.so ({len(appfw_bytes)} B)")
            finally:
                ro = run_flash_cmd(session, flash_worker, cmd=5)
                print("[remount_ro]", json.dumps(ro, indent=2))
    finally:
        session.__exit__(None, None, None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
