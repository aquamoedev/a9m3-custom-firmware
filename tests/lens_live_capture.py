"""Offline, allowlisted summary of diagnostic captures; never reads a device.

This format contains no authenticated lens measurement. A process-selection marker,
partial maps, or Linux System RAM declaration cannot authorize a memory read or
seed a stock replay. Raw captures can contain identifiers: do not commit them.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct


def compare_header_windows(stock: bytes, live: bytes) -> dict:
    """Compare a 4-KiB ELF window offline; never authorize memory access.

    Matching magic proves neither a full-image digest nor current data layout.
    Even equal windows leave the full running-image identity unverified.
    """
    def metadata(blob):
        if len(blob) != 4096:
            return {"status": "incomplete_window"}
        if (blob[:7] != b"\x7fELF\x02\x01\x01"
                or struct.unpack_from("<HHI", blob, 16) != (3, 183, 1)):
            return {"status": "unsupported_elf"}
        ehsize, entsize, count = struct.unpack_from("<HHH", blob, 52)
        offset = struct.unpack_from("<Q", blob, 32)[0]
        if ehsize != 64 or entsize != 56 or count in (0, 0xFFFF) or offset < 64:
            return {"status": "invalid_or_extended_program_headers"}
        return {"status": "elf64_le_aarch64",
                "program_header_offset": offset, "program_header_count": count,
                "program_header_table_in_window": offset + entsize * count <= len(blob)}

    left, right = metadata(stock), metadata(live)
    valid = left["status"] == right["status"] == "elf64_le_aarch64"
    return {
        "stock_window_sha256": hashlib.sha256(stock).hexdigest(),
        "live_window_sha256": hashlib.sha256(live).hexdigest(),
        "stock": left, "live": right,
        "window_comparison": ("equal" if stock == live else "different") if valid else "unknown",
        "differing_byte_offsets": [i for i, (a, b) in enumerate(zip(stock, live)) if a != b]
                                  if valid else [],
        "full_live_image_identity_verified": False,
        "stock_global_reads_authorized": False,
    }

_MAP = re.compile(
    r"^([0-9a-f]+)-([0-9a-f]+) ([r-][w-][x-][ps]) ([0-9a-f]+) "
    r"[0-9a-f]+:[0-9a-f]+ \d+\s+(/\S*/appFw\.so)(?: \(deleted\))?$"
)
_RAM = re.compile(r"^([0-9a-f]+)-([0-9a-f]+) : System RAM$")


def summarize(data: bytes) -> dict:
    """Project only typed facts; keep all lens and address-translation gaps explicit."""
    section = None
    pid = None
    markers = set()
    mappings = []
    ram = []
    failures = set()
    ended = False
    for line in data.decode("utf-8-sig", errors="replace").splitlines():
        if line.startswith("=== "):
            section = line
            pid = None
            ended |= line in ("=== END READ ONLY BATCH ===", "=== SHOT2_DONE ===")
        if line == "-sh: tail: not found":
            failures.add("tail_unavailable")
        if line == "-sh: exit":
            failures.add("shell_exit_line_error")
        # Shot 2 starts with system metadata, then APPFW_PID and contiguous rows.
        # Never accept PID-like text from later inventory or dmesg sections.
        if section is None or section == "=== APPFW MAPS ===":
            marker = re.fullmatch(r"APPFW_PID=([1-9][0-9]*)" if section is None
                                  else r"MAPS /proc/([1-9][0-9]*)/maps", line)
            if marker:
                pid = int(marker[1])
                markers.add(pid)
            row = _MAP.fullmatch(line)
            if row and pid is not None:
                start, end, offset = (int(row[i], 16) for i in (1, 2, 4))
                if start < end:
                    mappings.append({"pid": pid, "start": start, "end": end,
                                     "permissions": row[3], "file_offset": offset})
        elif section in ("=== IOMEM ===", "=== MEMORY_METADATA ==="):
            row = _RAM.fullmatch(line)
            if row and int(row[1], 16) <= int(row[2], 16):
                ram.append({"start": int(row[1], 16), "end_inclusive": int(row[2], 16)})
    return {
        "schema_version": 1,
        "capture_sha256": hashlib.sha256(data).hexdigest(),
        "capture_bytes": len(data),
        "end_marker_seen": ended,
        "selected_process_markers": sorted(markers),
        "appfw_mapping_rows": mappings,
        "linux_system_ram_ranges": ram,
        "capture_failures": sorted(failures),
        # Even complete-looking maps need a verified ELF identity/PT_LOAD join.
        "verified_appfw_load_bias": None,
        "verified_cp_ram_translation": None,
        "lens_id": None,
        "declared_capabilities": None,
        "effective_capabilities": None,
        "usable_for_lens_replay": False,
        "limitations": [
            "Diagnostic text is untrusted; capture authenticity is not verified.",
            "An end marker does not establish command success or maps completeness.",
            "A selected PID is not an appFw mapping or a stable process identity.",
            "Linux System RAM does not identify Cetus/CP DRAM or a CP-VA translation.",
            "No lens handshake or timestamp-correlated AF/wait state was captured.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    print(json.dumps(summarize(args.capture.read_bytes()), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
