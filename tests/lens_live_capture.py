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
            ended |= line == "=== END READ ONLY BATCH ==="
        if line == "-sh: tail: not found":
            failures.add("tail_unavailable")
        if line == "-sh: exit":
            failures.add("shell_exit_line_error")
        if section == "=== APPFW MAPS ===":
            marker = re.fullmatch(r"MAPS /proc/([1-9][0-9]*)/maps", line)
            if marker:
                pid = int(marker[1])
                markers.add(pid)
            row = _MAP.fullmatch(line)
            if row and pid is not None:
                start, end, offset = (int(row[i], 16) for i in (1, 2, 4))
                if start < end:
                    mappings.append({"pid": pid, "start": start, "end": end,
                                     "permissions": row[3], "file_offset": offset})
        elif section == "=== IOMEM ===":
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
