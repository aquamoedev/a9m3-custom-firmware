#!/usr/bin/env python3
"""Offline builder for the two lens-burst CP/OSPI-NOR *test* packages.

This tool is 100% offline. It reads two READ-ONLY inputs, overlays small,
explicit instruction patches on the user's verified Custom-LUT CP NOR base
image, and emits self-verified test packages under
``output/lens-burst-test-packages/``::

    tier-a-custom-lut-cadence-only/
    tier-b-custom-lut-cadence-plus-mask/

Nothing here flashes, talks to a camera, uses a network, or modifies any of the
read-only inputs. The emitted ``cpapp-b.ospi-bswap16.bin`` is the exact 16-bit
halfword-swapped image that belongs at raw OSPI-NOR offset ``0x00200000``; the
``nor_<hex8>.bin`` files are the exact 4 KiB swapped sectors that change versus
a reference image.

WHAT THE PATCHES DO (and do NOT do)
-----------------------------------
* Tier A (``tier-a-custom-lut-cadence-only``) applies exactly the one-byte
  cadence edit already proven offline by ``build_a9m3_lens_unlock.py`` at
  VA 0xB2FC9C (``0ed1`` -> ``0ee0``): the lens-ID contribution to the native
  33-ms cadence floor is removed. The command mask at 0x4509E8 is untouched.
* Tier B (``tier-b-custom-lut-cadence-plus-mask``) adds ONE more 2-byte
  instruction at VA 0x450A3E (``10b1`` -> ``02e0``). That is Gate 1 of the
  0x4509E8 command-admission gate: it forces the *non-flagged* request table
  instead of the 33-command stripped table, while leaving Gate 2 -- the
  ``cbz r2`` check against the mounted lens's real ``lif+1..32`` declared
  capability bitmap -- completely intact. Hence a flagged lens may use the
  fuller command table but can only ever admit commands it truly declares;
  no capability is fabricated. This is NOT the withdrawn V2.

These are unhardware-tested research artifacts. No 15-fps unlock is claimed.

Route through the real project interpreter, e.g.::

    ..\\a9m3-looks-port\\.venv\\Scripts\\python.exe -B \\
        tools/build_lens_burst_test_packages.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]

# --- OSPI-NOR / CP geometry (user-supplied hardware context) -----------------
CP_LOAD_BASE = 0x108000
CP_SIZE = 20_872_312
OSPI_CP_OFFSET = 0x00200000
OSPI_SIZE = 0x04000000  # 64 MiB
SECTOR_SIZE = 0x1000    # 4 KiB

# --- Read-only verified inputs ----------------------------------------------
CUSTOM_LUT_CP = HERE / "output/research/photo-look-components/a0eb855/cp/cpapp-b.bin"
STOCK_CP = (HERE.parent / "unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image"
            / "dev/nflasha8_unpacked/cpapp-b.bin")
EXPECTED_CUSTOM_SHA256 = "32d4395e125b421913316fadd834719fbc13016cc2bdbd9e0c15f32790b55a1c"
EXPECTED_STOCK_SHA256 = "5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe"
# Embedded Custom-LUT CP BUILD_ID: 16 raw bytes observed verbatim at file
# offset 0x10100 (CP VA 0x118100) in the base image. It is absent from stock and
# MUST be byte-identical in both generated images so the AP identity stays matched.
EXPECTED_BUILD_ID = "8297acd13001a7bcc79b83b643d14a11"
BUILD_ID_OFFSET = 0x10100

# --- Output root + protected paths ------------------------------------------
ALLOWED_ROOT = HERE / "output/lens-burst-test-packages"
PROTECTED_ROOTS = (
    HERE / "tmp",
    HERE / "ssh-channel",
    HERE / "output/live-backup",
    HERE / "output/pre-clut-backup",
    HERE / "output/photo-look-experimental",
    HERE / "output/fastboot-flash",
    HERE / "output/research",
)

# --- Tier definitions --------------------------------------------------------
TIERS = {
    "tier-a-custom-lut-cadence-only": {
        "title": "Tier A - Custom-LUT cadence only",
        "description": (
            "Custom-LUT CP base with only the one-byte ID-cadence-floor edit at "
            "0xB2FC9C. Command mask at 0x4509E8 preserved."
        ),
        "patches": [
            {
                "name": "remove_id_contribution_to_33ms_floor_only",
                "va": 0xB2FC9C,
                "expected": "0ed1",   # bne 0xb2fcbc
                "patched": "0ee0",    # b    0xb2fcbc
                "note": "Gate: cadence classifier predicate only; stock command mask kept.",
            },
        ],
    },
    "tier-b-custom-lut-cadence-plus-mask": {
        "title": "Tier B - Custom-LUT cadence + non-fabricating command mask",
        "description": (
            "Custom-LUT CP base with the Tier A cadence edit PLUS a single "
            "non-fabricating gate edit inside 0x4509E8 that routes flagged lenses "
            "to the non-flagged request table while retaining Gate 2 (the real "
            "lif+1..32 declared-capability check)."
        ),
        "patches": [
            {
                "name": "remove_id_contribution_to_33ms_floor_only",
                "va": 0xB2FC9C,
                "expected": "0ed1",
                "patched": "0ee0",
                "note": "Tier A cadence edit.",
            },
            {
                "name": "non_fabricating_gate1_use_non_flagged_mask",
                "va": 0x450A3E,
                "expected": "10b1",   # cbz r0, 0x450a46  (Gate 1: flagged-table select)
                "patched": "02e0",    # b   0x450a46     (always non-flagged table)
                "note": ("Gate 1 only. Gate 2 (0x450A46 cbz r2 against lif+1..32) is "
                         "untouched, so undeclared commands are still rejected."),
            },
        ],
    },
}

LINE_WIDTH = 78


# ============================================================================
# primitive helpers
# ============================================================================
def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def bswap16(data: bytes) -> bytes:
    """Swap adjacent bytes (16-bit halfword order used by the octal NOR)."""
    if len(data) % 2:
        raise ValueError("bswap16 requires even byte length")
    out = bytearray(len(data))
    out[0::2], out[1::2] = data[1::2], data[0::2]
    return bytes(out)


def _read(path: Path) -> bytes:
    return Path(path).read_bytes()


def _rel(path: Path) -> str:
    try:
        return Path(path).resolve().relative_to(HERE).as_posix()
    except ValueError:
        return str(Path(path).resolve())


# ============================================================================
# input validation
# ============================================================================
def validate_custom_lut(data: bytes) -> None:
    if len(data) != CP_SIZE:
        raise ValueError(f"Custom-LUT base size {len(data)} != expected {CP_SIZE}")
    if sha256(data) != EXPECTED_CUSTOM_SHA256:
        raise ValueError("Custom-LUT base SHA-256 mismatch (read-only input changed)")


def validate_stock(data: bytes) -> None:
    if len(data) != CP_SIZE:
        raise ValueError(f"Stock CP size {len(data)} != expected {CP_SIZE}")
    if sha256(data) != EXPECTED_STOCK_SHA256:
        raise ValueError("Stock CP SHA-256 mismatch (read-only input changed)")


def build_id_offsets(data: bytes) -> list[int]:
    """Every file offset where the 16-byte embedded BUILD_ID appears."""
    needle = bytes.fromhex(EXPECTED_BUILD_ID)
    out = [i for i in range(len(data)) if data.startswith(needle, i)]
    return out


# ============================================================================
# diffing (sector-optimised) and patch machinery
# ============================================================================
def diff_offsets(a: bytes, b: bytes) -> list[int]:
    """Exact CP-relative byte offsets where ``a`` and ``b`` differ."""
    if len(a) != len(b):
        raise ValueError("diff requires equal-length images")
    out: list[int] = []
    for off in range(0, len(a), SECTOR_SIZE):
        sa, sb = a[off:off + SECTOR_SIZE], b[off:off + SECTOR_SIZE]
        if sa != sb:
            out.extend(off + i for i, (x, y) in enumerate(zip(sa, sb)) if x != y)
    return out


def diff_summary(ref: bytes, img: bytes, *, keep_offsets: bool = False) -> dict:
    """Changed-byte count, dirty 4 KiB CP-relative sector offsets, optional bytes."""
    if len(ref) != len(img):
        raise ValueError("diff requires equal-length images")
    count = 0
    sectors: list[int] = []
    offsets: list[int] = [] if keep_offsets else None
    for off in range(0, len(ref), SECTOR_SIZE):
        sr, si = ref[off:off + SECTOR_SIZE], img[off:off + SECTOR_SIZE]
        if sr == si:
            continue
        sectors.append(off)
        for i, (x, y) in enumerate(zip(sr, si)):
            if x != y:
                count += 1
                if keep_offsets:
                    offsets.append(off + i)
    return {
        "changed_byte_count": count,
        "dirty_4k_sector_count": len(sectors),
        "cp_sector_offsets": sectors,
        "nor_sector_offsets": [OSPI_CP_OFFSET + s for s in sectors],
        "nor_sector_files": [f"nor_{OSPI_CP_OFFSET + s:08x}.bin" for s in sectors],
        "cp_offsets": offsets,
    }


def patch_offsets(tier: str) -> set[int]:
    """CP-relative byte offsets touched by a tier's in-place patch bytes."""
    out: set[int] = set()
    for p in TIERS[tier]["patches"]:
        exp = bytes.fromhex(p["expected"])
        base = p["va"] - CP_LOAD_BASE
        out.update(range(base, base + len(exp)))
    return out


def apply_patches(base: bytes, patches: list[dict]) -> bytes:
    """Apply an ordered list of in-place patches, verifying expected bytes."""
    data = bytearray(base)
    occupied: set[int] = set()
    for p in patches:
        off = p["va"] - CP_LOAD_BASE
        exp = bytes.fromhex(p["expected"])
        new = bytes.fromhex(p["patched"])
        if not exp or len(exp) != len(new):
            raise ValueError(f"{p.get('name')}: invalid patch length")
        if off < 0 or off + len(exp) > len(data):
            raise ValueError(f"{p.get('name')}: patch out of bounds")
        loc = set(range(off, off + len(exp)))
        if loc & occupied:
            raise ValueError(f"{p.get('name')}: overlapping patches")
        occupied |= loc
        if bytes(data[off:off + len(exp)]) != exp:
            raise ValueError(
                f"{p.get('name')}: expected {exp.hex()} at {p['va']:#x}, "
                f"found {bytes(data[off:off+len(exp)]).hex()}")
        data[off:off + len(exp)] = new
    return bytes(data)


def changed_bytes(base: bytes, patched: bytes, patches: list[dict]) -> list[dict]:
    """Report the exact byte deltas introduced by the patches."""
    rows = []
    for p in patches:
        off = p["va"] - CP_LOAD_BASE
        exp = bytes.fromhex(p["expected"])
        new = bytes.fromhex(p["patched"])
        rows.append({
            "name": p["name"],
            "va": f"0x{p['va']:08X}",
            "cp_offset": f"0x{off:08X}",
            "expected": exp.hex(),
            "patched": new.hex(),
            "changed_byte_offsets": [f"0x{off + i:08X}" for i, (a, b) in enumerate(zip(exp, new)) if a != b],
            "changed_byte_count": sum(1 for a, b in zip(exp, new) if a != b),
        })
    return rows


def assert_zero_overlap(custom_diff_offsets: set[int], patch_offs: set[int]) -> None:
    """Fail closed if a tier patch touches any byte the Custom-LUT image changed."""
    overlap = set(custom_diff_offsets) & set(patch_offs)
    if overlap:
        raise AssertionError(
            "Tier patch overlaps Custom-LUT CP diffs at: "
            + ", ".join(hex(x) for x in sorted(overlap)))


def assert_expected_bytes_present(base: bytes, patches: list[dict]) -> None:
    """Every patch's expected (stock) instruction bytes must be verbatim in base."""
    for p in patches:
        off = p["va"] - CP_LOAD_BASE
        exp = bytes.fromhex(p["expected"])
        got = bytes(base[off:off + len(exp)])
        if got != exp:
            raise AssertionError(
                f"Expected stock bytes {exp.hex()} not found at VA {p['va']:#x} "
                f"(found {got.hex()})")


# ============================================================================
# output-directory guard
# ============================================================================
def _guard_output_dir(output_dir: Path, allowed_root: Path = ALLOWED_ROOT) -> None:
    output_dir = Path(output_dir).resolve()
    allowed = Path(allowed_root).resolve()
    if allowed not in output_dir.parents:
        raise ValueError(
            f"Refusing output outside {allowed}: {output_dir}")
    for prot in PROTECTED_ROOTS:
        p = prot.resolve()
        if output_dir == p or p in output_dir.parents:
            raise ValueError(f"Refusing protected output directory: {output_dir}")


# ============================================================================
# package build
# ============================================================================
def build(package_dir: Path,
          tier: str,
          *,
          custom_lut_path: Path = CUSTOM_LUT_CP,
          stock_path: Path = STOCK_CP,
          force: bool = False,
          allowed_root: Path = ALLOWED_ROOT,
          extra_manifest: dict | None = None) -> dict:
    """Build one tier package. Pure offline; directory must be new unless force."""
    if tier not in TIERS:
        raise ValueError(f"Unknown tier: {tier}")
    package_dir = Path(package_dir).resolve()
    _guard_output_dir(package_dir, allowed_root)

    base = _read(custom_lut_path)
    stock = _read(stock_path)
    validate_custom_lut(base)
    validate_stock(stock)

    patches = TIERS[tier]["patches"]
    # Gate 0: expected stock instructions must be verbatim in the base image.
    assert_expected_bytes_present(base, patches)
    # Gate 0b: the tier patches must not touch any Custom-LUT CP diff byte.
    custom_diff = set(diff_offsets(stock, base))
    assert_zero_overlap(custom_diff, patch_offsets(tier))

    patched = apply_patches(base, patches)
    if len(patched) != CP_SIZE:
        raise AssertionError("Patched image changed length")

    # Gate: embedded Custom-LUT BUILD_ID must be present and byte-identical.
    base_ids = build_id_offsets(base)
    if not base_ids:
        raise AssertionError("Embedded Custom-LUT BUILD_ID not found in base")
    patched_ids = build_id_offsets(patched)
    if patched_ids != base_ids:
        raise AssertionError("BUILD_ID offsets changed by patching")

    # bswap16 full image and bounds.
    payload = bswap16(patched)
    if bswap16(payload) != patched:
        raise AssertionError("bswap16 not involutive")
    if OSPI_CP_OFFSET + len(payload) > OSPI_SIZE:
        raise AssertionError("CP payload exceeds declared OSPI-NOR bounds")

    # Reference comparisons.
    vs_custom = diff_summary(base, patched, keep_offsets=True)
    vs_stock = diff_summary(stock, patched, keep_offsets=False)
    if vs_custom["changed_byte_count"] == 0:
        raise AssertionError("No changes vs Custom-LUT base; refusing empty package")

    # Existing-dir policy.
    if package_dir.exists():
        if not force:
            raise FileExistsError(f"Refusing existing output directory: {package_dir}")
        _guard_output_dir(package_dir, allowed_root)  # re-check before destructive remove
        shutil.rmtree(package_dir)
    package_dir.mkdir(parents=True, exist_ok=False)

    # Write primary artifacts.
    (package_dir / "cpapp-b.bin").write_bytes(patched)
    (package_dir / "cpapp-b.ospi-bswap16.bin").write_bytes(payload)

    # Dirty-sector exports (content = exact slice of the swapped payload).
    sector_rows = {}
    for sub, summary in (("nor-delta-vs-custom-lut", vs_custom),
                         ("nor-delta-vs-stock", vs_stock)):
        out_dir = package_dir / sub
        out_dir.mkdir(parents=True, exist_ok=True)
        rows = []
        for cp_off in summary["cp_sector_offsets"]:
            nor_off = OSPI_CP_OFFSET + cp_off
            chunk = payload[cp_off:cp_off + SECTOR_SIZE]
            if len(chunk) != SECTOR_SIZE:
                raise AssertionError("Short sector slice")
            name = f"nor_{nor_off:08x}.bin"
            (out_dir / name).write_bytes(chunk)
            rows.append({
                "file": f"{sub}/{name}",
                "nor_offset": f"0x{nor_off:08X}",
                "cp_sector_offset": f"0x{cp_off:08X}",
                "sha256": sha256(chunk),
                "size": len(chunk),
            })
        sector_rows[sub] = rows

    # Manifest.
    build_id_preserved = all(
        patched[o:o + 16] == bytes.fromhex(EXPECTED_BUILD_ID) for o in base_ids)
    manifest = {
        "schema": 1,
        "package": tier,
        "title": TIERS[tier]["title"],
        "description": TIERS[tier]["description"],
        "status": ("offline experimental research artifact; NOT hardware-tested; "
                   "does NOT claim a 15-fps unlock"),
        "hardware_ready": False,
        "experimental": True,
        "tier_a_included": tier == "tier-b-custom-lut-cadence-plus-mask",
        "inputs": {
            "custom_lut_base": {
                "path": _rel(CUSTOM_LUT_CP),
                "sha256": sha256(base),
                "size": len(base),
                "read_only": True,
            },
            "stock_reference": {
                "path": _rel(STOCK_CP),
                "sha256": sha256(stock),
                "size": len(stock),
                "read_only": True,
                "used_for": "zero-overlap proof and full NOR dirty-sector diffing",
            },
        },
        "embedded_build_id": {
            "value": EXPECTED_BUILD_ID,
            "file_offsets": [f"0x{o:08X}" for o in base_ids],
            "cp_vas": [f"0x{CP_LOAD_BASE + o:08X}" for o in base_ids],
            "present_in_base": True,
            "preserved_identical": build_id_preserved,
        },
        "patches": changed_bytes(base, patched, patches),
        "outputs": {
            "cpapp_b": {
                "file": "cpapp-b.bin",
                "sha256": sha256(patched),
                "size": len(patched),
            },
            "ospi_bswap16": {
                "file": "cpapp-b.ospi-bswap16.bin",
                "sha256": sha256(payload),
                "size": len(payload),
                "nor_raw_offset": f"0x{OSPI_CP_OFFSET:08X}",
                "byte_order": "bswap16",
            },
        },
        "ospi": {
            "cp_raw_offset": f"0x{OSPI_CP_OFFSET:08X}",
            "capacity": f"0x{OSPI_SIZE:08X}",
            "byte_order": "bswap16",
            "sector_size": SECTOR_SIZE,
            "payload_only": True,
            "preserve_all_other_nor_bytes": True,
            "authority": "user-supplied hardware context; not measured by this offline build",
        },
        "diff_vs_custom_lut": {
            "changed_byte_count": vs_custom["changed_byte_count"],
            "cp_offsets": [f"0x{o:08X}" for o in vs_custom["cp_offsets"]],
            "cp_vas": [f"0x{CP_LOAD_BASE + o:08X}" for o in vs_custom["cp_offsets"]],
            "dirty_4k_sector_count": vs_custom["dirty_4k_sector_count"],
            "nor_sector_files": [r["file"] for r in sector_rows["nor-delta-vs-custom-lut"]],
        },
        "diff_vs_stock": {
            "changed_byte_count": vs_stock["changed_byte_count"],
            "dirty_4k_sector_count": vs_stock["dirty_4k_sector_count"],
            "nor_sector_offsets": [f"0x{x:08X}" for x in vs_stock["nor_sector_offsets"]],
            "nor_sector_files": [r["file"] for r in sector_rows["nor-delta-vs-stock"]],
        },
        "zero_overlap_proof": {
            "custom_lut_diff_byte_count": len(custom_diff),
            "tier_patch_byte_count": len(patch_offsets(tier)),
            "intersection": [],
            "passed": True,
        },
        "dirty_sectors": sector_rows,
        "preserved": [
            "0x4509E8 Gate 2 declared-capability check (lif+1..32)",
            "mounted lens real lif capability bitmap",
            "Custom-LUT photo-look components",
            "a9csnd hooks",
            "embedded Custom-LUT BUILD_ID",
            "AF / motor / aperture / IS / boot / MMU",
        ],
        "limitations": [
            "No hardware measurement; 15-fps unlock and physical safety NOT established",
            "Synthetic Unicorn verification only; not a measured lens ACK or timing",
            "OSPI-NOR dirty sectors computed against reference images, not live NOR",
            "Not to be flashed without an independent dry-run/backup routine",
        ],
        "rollback_reference": {
            "custom_lut_base": _rel(CUSTOM_LUT_CP),
            "custom_lut_base_sha256": EXPECTED_CUSTOM_SHA256,
            "pre_clut_backup": "output/pre-clut-backup/",
        },
    }
    if extra_manifest:
        manifest.update(extra_manifest)

    manifest_text = json.dumps(manifest, indent=2) + "\n"
    (package_dir / "manifest.json").write_text(manifest_text, encoding="utf-8")

    _write_sha256sums(package_dir)
    return manifest


def _iter_artifacts(package_dir: Path) -> list[Path]:
    names = ["cpapp-b.bin", "cpapp-b.ospi-bswap16.bin", "manifest.json"]
    files = [package_dir / n for n in names]
    for sub in ("nor-delta-vs-custom-lut", "nor-delta-vs-stock"):
        d = package_dir / sub
        if d.is_dir():
            files.extend(sorted(p for p in d.iterdir() if p.is_file()))
    return files


def _write_sha256sums(package_dir: Path) -> None:
    lines = []
    for path in _iter_artifacts(package_dir):
        rel = path.relative_to(package_dir).as_posix()
        lines.append(f"{sha256(path.read_bytes())}  {rel}")
    (package_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_package(package_dir: Path) -> dict:
    """Independently re-read every written artifact and self-verify from disk."""
    package_dir = Path(package_dir).resolve()
    cp = (package_dir / "cpapp-b.bin").read_bytes()
    ospi = (package_dir / "cpapp-b.ospi-bswap16.bin").read_bytes()
    if len(cp) != CP_SIZE:
        raise AssertionError(f"{package_dir.name}: cpapp-b.bin wrong size")
    if bswap16(cp) != ospi:
        raise AssertionError(f"{package_dir.name}: bswap16(cpapp-b.bin) != ospi payload")

    manifest = json.loads((package_dir / "manifest.json").read_text())
    sector_files = []
    for sub in ("nor-delta-vs-custom-lut", "nor-delta-vs-stock"):
        d = package_dir / sub
        if not d.is_dir():
            raise AssertionError(f"{package_dir.name}: missing {sub}")
        for f in sorted(d.glob("nor_*.bin")):
            data = f.read_bytes()
            if len(data) != SECTOR_SIZE:
                raise AssertionError(f"{f}: not a 4 KiB sector")
            nor_off = int(f.stem[4:], 16)
            cp_off = nor_off - OSPI_CP_OFFSET
            if ospi[cp_off:cp_off + SECTOR_SIZE] != data:
                raise AssertionError(f"{f}: does not match ospi payload slice")
            sector_files.append((sub, f.name, nor_off, cp_off))

    # Recompute dirty sectors from the on-disk CP image and compare file sets, so
    # a stale/partial export can never pass verification.
    base = _read(CUSTOM_LUT_CP)
    stock = _read(STOCK_CP)
    for sub, ref in (("nor-delta-vs-custom-lut", base), ("nor-delta-vs-stock", stock)):
        expected_names = set(diff_summary(ref, cp)["nor_sector_files"])
        actual_names = {f.name for f in (package_dir / sub).glob("nor_*.bin")}
        if expected_names != actual_names:
            raise AssertionError(
                f"{package_dir.name}/{sub}: sector file set mismatch "
                f"(missing={sorted(expected_names - actual_names)}, "
                f"extra={sorted(actual_names - expected_names)})")
        if manifest["inputs"]["stock_reference"]["sha256"] != EXPECTED_STOCK_SHA256:
            raise AssertionError("stock reference identity changed during verify")

    # SHA256SUMS.txt must cover every artifact and match byte-for-byte.
    sums_path = package_dir / "SHA256SUMS.txt"
    listed = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        listed[rel] = digest
    on_disk = set()
    for path in _iter_artifacts(package_dir):
        rel = path.relative_to(package_dir).as_posix()
        on_disk.add(rel)
        if rel not in listed:
            raise AssertionError(f"SHA256SUMS missing {rel}")
        if sha256(path.read_bytes()) != listed[rel]:
            raise AssertionError(f"SHA256SUMS mismatch for {rel}")
    if on_disk != set(listed):
        raise AssertionError("SHA256SUMS lists files not on disk")

    return {
        "package": manifest["package"],
        "cpapp_sha256": sha256(cp),
        "ospi_sha256": sha256(ospi),
        "bswap16_roundtrip": True,
        "sectors_verified": len(sector_files),
        "sha256sums_verified": True,
        "manifest_hardware_ready": manifest["hardware_ready"],
        "changed_vs_custom": manifest["diff_vs_custom_lut"]["changed_byte_count"],
        "changed_vs_stock": manifest["diff_vs_stock"]["changed_byte_count"],
    }


# ============================================================================
# optional Unicorn gate replay (single source of truth shared with the tests)
# ============================================================================
def _ensure_replay_path() -> None:
    for p in (str(HERE), str(HERE / "tests")):
        if p not in sys.path:
            sys.path.insert(0, p)


def replay_gates(images: dict) -> dict:
    """Run the offline Unicorn gate checks on the *actual generated* images.

    Reuses ``tests/lens_c932_replay.py`` helpers. All state is synthetic; this
    proves instruction-level control flow, not physical lens timing. Lazy import
    keeps the base builder importable without the test tree.
    """
    _ensure_replay_path()
    import lens_c932_replay as m
    from lens_unlock_replay import CP, LENS
    from test_lens_archived_cadence import (
        ARCHIVES, PARAM_RAM, bind_second, read_parameter,
    )

    blob = (ARCHIVES / "CX89601_CN2.bin").read_bytes()

    def classifier(image):
        vm = CP(image)
        vm.lens(m.IDENT)
        return {"flag": vm.read(0x1BD1328, 1)[0], "predicate": vm.run(0xB2FC7C)}

    def hiplus(image):
        vm = CP(image)
        vm.lens(m.IDENT)
        bind_second(vm, blob)
        if read_parameter(vm, 0x300AF, PARAM_RAM, 256) != 256:
            raise AssertionError("archive parameter read failed")
        interval = m.primary_from_archive(vm, 3)  # Hi+ selector
        for pc in (0xB2FC7C, 0xBD18A2, 0x554D54):
            if pc not in vm.trace:
                raise AssertionError(f"cadence trace missing {pc:#x}")
        mode = m.sequencer_mode(vm, interval)
        return {"interval_ms": interval, "queued_sequencer_mode": mode}

    def empty_lif(image):
        vm = CP(image)
        vm.lens(m.IDENT)
        vm.u.mem_write(LENS + 1, bytes(32))
        vm.byte(0x14BA660, 1)
        vm.byte(0x1BD0D95, 0)
        return [c for c in range(1, 256) if vm.run(0x4509E8, c)]

    def wait_summary(image, ident, advertise4a):
        row = m.wait_chain(image, ident, advertise4a)
        return {
            "supported_4a": row["supported_4a"],
            "opcode": row["opcode"],
            "exclusion_q8": row["exclusion_q8"],
        }

    report = {}
    for name, image in images.items():
        cmds = m.command_inventory(image, m.IDENT)
        native_cmds = m.command_inventory(image, 0x1F73)
        report[name] = {
            "classifier": classifier(image),
            "commands_c932": {"count": len(cmds), "has_0x4a": 0x4A in cmds},
            "hypothesis_a_declares_4a": {
                "support_0x4a": m.support_setup(CP(image), m.IDENT, True)},
            "hypothesis_b_lacks_4a": {
                "support_0x4a": m.support_setup(CP(image), m.IDENT, False)},
            "empty_lif_admitted": empty_lif(image),
            "cadence_hiplus": hiplus(image),
            "native_sony_0x1f73": {
                "command_count": len(native_cmds),
                "wait": wait_summary(image, 0x1F73, False),
            },
            "wait_c932": {
                "A_declares_4a": wait_summary(image, m.IDENT, True),
                "B_lacks_4a": wait_summary(image, m.IDENT, False),
            },
        }
    return report


# ============================================================================
# whole-tree build + README
# ============================================================================
def build_all(root: Path = ALLOWED_ROOT, *, force: bool = False,
              verify_replay: bool = True) -> dict:
    """Build both tier packages under ``root`` and write the shared README."""
    root = Path(root).resolve()
    # Guard the shared root without treating it as a package directory.
    for prot in PROTECTED_ROOTS:
        p = prot.resolve()
        if root == p or p in root.parents:
            raise ValueError(f"Refusing protected output root: {root}")

    base = _read(CUSTOM_LUT_CP)
    stock = _read(STOCK_CP)
    validate_custom_lut(base)
    validate_stock(stock)
    custom_diff = set(diff_offsets(stock, base))

    # Pre-compute images + zero-overlap for every tier.
    images = {"custom_lut_base": base}
    per_tier_meta = {}
    for tier in TIERS:
        patches = TIERS[tier]["patches"]
        assert_expected_bytes_present(base, patches)
        assert_zero_overlap(custom_diff, patch_offsets(tier))
        images["tierA" if tier.startswith("tier-a") else "tierB"] = apply_patches(base, patches)
        per_tier_meta[tier] = {"patch_offsets": sorted(patch_offsets(tier))}

    replay = replay_gates(images) if verify_replay else None

    if root.exists():
        if not force:
            raise FileExistsError(f"Refusing existing output root: {root}")
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)

    manifests = {}
    for tier in TIERS:
        extra = {"verification": {"replay": replay}} if replay is not None else {}
        manifests[tier] = build(root / tier, tier, force=False,
                                allowed_root=root, extra_manifest=extra)

    verify = {tier: verify_package(root / tier) for tier in TIERS}
    readme = _render_readme(manifests, replay, custom_diff)
    (root / "README.md").write_text(readme, encoding="utf-8")
    return {
        "root": str(root),
        "packages": {tier: {"path": str(root / tier),
                            "cpapp_sha256": manifests[tier]["outputs"]["cpapp_b"]["sha256"],
                            "ospi_sha256": manifests[tier]["outputs"]["ospi_bswap16"]["sha256"]}
                     for tier in TIERS},
        "verify": verify,
        "replay": replay,
    }


def _fmt_sha_table(manifests):
    lines = []
    for tier, man in manifests.items():
        lines.append(f"### `{tier}`")
        lines.append("")
        lines.append("| Artifact | Size (B) | SHA-256 |")
        lines.append("|---|---:|---|")
        out = man["outputs"]
        lines.append(f"| `cpapp-b.bin` | {out['cpapp_b']['size']} | `{out['cpapp_b']['sha256']}` |")
        lines.append(f"| `cpapp-b.ospi-bswap16.bin` | {out['ospi_bswap16']['size']} | `{out['ospi_bswap16']['sha256']}` |")
        for row in man["dirty_sectors"]["nor-delta-vs-custom-lut"]:
            lines.append(f"| `{row['file']}` | {row['size']} | `{row['sha256']}` |")
        for row in man["dirty_sectors"]["nor-delta-vs-stock"]:
            lines.append(f"| `{row['file']}` | {row['size']} | `{row['sha256']}` |")
        lines.append("")
    return lines


def _render_readme(manifests, replay, custom_diff) -> str:
    out = []
    add = out.append
    add("# Lens-burst CP / OSPI-NOR offline test packages")
    add("")
    add("Two **offline, experimental, NOT hardware-tested** CP/OSPI-NOR test packages")
    add("overlaid on the user's verified **Custom-LUT CP NOR base image**")
    add(f"(`{_rel(CUSTOM_LUT_CP)}`, SHA-256 `{EXPECTED_CUSTOM_SHA256}`).")
    add("")
    add("> **Safety / scope caveat.** These packages are research artifacts. They")
    add("> have NOT been flashed or measured on hardware. They do **not** claim a")
    add("> working 15-fps unlock, and hardware safety is NOT established. Do not")
    add("> flash without an independent dry-run + backup routine.")
    add("")
    add("Everything here is produced and re-verified offline (no camera, fastboot,")
    add("SSH, camera access, or network). The `cpapp-b.bin` is the direct input for")
    add("`flash_cetus_nor.py`; `cpapp-b.ospi-bswap16.bin` is the exact halfword-swapped")
    add(f"payload for raw OSPI-NOR offset `0x{OSPI_CP_OFFSET:08X}`.")
    add("")
    add("## Read-only inputs")
    add("")
    add("| Input | Path | Size (B) | SHA-256 |")
    add("|---|---|---:|---|")
    add(f"| Custom-LUT CP base | `{_rel(CUSTOM_LUT_CP)}` | {CP_SIZE} | `{EXPECTED_CUSTOM_SHA256}` |")
    add(f"| Official stock 4.00 CP | `{_rel(STOCK_CP)}` | {CP_SIZE} | `{EXPECTED_STOCK_SHA256}` |")
    add("")
    add("## Geometry")
    add("")
    add(f"* `CP_LOAD_BASE = 0x{CP_LOAD_BASE:08X}`")
    add(f"* `OSPI_CP_OFFSET = 0x{OSPI_CP_OFFSET:08X}`")
    add(f"* `OSPI_SIZE = 0x{OSPI_SIZE:08X}` (64 MiB)")
    add(f"* `SECTOR_SIZE = 0x{SECTOR_SIZE:X}` (4 KiB), payload uses `bswap16` halfword order")
    add("")
    add("## Zero-overlap proof")
    add("")
    add(f"The stock-vs-Custom-LUT CP diff touches **{len(custom_diff)} byte(s)**. The")
    add("intersection of that diff with **both** Tier A and Tier B patch offsets is")
    add("`set()` (EMPTY). Every tier patch's expected (stock) instruction bytes are")
    add("present verbatim in the Custom-LUT base at its patch VA.")
    add("")
    for tier, man in manifests.items():
        add(f"## {man['title']}  (`{tier}`)")
        add("")
        add(man["description"])
        add("")
        add("Patches (VA / CP offset / expected -> patched):")
        add("")
        add("| Name | VA | CP offset | Expected | Patched | Changed bytes |")
        add("|---|---|---|---|---|---:|")
        for p in man["patches"]:
            add(f"| `{p['name']}` | `{p['va']}` | `{p['cp_offset']}` | `{p['expected']}` | "
                f"`{p['patched']}` | {p['changed_byte_count']} |")
        add("")
        add(f"* Changed vs Custom-LUT base: **{man['diff_vs_custom_lut']['changed_byte_count']} byte(s)**, "
            f"dirty 4 KiB sectors: `{man['diff_vs_custom_lut']['nor_sector_files']}`")
        add(f"* Changed vs stock CP: **{man['diff_vs_stock']['changed_byte_count']} byte(s)**, "
            f"{man['diff_vs_stock']['dirty_4k_sector_count']} dirty 4 KiB sector(s)")
        add(f"* Embedded BUILD_ID `{EXPECTED_BUILD_ID}` preserved at "
            f"`{man['embedded_build_id']['file_offsets']}`: "
            f"{man['embedded_build_id']['preserved_identical']}")
        add("")
        add("Files & SHA-256:")
        add("")
        out.extend(_fmt_sha_table({tier: man}))
    if replay is not None:
        add("## Unicorn ARMv7 Thumb-2 gate replay (actual generated images)")
        add("")
        add("Computed on the ACTUAL `Custom-LUT base`, `Custom-LUT + Tier A`, and")
        add("`Custom-LUT + Tier B` `cpapp-b.bin` images by")
        add("`tests/test_lens_burst_test_packages.py` / `build_lens_burst_test_packages.replay_gates`.")
        add("Synthetic CP state; not a measured lens ACK or physical timing.")
        add("")
        add("| Image | classifier (flag,pred) | C932 cmds | has 0x4A | HypA 0x4A | HypB 0x4A | empty-lif | Hi+ ms / mode | native 0x1F73 |")
        add("|---|---|---:|---|---:|---:|---|---|---|")
        for name, r in replay.items():
            c = r["classifier"]
            w = r["native_sony_0x1f73"]["wait"]
            add(f"| `{name}` | ({c['flag']},{c['predicate']}) | {r['commands_c932']['count']} | "
                f"{r['commands_c932']['has_0x4a']} | "
                f"{r['hypothesis_a_declares_4a']['support_0x4a']} | "
                f"{r['hypothesis_b_lacks_4a']['support_0x4a']} | "
                f"{r['empty_lif_admitted']} | "
                f"{r['cadence_hiplus']['interval_ms']} / {r['cadence_hiplus']['queued_sequencer_mode']} | "
                f"{r['native_sony_0x1f73']['command_count']} cmds, op {w['opcode']:#x}, excl {w['exclusion_q8']} |")
        add("")
        add("**Interpretation.** The Custom-LUT base and Tier A keep the stock flagged")
        add("command mask (66 commands; `0x4A` stripped). Tier B admits 99 commands when")
        add("the lens fully declares its vector (including `0x4A`) yet admits **only the")
        add("invariant command 1** when the declared `lif` vector is empty — i.e. zero")
        add("capability fabrication. Hypothesis B (`lif` does not declare `0x4A`) yields")
        add("`0x17B0B28[0x4A] == 0`, identical to the low-capability Sony `0x1F73`")
        add("fallback control. Unflagged native Sony lens behaviour is unchanged across")
        add("all three images.")
        add("")
    add("## Rollback reference")
    add("")
    add("The untouched Custom-LUT base to restore to is")
    add(f"`{_rel(CUSTOM_LUT_CP)}` (`{EXPECTED_CUSTOM_SHA256}`), and the")
    add("pre-Custom-LUT NOR dirty-sector backup lives in `output/pre-clut-backup/`.")
    add("None of those protected directories are read-modified by this tool.")
    add("")
    add("## Reproduce")
    add("")
    add("```")
    add(r"..\a9m3-looks-port\.venv\Scripts\python.exe -B tools\build_lens_burst_test_packages.py --force")
    add("```")
    add("")
    return "\n".join(out)


# ============================================================================
# CLI
# ============================================================================
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=ALLOWED_ROOT,
                        help="output root (default output/lens-burst-test-packages)")
    parser.add_argument("--force", action="store_true",
                        help="replace an existing output root/packages")
    parser.add_argument("--no-replay", action="store_true",
                        help="skip the Unicorn gate replay (faster; not for final artifacts)")
    args = parser.parse_args(argv)
    result = build_all(args.root, force=args.force, verify_replay=not args.no_replay)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
