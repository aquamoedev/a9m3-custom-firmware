"""Read-only archive comparison for ILCE-9M3 4.00 (Linux/WSL: debugfs or mtools)."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

import audit_cp_backup as cp

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "output"
NOR = ROOT.parent / "a9m3-unbrick/backups"
NOR_HASH = "3ac7499345e2e292a25bc14967ba2f25fc62e24da29c75861034b467eb43c642"
AP_HASH = "e422f4ba456285a5a9de74b0190af6b98876e2ae80b3821c23bedf8b18b6423b"
MIB = 1 << 20


def blocks(f):
    while True:
        block = f.read(MIB)
        if not block:
            return
        yield block


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in blocks(f):
            h.update(block)
    return h.hexdigest()


def compare_parts(folder, archive, layout, expected):
    h = hashlib.sha256()
    with archive.open("rb") as src:
        for name, size in layout:
            part = folder / name
            if part.stat().st_size != size:
                raise ValueError(f"wrong segment size: {name}")
            with part.open("rb") as seg:
                for block in blocks(seg):
                    if src.read(len(block)) != block:
                        raise ValueError(f"archive differs from {name}")
                    h.update(block)
        if src.read(1) or h.hexdigest() != expected:
            raise ValueError("archive length or pinned digest differs")
    return h.hexdigest()


def member_hash(image, member):
    # debugfs can return zero even for a missing member; reject diagnostics.
    with subprocess.Popen(["/usr/sbin/debugfs", "-R", "cat " + member, str(image)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        h = hashlib.sha256()
        for block in blocks(p.stdout):
            h.update(block)
        diagnostic = p.stderr.read().splitlines()
        if p.wait() or len(diagnostic) != 1 or not diagnostic[0].startswith(b"debugfs "):
            raise ValueError(f"could not read {member} from {image.name}: {diagnostic}")
    return h.hexdigest()


def staging_comparison():
    """Compare named files inside historical FAT images with the physical backup."""
    if digest(cp.ARCHIVE) != NOR_HASH:
        raise ValueError("unexpected full NOR archive")
    nor = cp.audit(cp.ARCHIVE, cp.STOCK, cp.SECTORS)
    if not nor["factory_match"] or nor["matching_sectors"] != nor["saved_sectors"]:
        raise ValueError("physical backup does not match its CP reference/sector files")
    # Pin the named research build independently of the older 'combined'
    # image; the shared filenames alone don't identify an installation.
    research = OUT / "research/photo-look-components/d004099"
    manifest = json.loads((research/"build-manifest.json").read_text(encoding="utf-8"))
    candidate_hash = digest(research/"cp/cpapp-b.bin")
    if (manifest["source_commit"] != "d0040992a7c332120238e66e99ea2a74bca973b6"
            or manifest["device_image"] is not None or manifest["lens_unlock"]
            or candidate_hash != "a38a2cc307f658850eb0e627007cc13a89f45e4077ffccfb921b29043aaffcc7"
            or candidate_hash != manifest["cpapp"]["sha256_out"]):
        raise ValueError("research CP identity differs from its manifest")
    refs = {"archived_physical_cp": nor["archived_cp_sha256"],
            "research_d004099": candidate_hash,
            "older_combined": digest(OUT/"a9m3-combined/cp/cpapp-b.bin"),
            "experimental_lens_build": digest(OUT/"a9m3-lens-unlock/cpapp-b.bin")}
    if (refs["older_combined"] != "81c11d7f6cd9c804db7f49d6548509d71240153ab187a8d5e61fbb6b5718c899"
            or refs["experimental_lens_build"] != "3b11155e7d7519d9caccbc04c8e51e0774273760ac3aba7239e183825f771a25"):
        raise ValueError("historical comparison builds changed")
    files = [OUT/"live-backup/nflasha8_live.bin", OUT/"pre-clut-backup/nflasha8_pre.bin"]
    files += [OUT/"fastboot-flash"/f"nflasha8_{suffix}.bin"
              for suffix in ("combined", "lens_unlock", "user_img_safe")]
    files += [NOR/name for name in ("nflasha8.bin", "nflasha8_current_20261024.bin",
                                    "nflasha8_pre20261025.bin", "nflasha8_readback.bin",
                                    "final_20261025/nflasha8.bin")]
    # Fixed allowlist from the extracted 4.00 staging filesystem. The
    # additional nor_ldr.img in these archives has no loose package peer.
    names = ("DGU.bin", "DmmCfg.bin", "MIS.bin", "OldAmtCL.bin", "SysSound.bin",
             "cpImg.dat", "loader_spi.bin", "mini_ldr.bin", "pcie_phy_fw.bin", "tomco.txt")
    peers = {name: digest(cp.STOCK.parent/name) for name in names}
    def fat_member(image, name, length):
        r = subprocess.run(["mcopy", "-i", str(image), "::/" + name, "-"],
                           capture_output=True, check=True)
        if r.stderr or len(r.stdout) != length:
            raise ValueError(f"unexpected FAT member length or diagnostics: {image}: {name}")
        return hashlib.sha256(r.stdout).hexdigest()
    rows = {}
    for image in files:
        cp.regular(image, 64*MIB)
        # Read through the FAT directory and cluster chain; no guessed raw
        # offset, mount, filesystem repair or binary patch.
        member = fat_member(image, "cpapp-b.bin", cp.LENGTH)
        others = {n: fat_member(image, n, (cp.STOCK.parent/n).stat().st_size) for n in names}
        rows[image.relative_to(ROOT.parent).as_posix()] = {
            "partition_sha256": digest(image), "cp_bytes": cp.LENGTH, "cp_sha256": member,
            "matches": [name for name, h in refs.items() if h == member],
            "archived_nor_ldr_img_sha256": fat_member(image, "nor_ldr.img", 417792),
            "different_companions": {n: h for n, h in others.items() if h != peers[n]}}
    return {"scope": "local archive identity only; no device read, install or recovery test",
            "nor_sha256": NOR_HASH, "references": refs,
            "package_companion_sha256": peers, "archived_nor_ldr_img_bytes": 417792,
            "staging_images": rows}


def menu_resources(reference):
    resources = sorted(p.name for p in (reference/"share/app").glob("*.uxc"))
    if len(resources) != 68 or not all(re.fullmatch(r"string_[a-z0-9_]+[.]uxc", s)
                                       for s in resources):
        raise ValueError("unexpected menu resource list")
    return resources


def restore_record_comparison():
    """Resolve the October AP15 report against the files currently on disk."""
    base = NOR.parent
    report = json.loads((base/"restore-report-2026-10-24.json").read_text(encoding="utf-8-sig"))
    files = {"restore_image": "nflasha15_restore_official_20261024.bin",
             "readback": "nflasha15_readback.bin"}
    rows = {}
    for key, name in files.items():
        if report["partition"] != "nflasha15" or report[key] != "backups/" + name:
            raise ValueError("unexpected AP15 restore report")
        p = cp.regular(NOR/name, report["partition_size"])
        h = digest(p)
        rows[key] = {"file": report[key], "expected_sha256": report[key+"_sha256"],
                     "actual_sha256": h, "matches_report": h == report[key+"_sha256"],
                     "app_sha256": member_hash(p, "/lib/appFw.so")}
    differences = {}
    names = menu_resources(OUT/"a9m3-ap-library")
    for name in names:
        hashes = {k: member_hash(NOR/v, "/share/app/" + name) for k, v in files.items()}
        if hashes["restore_image"] != hashes["readback"]:
            differences[name] = hashes
    peers = ["recovery-all-official-20261025/pre/nflasha15.bin",
             "backups/final_20261025/nflasha15.bin", "backups/nflasha15_recheck.bin",
             "backups/nflasha15_postfix_20261025.bin"]
    return {"scope": "historical AP partition files only; no device or physical CP recovery test",
            "report": "restore-report-2026-10-24.json", "partition_bytes": report["partition_size"],
            "records": rows, "menu_files_compared": len(names), "menu_differences": differences,
            "other_archive_sha256": {name: digest(base/name) for name in peers},
            "recorded_cold_boot": {k: report["cold_boot_result"][k]
                                   for k in ("camera_boots", "preview", "shutter", "memory_card_insertion")}}


def main():
    layout = [("cetus_nor.bin", 51*MIB)]
    layout += [(f"nor_chunk_0x{n*MIB:x}.bin", 2*MIB) for n in range(51, 63, 2)]
    layout += [("nor_chunk_tail.bin", MIB)]
    nor = compare_parts(NOR, NOR/"nor_full_64M.bin", layout, NOR_HASH)
    reference = OUT / "a9m3-ap-library"
    baseline = reference / "nflasha15_ap_library.bin"
    if digest(baseline) != AP_HASH:
        raise ValueError("normal-function reference partition differs")
    resources = menu_resources(reference)
    members = ["/lib/appFw.so"] + ["/share/app/" + s for s in resources]
    ref = {s: member_hash(baseline, s) for s in members}
    if any(ref[s] != digest(reference / s[1:]) for s in members):
        raise ValueError("loose reference files differ from pinned partition")
    groups = {}
    for folder, suffix in [("live-backup", "live"), ("pre-clut-backup", "pre")]:
        data = {}
        for n in (5, 7, 8, 15):
            path = OUT / folder / f"nflasha{n}_{suffix}.bin"
            if not path.is_file():
                data[str(n)] = None
                continue
            entry = {"bytes": path.stat().st_size, "sha256": digest(path)}
            if n == 15:
                actual = {s: member_hash(path, s) for s in members}
                entry.update(app_sha256=actual[members[0]], app_matches=actual[members[0]] == ref[members[0]],
                             menu_files_compared=len(resources),
                             different_menu_files=[s for s in members[1:] if ref[s] != actual[s]])
            data[str(n)] = entry
        groups[folder] = data
    print(json.dumps({"scope": "historical files; no device or recovery test",
                      "nor_bytes": 64*MIB, "matching_segments": len(layout), "nor_sha256": nor,
                      "reference_ap15_sha256": AP_HASH, "reference_app_sha256": ref[members[0]],
                      "groups": groups}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--staging", action="store_true", help="compare CP staging files with archived NOR")
    mode.add_argument("--ap-restore-record", action="store_true", help="compare the AP15 restore report with its named files")
    args = parser.parse_args()
    if args.ap_restore_record:
        print(json.dumps(restore_record_comparison(), indent=2))
    elif args.staging:
        print(json.dumps(staging_comparison(), indent=2))
    else:
        main()
