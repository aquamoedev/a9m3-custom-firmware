"""Read-only archive comparison for ILCE-9M3 4.00 (Linux/WSL, debugfs)."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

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


def main():
    layout = [("cetus_nor.bin", 51*MIB)]
    layout += [(f"nor_chunk_0x{n*MIB:x}.bin", 2*MIB) for n in range(51, 63, 2)]
    layout += [("nor_chunk_tail.bin", MIB)]
    nor = compare_parts(NOR, NOR/"nor_full_64M.bin", layout, NOR_HASH)
    reference = OUT / "a9m3-ap-library"
    baseline = reference / "nflasha15_ap_library.bin"
    if digest(baseline) != AP_HASH:
        raise ValueError("normal-function reference partition differs")
    resources = sorted(p.name for p in (reference/"share/app").glob("*.uxc"))
    if len(resources) != 68 or not all(re.fullmatch(r"string_[a-z0-9_]+[.]uxc", s)
                                       for s in resources):
        raise ValueError("unexpected menu resource list")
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
    main()
