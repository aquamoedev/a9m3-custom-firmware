"""Build an isolated AP-only library or native still-controls profile."""
import argparse
import hashlib
import json
import shutil
from pathlib import Path
import build_a9m3_combined as b

def build(out: Path, *, native_scalars=False):
    out.mkdir(exist_ok=False, parents=True)
    csnd, sound_syms = b.compile_a9csnd_ap()
    chain = b.HERE / "build" / "ap-library" / "chain.ld"
    chain.parent.mkdir(exist_ok=True, parents=True)
    b.write_chain_ld(sound_syms, chain)
    clut, syms = b.compile_a9clut_ap(chain, library_only=not native_scalars, native_scalars=native_scalars)
    if any(name in syms for name in ("rpc_call", "a9clut_ap_ipc_ping", "a9clut_ap_ipc_upload")):
        raise ValueError("unexpected private CP transport in local library")
    info = b.patch_appfw_combined(csnd, sound_syms, clut, syms, out / "lib/appFw.so", library_only=not native_scalars, native_scalars=native_scalars)
    # Common patcher lists these symbols even if the corresponding hooks were omitted.
    excluded = ["clut_power_on", "clut_snd_init"]
    if not native_scalars:
        excluded += ["clut_c6_dispatch", "clut_c7_dispatch", "clut_c6_pres", "clut_c7_pres"]
    for key in excluded:
        info["symbols"].pop(key)
    resources = {}
    count = b.patch_all_uxc(out / "share/app", expected_hashes=resources, native_scalars=native_scalars)
    if count != 68: raise ValueError(f"expected 68 language files, got {count}")
    manifest = {"target": "ILCE-9M3 4.00", "profile": ("AP native ST controls on still-mode entry + custom shutter sound" if native_scalars else
                "AP library only: import/manage/delete + custom shutter sound"), "native_still_controls": native_scalars,
                "native_scalar_strength": native_scalars, "cp_image": None, "live_lut": False, "lens_unlock": False,
                "uxc_sha256": resources, "appFw": info, "uxc_count": count}
    if hashlib.sha256((out / "lib/appFw.so").read_bytes()).hexdigest() != info["sha256_out"]:
        raise ValueError("AP readback mismatch")
    for name, digest in resources.items():
        if hashlib.sha256((out / "share/app" / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"UXC readback mismatch: {name}")
    if native_scalars:
        # Archive the same link that supplied this AP, before a later build
        # can replace it. The partition contains only the executable and UXC.
        saved = out / clut.name
        shutil.copyfile(clut, saved)
        manifest["replay_elf_sha256"] = hashlib.sha256(saved.read_bytes()).hexdigest()
    (out / "build-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(out, info["sha256_out"])
    return manifest

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory; existing builds are never overwritten")
    parser.add_argument("--native-scalars", action="store_true", help="enable eight native still-mode controls; no CP LUT")
    args = parser.parse_args()
    build(args.output, native_scalars=args.native_scalars)
