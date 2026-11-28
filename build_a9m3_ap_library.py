"""Build the AP-only local LUT library profile, without changing Round 4 outputs."""
import json
import build_a9m3_combined as b

OUT = b.HERE / "output" / "a9m3-ap-library"

def build():
    OUT.mkdir(exist_ok=True, parents=True)
    csnd, sound_syms = b.compile_a9csnd_ap()
    chain = b.HERE / "build" / "ap-library" / "chain.ld"
    chain.parent.mkdir(exist_ok=True, parents=True)
    b.write_chain_ld(sound_syms, chain)
    clut, syms = b.compile_a9clut_ap(chain, library_only=True)
    if any(name in syms for name in ("rpc_call", "a9clut_ap_ipc_ping", "a9clut_ap_ipc_upload")):
        raise ValueError("unexpected private CP transport in local library")
    info = b.patch_appfw_combined(csnd, sound_syms, clut, syms, OUT / "lib/appFw.so", library_only=True)
    # Common patcher lists these symbols even if the corresponding hooks were omitted.
    for key in ("clut_power_on", "clut_snd_init", "clut_leaf_402f", "clut_capture_cmd",
                "clut_c6_dispatch", "clut_c7_dispatch", "clut_c6_pres", "clut_c7_pres"):
        info["symbols"].pop(key)
    count = b.patch_all_uxc(OUT / "share/app")
    if count != 68: raise ValueError(f"expected 68 language files, got {count}")
    manifest = {"target": "ILCE-9M3 4.00", "profile": "AP library only: import/manage/delete + custom shutter sound",
                "cp_image": None, "live_lut": False, "appFw": info, "uxc_count": count}
    (OUT / "build-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(OUT, info["sha256_out"])
    return manifest

if __name__ == "__main__":
    build()
