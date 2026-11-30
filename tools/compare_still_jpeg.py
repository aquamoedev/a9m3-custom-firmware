"""Compare repeated, fixed-scene main JPEGs. Reports differences, not LUT attribution."""
import argparse
import hashlib
from itertools import combinations, product
import json
from pathlib import Path
import struct
import sys

import numpy as np
from PIL import Image


def recipe_control(folder, groups, pair, contrast="both"):
    """Check the declared capture inputs only; no inference from image pixels."""
    if not isinstance(pair, dict) or len(pair) != 2 or not pair.keys() <= groups.keys():
        raise ValueError("recipe_pair must map two capture group names to recipe files")
    source = Path(__file__).resolve().parents[2] / "sony-a7m4-custom-firmware/training/source"
    sys.path.insert(0, str(source))
    try:
        import look_v2
    finally:
        sys.path.pop(0)
    records, tables, defaults = {}, [], []
    for name, filename in pair.items():
        with (folder / filename).open("rb") as stream:
            raw = stream.read(look_v2.MAX_BYTES + 1)
        doc = look_v2.parse(raw)
        if doc["draft"]:
            raise ValueError(f"{filename}: draft recipe")
        native = look_v2.compile_native(doc)
        defaults.append(doc["defaults"])
        records[name] = {"file": filename, "sha256": hashlib.sha256(raw).hexdigest(),
                         "payload_sha256": doc["payload_sha256"]}
        branches = {}
        for branch in ("live", "photo"):
            # The reference compiler appends eight int16 defaults to photo.
            data = native[branch][:-16] if branch == "photo" else native[branch]
            branches[branch] = {"coefficients": data[:48], "matrices": data[48:624],
                                "gamma": data[624:], "grid": native["grids"][branch]}
        # Comparing two looks cannot detect a swapped live/photo matrix
        # when each look uses the same matrix on both branches. Give one
        # discriminating authored term, in reference compiler order.
        live, photo = (struct.unpack("<288h", branches[b]["matrices"]) for b in ("live", "photo"))
        indices = [i for i in range(288) if live[i] != photo[i]]
        witness = None
        if indices:
            i = max(indices, key=lambda k: abs(live[k] - photo[k]))
            witness = {"endpoint": i // 96, "group": i // 6 % 16, "term": i % 6,
                       "live": live[i], "photo": photo[i]}
        records[name]["live_vs_photo_matrix"] = {"different_terms": len(indices), "witness": witness}
        tables.append(branches)
    if defaults[0] != defaults[1]:
        raise ValueError("recipe_pair: eight native defaults must match")
    different = {b: [k for k, v in t.items() if v != tables[1][b][k]]
                 for b, t in tables[0].items()}
    changed = {b for b, keys in different.items() if keys}
    if contrast == 'both':
        if changed != {'live', 'photo'}:
            raise ValueError("recipe_pair: color tables must differ on both live and photo paths")
    elif contrast not in ('photo_only','live_only') or changed != {contrast[:-5]}:
        raise ValueError(f"recipe_pair: compiled branches do not match declared contrast {contrast!r}")
    return {"contrast": contrast, "recipes": records, "defaults": defaults[0], "different_tables": different}


def samples(stream, size, regions):
    name = Path(stream.name).name
    with Image.open(stream) as im:
        if im.format != "JPEG" or im.size != size or im.mode != "RGB":
            raise ValueError(f"{name}: expected RGB JPEG at {size}")
        exif = im.getexif()
        shot = exif.get_ifd(0x8769)
        if str(exif.get(0x110, "")).strip() != "ILCE-9M3":
            raise ValueError(f"{name}: missing or different camera model")
        # Standard EXIF cannot establish that two manual WB presets, lighting
        # or firmware identities agree. These remain part of the capture log.
        tags = (0x829A, 0x829D, 0x8827, 0x920A, 0xA403, 0xA001)
        if any(shot.get(tag) is None for tag in tags) or shot[0xA403] != 1:
            raise ValueError(f"{name}: incomplete exposure data or non-manual WB")
        signature = (exif.get(0x112, 1), *(shot[tag] for tag in tags))
        if signature[0] != 1:
            raise ValueError(f"{name}: use the specified landscape sensor coordinates")
        im.load()  # decode the primary JPEG, never a thumbnail embedded in EXIF
        primary = hashlib.sha256()
        for y in range(0,im.height,64):
            primary.update(im.crop((0,y,im.width,min(y+64,im.height))).tobytes())
        rgb = [np.median(np.asarray(im.crop(box)).reshape(-1, 3), axis=0) for box in regions]
    return signature, np.array(rgb), primary.hexdigest()


def compare(left, right, margin):
    # In each patch compare every between-group pair against the largest
    # within-group distance. JPEG RGB code values, not linear light or Delta E.
    def distances(pairs):
        return np.stack([np.linalg.norm(a-b, axis=1) for a, b in pairs])
    noise = np.maximum(distances(combinations(left, 2)).max(axis=0),
                       distances(combinations(right, 2)).max(axis=0))
    separation = distances(product(left, right)).min(axis=0)
    return [{"within_max": float(n), "between_min": float(s),
             "separated": bool(s > n + margin)} for n, s in zip(noise, separation)]


def run(manifest):
    spec = json.loads(manifest.read_text(encoding="utf-8"))
    size, regions = tuple(spec["size"]), spec["regions"]
    if len(size) != 2 or any(type(n) is not int or n <= 0 for n in size):
        raise ValueError("expected width and height")
    if not regions:
        raise ValueError("specify at least one fixed patch")
    for box in regions:
        if (len(box) != 4 or any(type(n) is not int for n in box) or
                not (0 <= box[0] < box[2] <= size[0] and 0 <= box[1] < box[3] <= size[1])):
            raise ValueError(f"invalid patch {box}")
    margin = float(spec["margin_rgb"])
    if not np.isfinite(margin) or margin < 0:
        raise ValueError("invalid RGB margin")
    groups, signature, hashes = {}, None, set()
    if 'recipe_contrast' in spec and 'recipe_pair' not in spec:
        raise ValueError('recipe_contrast requires recipe_pair')
    control = (recipe_control(manifest.parent, spec["groups"], spec["recipe_pair"], spec.get('recipe_contrast','both'))
               if "recipe_pair" in spec else None)
    inventory = {}
    primary_files = {}
    for name, files in spec["groups"].items():
        if not isinstance(files, list) or len(files) < 2:
            raise ValueError(f"{name}: at least two independent exposures are required")
        groups[name], inventory[name] = [], []
        for filename in files:
            path = manifest.parent / filename
            with path.open("rb") as f:
                sha = hashlib.file_digest(f, "sha256").hexdigest()
                if sha in hashes:
                    raise ValueError(f"{path.name}: repeated file contents")
                hashes.add(sha)
                f.seek(0)
                actual, patches, primary = samples(f, size, regions)
            if primary in primary_files:
                raise ValueError(f"{path.name}: identical primary pixels to {primary_files[primary]}; "
                                 "cannot verify independent exposures")
            primary_files[primary] = filename
            if signature is not None and signature != actual:
                raise ValueError(f"{path.name}: exposure, focal length, orientation, WB mode or color space changed")
            signature = actual
            groups[name].append(patches)
            inventory[name].append({"file": filename, "sha256": sha, "primary_rgb_sha256": primary,
                                    "rgb": patches.tolist()})
    if len(groups) < 2:
        raise ValueError("specify at least two groups")
    return {"scope": "primary JPEG patch separation only", "size": size, "regions": regions,
            "declared_recipe_control": control,
            "margin_rgb": margin, "captures": inventory,
            "comparisons": [{"left": a, "right": b, "patches": compare(groups[a], groups[b], margin)}
                            for a, b in combinations(groups, 2)]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    print(json.dumps(run(parser.parse_args().manifest), ensure_ascii=False, indent=2))
