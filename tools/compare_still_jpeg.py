"""Compare repeated, fixed-scene main JPEGs. Reports differences, not LUT attribution."""
import argparse
import hashlib
from itertools import combinations, product
import json
from pathlib import Path

import numpy as np
from PIL import Image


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
            "margin_rgb": margin, "captures": inventory,
            "comparisons": [{"left": a, "right": b, "patches": compare(groups[a], groups[b], margin)}
                            for a, b in combinations(groups, 2)]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    print(json.dumps(run(parser.parse_args().manifest), ensure_ascii=False, indent=2))
