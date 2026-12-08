import json
from pathlib import Path
import sys
import tempfile
import unittest

from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from compare_still_jpeg import recipe_control, run


class MainJpegTest(unittest.TestCase):
    def test_declared_control_must_distinguish_both_paths(self):
        root = Path(__file__).resolve().parents[1]
        originals = root / "build/a7m4-public-looks"
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            pair = {"A-100": "acros.json", "B-100": "velvia.json"}
            for filename in pair.values():
                (folder / filename).write_bytes((originals / ("filters_fuji_" + filename)).read_bytes())
            report = recipe_control(folder, pair, pair)
            for branch in ("photo", "live"):
                self.assertEqual(set(report["different_tables"][branch]),
                                 {"coefficients", "matrices", "gamma", "grid"})
            import look_v2
            a, b = [look_v2.parse((folder / f).read_bytes()) for f in pair.values()]
            comparison = report["recipes"]["A-100"]["live_vs_photo_matrix"]
            self.assertEqual(comparison["different_terms"], 204)
            w = comparison["witness"]
            for branch in ("live", "photo"):
                family = a["parameters"][branch]["matrices"]["values"]
                self.assertEqual(w[branch], family[w["endpoint"]][w["group"]][w["term"]])
            self.assertEqual(abs(w["live"] - w["photo"]), 2)
            self.assertEqual(report["recipes"]["B-100"]["live_vs_photo_matrix"],
                             {"different_terms": 0, "witness": None})
            for branch in ("photo", "live"):
                # Still two valid and differently named recipes; one branch is identical.
                changed = look_v2.seal(b)
                changed["parameters"][branch] = a["parameters"][branch]
                changed["parameters"]["grid"][branch] = a["parameters"]["grid"][branch]
                (folder / "velvia.json").write_bytes(look_v2.encode(look_v2.seal(changed)))
                with self.assertRaisesRegex(ValueError, "both live and photo"):
                    recipe_control(folder, pair, pair)
                other = 'live' if branch=='photo' else 'photo'
                report=recipe_control(folder,pair,pair,other+'_only')
                self.assertEqual(report['different_tables'][branch],[])
                self.assertEqual(len(report['different_tables'][other]),4)
                with self.assertRaisesRegex(ValueError,'declared contrast'):
                    recipe_control(folder,pair,pair,branch+'_only')
            b["defaults"]["contrast"] = 1
            (folder / "velvia.json").write_bytes(look_v2.encode(look_v2.seal(b)))
            with self.assertRaisesRegex(ValueError, "eight native defaults"):
                recipe_control(folder, pair, pair)

    def test_separation_noise_and_invalid_captures(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            def capture(name, rgb, iso=100, size=(64, 32)):
                exif = Image.Exif()
                exif[0x110] = "ILCE-9M3"
                exif[0x8769] = {0x829a: 0.01, 0x829d: 4, 0x8827: iso, 0x920a: 50,
                                0xa403: 1, 0xa001: 1}
                im = Image.new("RGB", size, rgb)
                im.paste((90, 90, 90), (0, 0, size[0] // 2, size[1]))
                im.save(folder / name, quality=98, exif=exif)
            spec = {"size": [64, 32], "regions": [[4, 4, 12, 12], [40, 4, 52, 12]],
                    "margin_rgb": 3, "groups": {"A": ["a.jpg", "b.jpg"], "B": ["c.jpg", "d.jpg"]}}
            manifest = folder / "test.json"
            manifest.write_text(json.dumps(spec), encoding="utf-8")
            for name, rgb in zip(("a.jpg", "b.jpg", "c.jpg", "d.jpg"),
                                 ((95, 95, 95), (97, 97, 97), (140, 70, 130), (142, 72, 132))):
                capture(name, rgb)
            def verdict():
                return [p["separated"] for p in run(manifest)["comparisons"][0]["patches"]]
            self.assertEqual(verdict(), [False, True])
            # Different containers for one primary image cannot count as
            # independent captures. Add a JPEG comment without re-encoding.
            b = (folder / "b.jpg").read_bytes()
            first = (folder / "a.jpg").read_bytes()
            (folder / "b.jpg").write_bytes(first[:2] + b"\xff\xfe\x00\x05dup" + first[2:])
            with self.assertRaisesRegex(ValueError, "identical primary pixels"):
                verdict()
            # Equal sampled patches do not mean the complete frames match.
            with Image.open(folder / "a.jpg") as im:
                im.paste((42,42,42), (0,24,8,32))
                im.save(folder / "b.jpg",quality=98,exif=im.getexif())
            report = run(manifest)["captures"]["A"]
            self.assertEqual(report[0]["rgb"],report[1]["rgb"])
            self.assertNotEqual(report[0]["primary_rgb_sha256"], report[1]["primary_rgb_sha256"])
            (folder / "b.jpg").write_bytes(b)
            capture("c.jpg", (96, 96, 96))
            self.assertEqual(verdict(), [False, False])  # one B sample overlaps the A repeats
            capture("c.jpg", (95, 95, 95))
            with self.assertRaisesRegex(ValueError, "repeated file"):
                verdict()
            capture("c.jpg", (98, 98, 98), iso=200)
            with self.assertRaisesRegex(ValueError, "exposure"):
                verdict()
            capture("c.jpg", (98, 98, 98), size=(32, 16))
            with self.assertRaisesRegex(ValueError, "expected RGB JPEG"):
                verdict()


if __name__ == "__main__":
    unittest.main()
