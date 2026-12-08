"""Read explicitly named offline JPEG copies. No directory scan or device I/O.

This is file triage, not a camera/playback/LUT acceptance test. Does not
extract thumbnails or record GPS, exposure time, serial numbers or pixels.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import warnings

from PIL import Image, ImageFile


def inspect_copy(path):
    path = Path(path)
    row = {'file': path.name, 'sha256': None, 'bytes': None, 'state': 'unreadable',
           'dimensions': None, 'reported_model': None}
    if ImageFile.LOAD_TRUNCATED_IMAGES:
        raise RuntimeError('strict JPEG decoding required')
    try:
        try:
            info = path.stat()
        except FileNotFoundError:
            row['state'] = 'missing'
            return row
        if not stat.S_ISREG(info.st_mode):
            row['state'] = 'not_regular_file'
            return row
        with path.open('rb') as f:
            before = os.fstat(f.fileno())
            if not stat.S_ISREG(before.st_mode):
                row['state'] = 'not_regular_file'
                return row
            row.update(bytes=before.st_size, sha256=hashlib.file_digest(f, 'sha256').hexdigest())
            f.seek(0)
            if before.st_size == 0:
                row['state'] = 'empty'
            elif f.read(2) != b'\xff\xd8':
                row['state'] = 'not_jpeg'
            else:
                f.seek(0)
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter('error', Image.DecompressionBombWarning)
                        with Image.open(f, formats=('JPEG',)) as im:
                            row['dimensions'] = list(im.size)
                            im.load()  # Decode outer JPEG; do not seek to the EXIF thumbnail.
                            row['state'] = 'jpeg_decoded'
                            try:
                                model = im.getexif().get(0x110)
                                if isinstance(model, str):
                                    row['reported_model'] = model.strip('\x00 ').strip()[:80]
                            except (OSError, ValueError, SyntaxError):
                                pass  # EXIF is optional; pixels were already decoded.
                except (Image.DecompressionBombWarning, Image.DecompressionBombError, MemoryError):
                    row['state'] = 'decoder_resource_limit'
                except (OSError, ValueError, SyntaxError):
                    row['state'] = 'jpeg_decode_failed'
            after = os.fstat(f.fileno())
            if (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
                row.update(state='changed_during_read', sha256=None, bytes=None,
                           dimensions=None, reported_model=None)
    except OSError:
        row.update(state='unreadable', sha256=None, bytes=None, dimensions=None, reported_model=None)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('copies', nargs='+', type=Path, help='already-copied local files, not a card or device')
    rows = [inspect_copy(p) for p in parser.parse_args().copies]
    print(json.dumps({'scope': 'outer JPEG decode of supplied copies only', 'copies': rows,
                      'incident_attribution': 'not_verified', 'camera_playback': 'not_tested',
                      'lut_application': 'not_tested'}, indent=2, ensure_ascii=True))


if __name__ == '__main__':
    main()
