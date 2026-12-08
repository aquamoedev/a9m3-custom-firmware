"""Controlled files only, not examples from a camera or proof of media recovery."""
import hashlib
from io import BytesIO
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from PIL import Image, ImageFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from audit_saved_jpeg import inspect_copy


def jpeg(size, model=None):
    b = BytesIO()
    with Image.new('RGB', size, color=(22, 77, 155)) as im:
        exif = Image.Exif()
        if model: exif[0x110] = model
        im.save(b, 'JPEG', exif=exif)
    return b.getvalue()


class Triage(unittest.TestCase):
    def setUp(self):
        d = TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)

    def inspect_bytes(self, name, data):
        p = self.root/name
        p.write_bytes(data)
        row = inspect_copy(p)
        self.assertEqual((row['bytes'], row['sha256']), (len(data), hashlib.sha256(data).hexdigest()))
        self.assertEqual(p.read_bytes(), data)
        return row

    def test_outer_jpeg_and_untrusted_model_label(self):
        row = self.inspect_bytes('DSC001.JPG', jpeg((640,480), 'ILCE-9M3'))
        self.assertEqual((row['state'], row['dimensions'], row['reported_model']),
                         ('jpeg_decoded', [640,480], 'ILCE-9M3'))
        self.assertIsNone(self.inspect_bytes('another.jpg', jpeg((128,96)))['reported_model'])

    def test_intact_exif_thumbnail_with_truncated_main(self):
        thumb = jpeg((16,12))
        # TIFF IFD0 -> IFD1 with JPEGInterchangeFormat and Length, then thumb.
        tiff = (b'II'+struct.pack('<H I H I H',42,8,0,14,2)
                +struct.pack('<HHIIHHIII',513,4,1,44,514,4,1,len(thumb),0)+thumb)
        app = b'Exif\0\0'+tiff
        base = jpeg((320,240)); main = base[:2]+b'\xff\xe1'+struct.pack('>H',len(app)+2)+app+base[2:]
        self.assertEqual(self.inspect_bytes('ok.jpg',main)['dimensions'],[320,240])
        partial = main[:-80]
        self.assertIn(thumb, partial)
        self.assertEqual(self.inspect_bytes('cut.jpg',partial)['state'], 'jpeg_decode_failed')

    def test_no_file_is_not_a_failed_capture(self):
        self.assertEqual(inspect_copy(self.root/'not-supplied.jpg')['state'],'missing')
        self.assertEqual(inspect_copy(self.root)['state'],'not_regular_file')
        with patch.object(Path, 'stat', side_effect=PermissionError):
            self.assertEqual(inspect_copy(self.root/'denied.jpg')['state'], 'unreadable')
        self.assertEqual(self.inspect_bytes('zero.jpg',b'')['state'],'empty')
        self.assertEqual(self.inspect_bytes('wrong.jpg',b'not an image')['state'],'not_jpeg')
        self.assertEqual(self.inspect_bytes('header.jpg',b'\xff\xd8')['state'],'jpeg_decode_failed')

    def test_resource_or_permissive_decode_not_counted(self):
        with patch.object(Image,'MAX_IMAGE_PIXELS',10000):
            self.assertEqual(self.inspect_bytes('limit.jpg',jpeg((120,100)))['state'],'decoder_resource_limit')
        with patch.object(ImageFile,'LOAD_TRUNCATED_IMAGES',True):
            with self.assertRaises(RuntimeError): inspect_copy(self.root/'any.jpg')


if __name__ == '__main__':
    unittest.main()
