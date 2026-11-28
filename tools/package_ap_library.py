"""Package an offline ext2 file on Linux/WSL; never open a device or mount a filesystem."""
import ctypes as C
import ctypes.util
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT/'output/fastboot-flash/nflasha15_combined.bin'
BASE_SHA = '2f604e514b0d0057e5cf1dc687cb7b039b46fbdc38f713a293c014d12bfdd94f'
BASE_SO = '732c392e3369fb8cdbedbf144ee087b470684a00189c5db1616fe450e1b5b90a'
OUT = ROOT/'output/a9m3-ap-library'
IMAGE = OUT/'nflasha15_ap_library.bin'

def sha(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for block in iter(lambda: f.read(1024*1024), b''): h.update(block)
    return h.hexdigest()

def overwrite_existing(img, so):
    # Only modify the contents of the existing, fully allocated inode. No
    # unlink/recreate: retain permissions, ownership, links and attributes.
    lib = C.CDLL(ctypes.util.find_library('ext2fs') or 'libext2fs.so.2')
    vp, cp, u = C.c_void_p, C.c_char_p, C.c_uint
    def fn(name, *types):
        f = getattr(lib, 'ext2fs_'+name); f.argtypes = types; f.restype = C.c_long
        def checked(*args):
            rc = f(*args)
            if rc: raise RuntimeError(f'ext2fs_{name}: {rc}')
        return checked
    fs = vp(); handle = vp(); ino = u()
    fn('open', cp,C.c_int,C.c_int,u,vp,C.POINTER(vp))(os.fsencode(img),1,0,0,vp.in_dll(lib,'unix_io_manager'),C.byref(fs))
    try:
        fn('namei',vp,u,u,cp,C.POINTER(u))(fs,2,2,b'/lib/appFw.so',C.byref(ino))
        fn('file_open',vp,u,C.c_int,C.POINTER(vp))(fs,ino,1,C.byref(handle))
        try:
            put = fn('file_write',vp,cp,u,C.POINTER(u))
            with so.open('rb') as f:
                for block in iter(lambda: f.read(1024*1024),b''):
                    written = u(); put(handle,block,len(block),C.byref(written))
                    if written.value != len(block): raise OSError('short ext2 write')
        finally: fn('file_close',vp)(handle)
    finally: fn('close',vp)(fs)

def main():
    manifest = json.loads((OUT/'build-manifest.json').read_text()); so = OUT/'lib/appFw.so'
    if not BASE.is_file() or BASE.stat().st_size != 847249408 or sha(BASE)!=BASE_SHA: raise ValueError('unexpected partition baseline')
    if not so.is_file() or sha(so) != manifest['appFw']['sha256_out'] or so.stat().st_size != 97714176: raise ValueError('unexpected new AP')
    if IMAGE.exists(): raise FileExistsError(IMAGE)
    with tempfile.TemporaryDirectory(dir=OUT,prefix='pack-') as d:
        tmp=Path(d); img=tmp/'partition.img'; extracted=tmp/'extracted'
        shutil.copyfile(BASE,img)
        def read_file(path):
            extracted.unlink(missing_ok=True)
            # Run in the temporary directory to avoid quoting output paths in debugfs.
            subprocess.run(['/usr/sbin/debugfs','-R',f'dump {path} extracted',str(img)],cwd=tmp,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            return sha(extracted)
        if read_file('/lib/appFw.so') != BASE_SO: raise ValueError('old AP contents mismatch')
        overwrite_existing(img,so)
        subprocess.run(['/usr/sbin/e2fsck','-fn',str(img)],check=True)
        if read_file('/lib/appFw.so') != sha(so): raise ValueError('packed AP mismatch')
        banks=sorted((OUT/'share/app').glob('*.uxc'))
        if len(banks)!=68: raise ValueError('language file count')
        for bank in banks:
            if read_file('/share/app/'+bank.name)!=sha(bank): raise ValueError(bank.name)
        if img.stat().st_size != BASE.stat().st_size: raise ValueError('partition length')
        payload={'partition':'nflasha15','bytes':img.stat().st_size,'sha256':sha(img),'base_sha256':BASE_SHA,'appfw_sha256':sha(so),'verified_uxc':len(banks),'e2fsck_exit':0}
        img.rename(IMAGE)
        (OUT/'partition.json').write_text(json.dumps(payload,indent=2)+'\n')
        print(json.dumps(payload),flush=True)

if __name__ == '__main__': main()
