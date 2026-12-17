"""Package an offline ext2 file on Linux/WSL; never open a device or mount a filesystem."""
import argparse
import ctypes as C
import ctypes.util
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# User-confirmed AP filesystem: normal framing, shooting and playback.
BASE = ROOT/'output/a9m3-ap-library/nflasha15_ap_library.bin'
if not BASE.is_file():
    # Workspace hygiene archives legacy outputs; retain the exact SHA gate.
    BASE = ROOT/'tmp/archived-builds/legacy-output/a9m3-ap-library/nflasha15_ap_library.bin'
BASE_SHA = 'e422f4ba456285a5a9de74b0190af6b98876e2ae80b3821c23bedf8b18b6423b'
BASE_SO = 'fa34509a158b97d5d5ec48043fca6a8b44633a06155e3063fd8ffd9ded777dc4'

def sha(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for block in iter(lambda: f.read(1024*1024), b''): h.update(block)
    return h.hexdigest()

def overwrite_existing(img, replacements):
    # Operate on an unpublished, ordinary image copy. Open existing inodes;
    # growing a resource may allocate blocks, but must not recreate its inode.
    if not img.is_file() or img.is_symlink(): raise ValueError('expected a regular image copy')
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
        fn('read_bitmaps', vp)(fs)
        lookup = fn('namei',vp,u,u,cp,C.POINTER(u))
        fopen = fn('file_open',vp,u,C.c_int,C.POINTER(vp))
        fclose = fn('file_close',vp)
        put = fn('file_write',vp,cp,u,C.POINTER(u))
        resize = fn('file_set_size2',vp,C.c_int64)
        for target, source in replacements:
            lookup(fs,2,2,os.fsencode(target),C.byref(ino))
            fopen(fs,ino,1,C.byref(handle))
            try:
                with source.open('rb') as f:
                    length = 0
                    for block in iter(lambda: f.read(1024*1024), b''):
                        written = u(); put(handle,block,len(block),C.byref(written))
                        if written.value != len(block): raise OSError(f'short ext2 write: {target}')
                        length += len(block)
                resize(handle, length)  # also drop old trailing bytes/blocks on shrink
            finally: fclose(handle)
    finally: fn('close',vp)(fs)

def menu_resources(folder):
    banks = sorted(folder.glob('*.uxc'))
    pairs = set()
    for p in banks:
        m = re.fullmatch(r'string_([a-z]+)_(horizontal|vertical)\.uxc', p.name)
        if not m or not p.is_file() or p.is_symlink() or not p.stat().st_size:
            raise ValueError(f'invalid menu resource: {p.name}')
        pairs.add(m.groups())
    if len(banks) != 68 or any((lang, orientation) not in pairs for lang,_ in pairs
                               for orientation in ('horizontal', 'vertical')):
        raise ValueError('expected 34 horizontal/vertical resource pairs')
    return [('/share/app/'+p.name, p) for p in banks]


PILOT_FILE = 'lib/libpilot_a9m3.so'
PILOT_PATH = '/' + PILOT_FILE


def pilot_component(folder, manifest):
    """Legacy builds omit both the file and its manifest entry."""
    src = folder / PILOT_FILE
    if 'pilot_lib' not in manifest and not src.exists() and not src.is_symlink():
        return None
    info = manifest.get('pilot_lib')
    if (not isinstance(info, dict) or info.get('file') != PILOT_FILE or
            src.is_symlink() or not src.is_file() or not src.stat().st_size or
            src.stat().st_size != info.get('bytes') or sha(src) != info.get('sha256')):
        raise ValueError('Pilot component and manifest disagree')
    return info


def install_pilot(img, work, src, info):
    # debugfs may return zero on command errors. Require explicit evidence of
    # absence and inode allocation before changing any inode fields.
    def debugfs(command, *, write=False):
        result = subprocess.run(['/usr/sbin/debugfs', *(['-w'] if write else []),
                                 '-R', command, str(img.resolve())], cwd=work,
                                env=dict(os.environ, LC_ALL='C'), check=True,
                                capture_output=True, text=True)
        errors = re.sub(r'^debugfs [0-9].*\n', '', result.stderr).strip()
        return result.stdout.strip(), errors

    stat, error = debugfs(f'stat {PILOT_PATH}')
    if stat or error != f'{PILOT_PATH}: File not found by ext2_lookup':
        raise ValueError(f'expected absent {PILOT_PATH}: {stat or error}')
    # Use a fixed local name, independent of host path quoting and whitespace.
    staged = work / 'pilot.so'
    with src.open('rb') as source, staged.open('xb') as dest:
        shutil.copyfileobj(source, dest)
    if staged.stat().st_size != info['bytes'] or sha(staged) != info['sha256']:
        raise ValueError('Pilot changed before installation')
    allocated, error = debugfs(f'write pilot.so {PILOT_PATH}', write=True)
    if error or not re.fullmatch(r'Allocated inode: [1-9]\d*', allocated):
        raise ValueError(f'Pilot allocation failed: {error or allocated}')
    for field, value in [('mode', '0100755'), ('uid', '0'), ('gid', '0')]:
        _, error = debugfs(f'set_inode_field {PILOT_PATH} {field} {value}', write=True)
        if error:
            raise ValueError(f'Pilot {field}: {error}')
    stat, error = debugfs(f'stat {PILOT_PATH}')
    inode = allocated.split()[-1]
    if (error or not re.search(rf'^Inode:\s+{inode}\s+Type:\s+regular\s+Mode:\s+0755\b', stat)
            or not re.search(r'User:\s+0\s+Group:\s+0\b', stat)
            or not re.search(rf"\bSize:\s+{info['bytes']}\b", stat)):
        raise ValueError(f'Pilot inode mismatch: {error or stat}')


def pack_ap_files(base, work, so, banks, expected_ap_sha, expected_old_ap, *, pilot=None):
    """Build and read back an AP filesystem inside an existing temporary directory."""
    img=work/'partition.img'; extracted=work/'extracted'
    if img.exists(): raise FileExistsError(img)
    shutil.copyfile(base,img)
    def read_file(path):
        extracted.unlink(missing_ok=True)
        subprocess.run(['/usr/sbin/debugfs','-R',f'dump {path} extracted',str(img.resolve())],
                       cwd=work,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        return sha(extracted)
    original = read_file('/lib/appFw.so')
    if original != expected_old_ap: raise ValueError('old AP contents mismatch')
    targets=[('/lib/appFw.so',so), *banks]
    expected={path: sha(source) for path,source in targets}
    if expected['/lib/appFw.so'] != expected_ap_sha: raise ValueError('new AP contents mismatch')
    changed=[(path,src) for path,src in targets
             if (original if path == '/lib/appFw.so' else read_file(path)) != expected[path]]
    if pilot is not None:
        install_pilot(img, work, so.with_name(Path(PILOT_FILE).name), pilot)
        expected[PILOT_PATH] = pilot['sha256']
    overwrite_existing(img,changed)
    subprocess.run(['/usr/sbin/e2fsck','-fn',str(img)],check=True)
    for path, value in expected.items():
        if read_file(path)!=value: raise ValueError(f'packed file mismatch: {path}')
    if img.stat().st_size != base.stat().st_size: raise ValueError('partition length')
    updated = {path for path,_ in changed}
    if pilot is not None:
        updated.add(PILOT_PATH)
    return img, updated


def pilot_metadata(pilot):
    if pilot is None:
        return {}
    return dict(pilot_lib_path='/usr' + PILOT_PATH, pilot_lib_sha256=pilot['sha256'],
                pilot_lib_bytes=pilot['bytes'], pilot_lib_mode='0100755',
                pilot_lib_uid=0, pilot_lib_gid=0)


def package(out):
    manifest=json.loads((out/'build-manifest.json').read_text()); so=out/'lib/appFw.so'
    if (manifest.get('target') != 'ILCE-9M3 4.00' or manifest.get('live_lut') is not False
        or 'cp_image' not in manifest or manifest['cp_image'] is not None
        or manifest.get('lens_unlock') is not False):
        raise ValueError('expected the ILCE-9M3 4.00 AP-only library profile')
    native_scalars = manifest.get('native_still_controls',False)
    if not isinstance(native_scalars,bool): raise ValueError('invalid AP profile')
    if native_scalars != ('clut_enter_still' in manifest['appFw']['symbols']): raise ValueError('AP settings hook and profile disagree')
    image = out/('nflasha15_native_controls.bin' if native_scalars else 'nflasha15_ap_library.bin')
    meta = out/'partition.json'
    if image.exists() or meta.exists(): raise FileExistsError('partition build already exists')
    if not BASE.is_file() or BASE.stat().st_size != 847249408 or sha(BASE)!=BASE_SHA: raise ValueError('unexpected partition baseline')
    if not so.is_file() or so.stat().st_size != 97714176: raise ValueError('unexpected new AP')
    banks=menu_resources(out/'share/app')
    if {src.name:sha(src) for _,src in banks} != manifest['uxc_sha256']:
        raise ValueError('resource contents do not match this build')
    pilot = pilot_component(out, manifest)
    with tempfile.TemporaryDirectory(dir=out,prefix='pack-') as d:
        img,changed=pack_ap_files(BASE,Path(d),so,banks,manifest['appFw']['sha256_out'],BASE_SO,pilot=pilot)
        payload={**pilot_metadata(pilot),'target':manifest['target'],'profile':manifest['profile'],'partition':'nflasha15',
                 'bytes':img.stat().st_size,'sha256':sha(img),'base_sha256':BASE_SHA,
                 'appfw_sha256':manifest['appFw']['sha256_out'],'verified_uxc':len(banks),
                 'updated_uxc':sum(path in changed for path,_ in banks),'e2fsck_exit':0,
                 'native_still_controls':native_scalars,'native_scalar_strength':manifest.get('native_scalar_strength',False),
                 'photo_lut':False,'viewfinder_lut':False,'cp_image':None,'lens_unlock':False,
                 'device_tested':False}
        pending=Path(d)/'partition.json'
        pending.write_text(json.dumps(payload,indent=2)+'\n',encoding='utf-8')
        # link() gives no-overwrite publication even for concurrent pack runs.
        # These are siblings on one filesystem; the temp directory owns the other links.
        os.link(img,image)
        try: os.link(pending,meta)
        except BaseException:
            image.unlink()
            raise
        print(json.dumps(payload),flush=True)

if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output',type=Path,help='directory from build_a9m3_ap_library.py')
    package(parser.parse_args().output)
