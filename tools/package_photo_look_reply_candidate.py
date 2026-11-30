"""Package the AP receive/timeout correction with the byte-identical CP staging image."""
from pathlib import Path
import json
import shutil
import subprocess
import sys
import tempfile
from package_ap_library import ROOT, BASE, BASE_SHA, BASE_SO, menu_resources, pack_ap_files, sha

def package(commit):
    src=ROOT/'output/research/photo-look-components'/commit[:7]
    dst=ROOT/'output/photo-look-experimental'/commit[:7]
    previous=dst.parent/'6483264/nflasha8_cp_staging.bin'
    manifest=json.loads((src/'build-manifest.json').read_text())
    if (dst.exists() or manifest['source_commit']!=commit or manifest['target']!='ILCE-9M3 4.00'
        or manifest['lens_unlock'] is not False):
        raise ValueError('incorrect candidate or destination exists')
    if sha(BASE)!=BASE_SHA or sha(previous)!='3fed0918282617a13d52d1beb6c5637fb63843375538486d6a620be83b532e40':
        raise ValueError('partition input changed')
    banks=menu_resources(src/'share/app')
    if {p.name:sha(p) for _,p in banks}!=manifest['uxc_sha256']:
        raise ValueError('menu resources changed')
    with tempfile.TemporaryDirectory(dir=dst.parent) as tmp:
        work=Path(tmp); release=work/'release'; release.mkdir()
        cp=work/'cp.bin'
        subprocess.run(['mcopy','-i',str(previous),'::/cpapp-b.bin',str(cp)],check=True)
        if sha(cp)!=manifest['cpapp']['sha256_out'] or sha(src/'cp/cpapp-b.bin')!=sha(cp):
            raise ValueError('existing staging partition has a different CP')
        img,_=pack_ap_files(BASE,work,src/'lib/appFw.so',banks,manifest['appFw']['sha256_out'],BASE_SO)
        ap=release/'nflasha15_photo_look.bin'
        img.rename(ap)
        stage=release/previous.name
        shutil.copyfile(previous,stage)
        rows=[dict(file=p.name,partition=n,bytes=p.stat().st_size,sha256=sha(p)) for p,n in
              [(ap,'nflasha15'),(stage,'nflasha8')]]
        if rows[1]['sha256']!=sha(previous):
            raise ValueError('staging partition copy mismatch')
        meta=dict(target=manifest['target'],source_commit=commit,images=rows,ap_base_sha256=BASE_SHA,
                  cp_staging_identical_to='6483264',cp_installation_verified=False,
                  camera_tested=False,full_evf_lut_verified=False,main_jpeg_lut_verified=False,
                  lens_unlock=False)
        (release/'images.json').write_text(json.dumps(meta,indent=2)+'\n')
        (release/'SHA256SUMS.txt').write_text(''.join(r['sha256']+'  '+r['file']+'\n' for r in rows))
        shutil.copyfile(src/'build-manifest.json',release/'component-manifest.json')
        release.rename(dst)
        print(json.dumps(meta))

if __name__=='__main__':
    package(sys.argv[1])
