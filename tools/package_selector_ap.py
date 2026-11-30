"""Package the selector-only AP change for the unchanged paired imaging program."""
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

from package_ap_library import ROOT, BASE, BASE_SHA, menu_resources, pack_ap_files, sha

FACTORY = ROOT.parent/'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15'
FACTORY_SHA = '7191e0bec684c6f68568329af158a0135bfc2f6cfdc4cfae2b64ed8b89652282'
FACTORY_SO = '81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d'


def package(commit):
    src = ROOT/'output/research/photo-look-components'/commit[:7]
    parent = ROOT/'output/photo-look-experimental'
    paired = json.loads((parent/'4b8069e/images.json').read_text())
    manifest = json.loads((src/'build-manifest.json').read_text())
    dst = parent/commit[:7]
    cp = manifest['cpapp']
    if (dst.exists() or manifest['source_commit']!=commit or len(commit)!=40
        or manifest['lens_unlock'] is not False or manifest['target']!='ILCE-9M3 4.00'
        or cp['build_id']!=paired['cp_build_id'] or cp['sha256_out']!=paired['cpapp_sha256']
        or sha(src/'cp/cpapp-b.bin')!=cp['sha256_out']):
        raise ValueError('unexpected target, source, peer or destination')
    if (FACTORY.stat().st_size!=738551808 or sha(FACTORY)!=FACTORY_SHA or
        BASE.stat().st_size!=847249408 or sha(BASE)!=BASE_SHA):
        raise ValueError('AP baseline changed')
    banks = menu_resources(src/'share/app')
    if {p.name:sha(p) for _,p in banks}!=manifest['uxc_sha256']:
        raise ValueError('menu bank mismatch')
    with TemporaryDirectory(dir=parent) as tmp:
        work=Path(tmp)
        release=work/'release'
        release.mkdir()
        # Modify the factory filesystem. Keep the known full-partition suffix
        # outside that filesystem byte-for-byte, including its nonzero data.
        img,_=pack_ap_files(FACTORY,work,src/'lib/appFw.so',banks,manifest['appFw']['sha256_out'],FACTORY_SO)
        with BASE.open('rb') as baseline, img.open('ab') as out:
            baseline.seek(FACTORY.stat().st_size)
            shutil.copyfileobj(baseline,out)
        path=release/'nflasha15_photo_look.bin'
        img.rename(path)
        if path.stat().st_size!=BASE.stat().st_size: raise ValueError('full partition length')
        row=dict(file=path.name,partition='nflasha15',bytes=path.stat().st_size,sha256=sha(path))
        meta=dict(target=manifest['target'],source_commit=commit,images=[row],
                  filesystem_base_sha256=FACTORY_SHA,partition_suffix_source_sha256=BASE_SHA,
                  suffix_offset=FACTORY.stat().st_size,cp_build_id=cp['build_id'],
                  cpapp_sha256=cp['sha256_out'],cp_identical_to='4b8069e',camera_tested=False,
                  cp_installation_verified=False,main_jpeg_lut_verified=False,
                  full_evf_lut_verified=False,lens_unlock=False)
        (release/'images.json').write_text(json.dumps(meta,indent=2)+'\n')
        (release/'SHA256SUMS.txt').write_text(f"{row['sha256']}  {path.name}\n")
        shutil.copyfile(src/'build-manifest.json',release/'component-manifest.json')
        release.rename(dst)
        print(json.dumps(meta))


if __name__=='__main__':
    package(sys.argv[1])
