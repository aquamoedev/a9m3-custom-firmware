"""Build offline AP and CP staging images. Never access a device."""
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
    manifest=json.loads((src/'build-manifest.json').read_text())
    if (dst.exists() or manifest['source_commit']!=commit or manifest['target']!='ILCE-9M3 4.00'
        or manifest['lens_unlock'] is not False):
        raise ValueError('incorrect candidate or destination exists')
    parent,stage_sha,old_sha=('6483264','3fed0918282617a13d52d1beb6c5637fb63843375538486d6a620be83b532e40',
                              'a38a2cc307f658850eb0e627007cc13a89f45e4077ffccfb921b29043aaffcc7')
    if commit[:7]!='f8bcb20' and manifest['cpapp']['sha256_out']=='c8eff426cedfe7ea5cbf2cacd4c0ad2a192b72f4db56558e072c3d8b096089c9':
        parent,stage_sha,old_sha=('f8bcb20','cd0e3b07b60024c667a13da90d1a70088fd5bea5b1225f4f0a2ea4166e80d20f',
                                  manifest['cpapp']['sha256_out'])
    elif commit[:7]!='6885b27' and manifest['cpapp']['sha256_out']=='8256967aa99988e17f3dbb6a81c4f9f846e280a593aeb25c6b586deb72d479a2':
        parent,stage_sha,old_sha=('6885b27','07f475af586ebc2d0b23047e7fb5170d0baa00436583fc575b1cfb5f2e9c8c00',
                                 manifest['cpapp']['sha256_out'])
    elif commit[:7]!='eb18106' and manifest['cpapp']['sha256_out']=='547519c7897e37b5bb2ca5434970e03dfc34ea4e6634fe2cbcadfc83f1ebb3c3':
        parent,stage_sha,old_sha=('eb18106','5d0e64b411cb38bfd6a09bc0e5b7059fd8931ee0ba0732fddf73e70d1cb3caaf',
                                 manifest['cpapp']['sha256_out'])
    previous=dst.parent/parent/'nflasha8_cp_staging.bin'
    if sha(BASE)!=BASE_SHA or sha(previous)!=stage_sha:
        raise ValueError('partition input changed')
    banks=menu_resources(src/'share/app')
    if {p.name:sha(p) for _,p in banks}!=manifest['uxc_sha256']:
        raise ValueError('menu resources changed')
    with tempfile.TemporaryDirectory(dir=dst.parent) as tmp:
        work=Path(tmp); release=work/'release'; release.mkdir()
        cp=work/'cp.bin'
        subprocess.run(['mcopy','-i',str(previous),'::/cpapp-b.bin',str(cp)],check=True)
        old_cp=sha(cp)
        component=src/'cp/cpapp-b.bin'
        if (old_cp!=old_sha
            or component.stat().st_size!=cp.stat().st_size
            or sha(component)!=manifest['cpapp']['sha256_out']):
            raise ValueError('CP staging source or component differs from its manifest')
        img,_=pack_ap_files(BASE,work,src/'lib/appFw.so',banks,manifest['appFw']['sha256_out'],BASE_SO)
        ap=release/'nflasha15_photo_look.bin'
        img.rename(ap)
        stage=release/previous.name
        shutil.copyfile(previous,stage)
        same_cp=old_cp==manifest['cpapp']['sha256_out']
        if not same_cp:
            subprocess.run(['mcopy','-o','-i',str(stage),str(component),'::/cpapp-b.bin'],check=True)
            cp.unlink()
            subprocess.run(['mcopy','-i',str(stage),'::/cpapp-b.bin',str(cp)],check=True)
            if sha(cp)!=manifest['cpapp']['sha256_out'] or stage.stat().st_size!=previous.stat().st_size:
                raise ValueError('CP staging readback mismatch')
        rows=[dict(file=p.name,partition=n,bytes=p.stat().st_size,sha256=sha(p)) for p,n in
              [(ap,'nflasha15'),(stage,'nflasha8')]]
        if same_cp and rows[1]['sha256']!=sha(previous):
            raise ValueError('staging partition copy mismatch')
        meta=dict(target=manifest['target'],source_commit=commit,images=rows,ap_base_sha256=BASE_SHA,
                  cp_staging_identical_to=parent if same_cp else None,cp_installation_verified=False,
                  cp_partition_role='FAT staging only; not an image of physical NOR',
                  cp_build_id=manifest['cpapp']['build_id'],cpapp_sha256=manifest['cpapp']['sha256_out'],
                  camera_tested=False,full_evf_lut_verified=False,main_jpeg_lut_verified=False,
                  lens_unlock=False)
        (release/'images.json').write_text(json.dumps(meta,indent=2)+'\n')
        (release/'SHA256SUMS.txt').write_text(''.join(r['sha256']+'  '+r['file']+'\n' for r in rows))
        shutil.copyfile(src/'build-manifest.json',release/'component-manifest.json')
        release.rename(dst)
        print(json.dumps(meta))

if __name__=='__main__':
    package(sys.argv[1])
