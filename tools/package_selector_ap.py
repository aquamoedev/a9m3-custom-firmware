"""Package the factory-based AP, optionally with its matched offline CP staging file."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from package_ap_library import (ROOT, BASE, BASE_SHA, menu_resources, pack_ap_files,
                                pilot_component, pilot_metadata, sha)

FACTORY = ROOT.parent/'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15'
FACTORY_SHA = '7191e0bec684c6f68568329af158a0135bfc2f6cfdc4cfae2b64ed8b89652282'
FACTORY_SO = '81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d'


def package(commit, with_cp_staging=False, reuse_cp=None, *, candidate=None):
    if candidate is not None:
        if (commit is not None or not with_cp_staging or reuse_cp is not None or
                Path(candidate).name != candidate or not candidate.startswith('build-')):
            raise ValueError('expected an uncommitted paired build with CP staging')
    elif not commit or len(commit) != 40 or any(c not in '0123456789abcdef' for c in commit):
        raise ValueError('expected full source commit')
    src = ROOT/'output/research/photo-look-components'/(candidate or commit[:7])
    parent = ROOT/'output/photo-look-experimental'
    manifest_bytes = (src/'build-manifest.json').read_bytes()
    manifest = json.loads(manifest_bytes)
    record = manifest.get('cp_record')
    # The paired profile uses the audited FAT container for both local and committed builds.
    baseline = reuse_cp or ('a0eb855' if record is not None or candidate else '4b8069e')
    stage_digest = {'4b8069e':'5d0e64b411cb38bfd6a09bc0e5b7059fd8931ee0ba0732fddf73e70d1cb3caaf',
                    'c42461a':'c9fe43b5a8e065e826fd53741def4cfddea35a67581c89f42a4fcb1e3a3613ba',
                    'a0eb855':'ae7c2c86a580764d4990bf0a6e651669d372518917e9ae3066e791b0f15897cf'}[baseline]
    paired = json.loads((parent/baseline/'images.json').read_text())
    pilot = pilot_component(src, manifest)
    cp = manifest['cpapp']
    if candidate or record is not None:
        if (not pilot or not isinstance(record,dict) or
                (record.get('protocol'), record.get('capacity')) not in ((1,1024), (2,4096)) or
                (record['protocol'] == 2 and record.get('chunk_bytes') != 1024) or
                record.get('cp_build_id') != cp['build_id']):
            raise ValueError('missing or mismatched Pilot record peer')
    dst = parent/('pilot-record-' + sha(src/'build-manifest.json')[:12] if candidate else commit[:7])
    unchanged=cp['build_id']==paired['cp_build_id'] and cp['sha256_out']==paired['cpapp_sha256']
    if (dst.exists() or manifest['source_commit']!=commit
        or manifest['lens_unlock'] is not False or manifest['target']!='ILCE-9M3 4.00'
        or (reuse_cp is not None and not unchanged)
        or (not unchanged and not with_cp_staging)
        or sha(src/'cp/cpapp-b.bin')!=cp['sha256_out']):
        raise ValueError('unexpected target, source, peer or destination')
    if reuse_cp == 'a0eb855':
        prior_cp=ROOT/'output/research/photo-look-components/a0eb855/cp/cpapp-b.bin'
        if (cp['build_id']!='8297acd13001a7bcc79b83b643d14a11' or
            sha(prior_cp)!='32d4395e125b421913316fadd834719fbc13016cc2bdbd9e0c15f32790b55a1c' or
            prior_cp.read_bytes()!=(src/'cp/cpapp-b.bin').read_bytes()):
            raise ValueError('AP-only release requires byte-identical a0eb855 CP')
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
        img,_=pack_ap_files(FACTORY,work,src/'lib/appFw.so',banks,manifest['appFw']['sha256_out'],
                            FACTORY_SO,pilot=pilot)
        with BASE.open('rb') as suffix_source, img.open('ab') as out:
            suffix_source.seek(FACTORY.stat().st_size)
            shutil.copyfileobj(suffix_source,out)
        path=release/'nflasha15_photo_look.bin'
        img.rename(path)
        if path.stat().st_size!=BASE.stat().st_size: raise ValueError('full partition length')
        # Check the final full-partition file too, including the preserved suffix.
        checked=subprocess.run(['/usr/sbin/e2fsck','-fn',str(path)],check=True,
                               stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        (release/'e2fsck-fn.log').write_text(checked.stdout)
        row=dict(file=path.name,partition='nflasha15',bytes=path.stat().st_size,sha256=sha(path))
        meta=dict(target=manifest['target'],source_commit=commit,images=[row],
                  filesystem_base_sha256=FACTORY_SHA,partition_suffix_source_sha256=BASE_SHA,
                  suffix_offset=FACTORY.stat().st_size,cp_build_id=cp['build_id'],
                  cpapp_sha256=cp['sha256_out'],cp_identical_to=baseline if unchanged else None,camera_tested=False,
                  cp_installation_verified=False,main_jpeg_lut_verified=False,
                  full_evf_lut_verified=False,lens_unlock=False,
                  appfw_sha256=manifest['appFw']['sha256_out'],verified_uxc=len(banks),
                  **pilot_metadata(pilot))
        if record is not None:
            meta['cp_record'] = record
            meta['physical_cp_writes'] = False
        if candidate:
            meta['candidate'] = candidate
            meta['component_manifest_sha256'] = sha(src/'build-manifest.json')
        if with_cp_staging:
            name='nflasha8_cp_staging.bin'
            prior=parent/baseline/name
            if prior.stat().st_size!=67108864 or sha(prior)!=stage_digest:
                raise ValueError('unexpected CP staging baseline')
            stage=release/name
            shutil.copyfile(prior,stage)
            extracted=work/'extracted-cp.bin'
            subprocess.run(['mcopy','-i',str(stage),'::/cpapp-b.bin',str(extracted)],check=True)
            if sha(extracted)!=paired['cpapp_sha256'] or extracted.stat().st_size!=(src/'cp/cpapp-b.bin').stat().st_size:
                raise ValueError('unexpected CP staging member')
            if not unchanged:
                subprocess.run(['mcopy','-o','-i',str(stage),str(src/'cp/cpapp-b.bin'),'::/cpapp-b.bin'],check=True)
                extracted=work/'readback-cp.bin'
                subprocess.run(['mcopy','-i',str(stage),'::/cpapp-b.bin',str(extracted)],check=True)
            if sha(extracted)!=cp['sha256_out'] or stage.stat().st_size!=prior.stat().st_size:
                raise ValueError('CP staging readback mismatch')
            digest=sha(stage)
            if unchanged and digest!=stage_digest:
                raise ValueError('unchanged CP staging image copy mismatch')
            meta['images'].append(dict(file=name,partition='nflasha8',bytes=stage.stat().st_size,sha256=digest))
            meta['cp_partition_role']='FAT staging only; not physical NOR'
        meta['e2fsck_fn_exit']=checked.returncode
        meta['required_partitions']=['nflasha15'] if unchanged and not with_cp_staging else [r['partition'] for r in meta['images']]
        meta['packager_sha256']=sha(Path(__file__))
        (release/'images.json').write_text(json.dumps(meta,indent=2)+'\n')
        (release/'SHA256SUMS.txt').write_text(''.join(f"{r['sha256']}  {r['file']}\n" for r in meta['images']))
        (release/'component-manifest.json').write_bytes(manifest_bytes)
        release.rename(dst)
        print(json.dumps(meta))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('commit', nargs='?')
    parser.add_argument('--candidate', help='uncommitted Pilot record component directory name, build-*')
    parser.add_argument('--with-cp-staging',action='store_true')
    parser.add_argument('--reuse-cp', choices=('c42461a','a0eb855'), help='require an unchanged audited CP peer; AP-only unless --with-cp-staging')
    args=parser.parse_args()
    package(args.commit,args.with_cp_staging,args.reuse_cp,candidate=args.candidate)
