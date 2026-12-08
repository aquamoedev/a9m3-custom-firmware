"""Verify that the AP exercised by the host replays is the one in a packaged partition.

The packager previously read back the executable and all language resources
from this filesystem. Recheck its complete digest before trusting that report.
No device access, mounts, or changes to the input image.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(folder):
    part=json.loads((folder/'partition.json').read_text(encoding='utf-8'))
    build=json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))
    image=folder/'nflasha15_native_controls.bin'
    ap=folder/'lib/appFw.so'
    symbols=folder/'a9clut_scalars.elf'
    require(part['target']==build['target']=='ILCE-9M3 4.00' and
            part['partition']=='nflasha15' and
            part['bytes']==image.stat().st_size==847249408, 'unexpected target or image size')
    require(part['cp_image'] is None and build['cp_image'] is None and
            all(p[k] is False for p,k in ((part,'photo_lut'),(part,'viewfinder_lut'),
                (build,'live_lut'),(part,'lens_unlock'),(build,'lens_unlock'))) and
            part['native_still_controls'] is True and part['native_scalar_strength'] is True,
            'expected only the native still controls and sound profile')
    require(part['e2fsck_exit']==0 and part['verified_uxc']==len(build['uxc_sha256'])==68,
            'missing package readback')
    require(digest(image)==part['sha256'] and
            digest(ap)==part['appfw_sha256']==build['appFw']['sha256_out'],
            'partition or AP differs from package readback')
    symbols_digest=digest(symbols)
    if 'replay_elf_sha256' in build:
        require(symbols_digest==build['replay_elf_sha256'],'archived replay ELF changed')
    regions={}
    with ap.open('rb') as f, symbols.open('rb') as sym:
        target,reference=ELFFile(f),ELFFile(sym)
        for name in ('.text','.rodata','.clut_rw','.data.rel.ro','.data','.bss'):
            section=reference.get_section_by_name(name)
            if name!='.text' and (section is None or not section['sh_size']): continue
            require(section is not None and section['sh_size']>0, f'missing {name}')
            data=section.data()
            offsets=list(target.address_offsets(section['sh_addr'],len(data)))
            require(len(offsets)==1, f'{name} does not have a unique file mapping')
            f.seek(offsets[0])
            require(f.read(len(data))==data, f'replay section differs from packaged AP: {name}')
            regions[name]=len(data)
        rw=[reference.get_section_by_name(n) for n in regions if n not in ('.text','.rodata')]
        low=min(s['sh_addr'] for s in rw)
        high=max(s['sh_addr']+s['sh_size'] for s in rw)
        def relocations(elf):
            rela=elf.get_section_by_name('.rela.dyn')
            require(rela is not None and rela['sh_entsize']==24,'missing AArch64 relocations')
            return sorted((a,t,v) for a,t,v in struct.iter_unpack('<QQq',rela.data()) if low<=a<high)
        recovered=relocations(target)
        require(recovered and recovered==relocations(reference),'replay data relocations differ')
    return {'target':part['target'], 'partition':part['partition'], 'bytes':part['bytes'],
            'sha256':part['sha256'], 'ap_sha256':part['appfw_sha256'],
            'replay_elf_sha256':symbols_digest, 'replay_sections_compared':regions,
            'replay_data_relocations_compared':len(recovered),
            'verified_uxc':68, 'device_tested':False, 'photo_lut':False, 'viewfinder_lut':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    print(json.dumps(verify(parser.parse_args().folder),indent=2))
