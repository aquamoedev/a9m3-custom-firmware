"""Read-only scanner for explicitly supplied regular offline dumps.
Find structurally valid BK4 regions and report ONLY record 0x300AF and hashes.
No device paths, network, extraction, writes, or recursive directory traversal.
"""
from pathlib import Path
import argparse
import hashlib
import json
import mmap
import struct
from test_lens_archived_cadence import decode


def scan(path):
    path=Path(path).resolve()
    if 'ssh-channel' in {p.lower() for p in path.parts}:
        raise ValueError('Private channel paths forbidden')
    if not path.is_file():raise ValueError('Expected existing regular dump file')
    digest=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(4*1024*1024),b''):digest.update(chunk)
    results=[]
    with path.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as data:
        pos=0
        while True:
            hit=data.find(b'BK4',pos)
            if hit<0:break
            pos=hit+3;base=hit-12
            if base<0 or base+256>len(data):continue
            groups=struct.unpack_from('<I',data,base+16)[0]
            if not 3<groups<4096 or base+256+groups*6>len(data):continue
            count,first=struct.unpack_from('<HI',data,base+256+18)
            if first>1000000 or base+256+groups*6+6*(first+count)>len(data):continue
            row={'region_offset':hex(base),'groups':groups,'group3_count':count}
            try:
                value=decode(data,base,0x300af)
                row.update(length=len(value),sha256=hashlib.sha256(value).hexdigest(),
                           cadence_slice_92_a2=value[0x92:0xa2].hex())
            except (KeyError,ValueError,struct.error) as error:
                row['record_status']=type(error).__name__
            results.append(row)
    return {'path':str(path),'size':path.stat().st_size,'sha256':digest.hexdigest(),'bk4_candidates':results,
            'limitations':['Raw contiguous BK4 only; filesystem fragmentation/compression not decoded',
                           'Historical dump, not current runtime or lens-handshake evidence']}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('paths',nargs='+',type=Path)
    for path in parser.parse_args().paths:
        print(json.dumps(scan(path),ensure_ascii=False),flush=True)
