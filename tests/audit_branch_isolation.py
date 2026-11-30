"""One compiled color branch varies at a time; no images or camera I/O.
Compare the EVF mode-2 consumer and uploaded CP photo-bank content, not pixels.
"""
import argparse
import ctypes
from copy import deepcopy
import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import uuid
from test_evf_selected_gamma import Scenario,component_modules,ap,native
from test_photo_task_binding import check_payload
sys.path.insert(0,str(ap.ROOT/'tools'))
from compare_still_jpeg import recipe_control


def run(folder):
    modules=component_modules(folder);codec=ap.m1.look_v2
    docs=[]
    for name,digest in native.LOOKS:
        raw=(ap.ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes()
        assert hashlib.sha256(raw).hexdigest()==digest;docs.append(codec.parse(raw))
    base,donor=docs;assert base['defaults']==donor['defaults']
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        for branch in ('photo','live'):
            probe=deepcopy(base);probe['id']=str(uuid.uuid5(uuid.UUID(base['id']),'offline isolation '+branch))
            probe['name']='Offline '+branch+' control';probe['parameters'][branch]=donor['parameters'][branch]
            probe['parameters']['grid'][branch]=donor['parameters']['grid'][branch]
            probe=codec.seal(probe);files={'a.json':codec.encode(base),'b.json':codec.encode(probe)}
            for k,v in files.items():(root/k).write_bytes(v)
            pair={'baseline':'a.json','variant':'b.json'};report=recipe_control(root,pair,pair,branch+'_only')
            assert len(report['different_tables'][branch])==4
            s=Scenario(*modules,files=files);observed=[];p=s.cp
            for slot,doc in enumerate((base,probe)):
                s.select(slot);s.refresh(slot,2);s.check_mode2(s.records[slot])
                evf=s.consumer.consume(*s.vm.banks(),s.active()).output
                addr=p.SCRATCH+0x4100;assert p.call(p.syms['a9clut_cp_read_selection'],addr)
                gen,bank,strength,digest,source,rev,uid=struct.unpack('<QII32sII16s',p.mu.mem_read(addr,72))
                assert gen and strength==100 and source==slot and uid==uuid.UUID(doc['id']).bytes and digest.hex()==doc['payload_sha256']
                ptr=p.call(p.syms['a9clut_cp_bank_endpoint'],bank);check_payload(p,ptr,codec.compile_native(doc))
                cls=ap.m1.BankPayload;v=cls.from_buffer_copy(bytes(p.mu.mem_read(ptr,ctypes.sizeof(cls))))
                observed.append(((evf.y,evf.divisions),tuple(bytes(getattr(v,'photo_'+k)) for k in ('cc1','blk13','gamma','grid'))))
            evf_equal=observed[0][0]==observed[1][0]
            same_photo=[x==y for x,y in zip(observed[0][1],observed[1][1],strict=True)]
            assert evf_equal==(branch=='photo') and same_photo==[branch=='live']*4
            print(f'PASS {branch}_only: actual EVF mode-2 curve equal={evf_equal}; photo CC1/matrix/Gamma/grid equal={same_photo}')

if __name__=='__main__':
    ps=argparse.ArgumentParser(description=__doc__);ps.add_argument('components',type=Path);run(ps.parse_args().components)
