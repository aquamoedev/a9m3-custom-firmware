"""Offline research pair, using the full-component-derived CP ID. No partition images.
AP executable bytes are from the named release except for its expected-ID field.
The formatter observation, encode/receive handoff and snapshot notifications are
fixture-scheduled, not installed. Never synthesize an ID reply or bypass its check.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
from elftools.elf.elffile import ELFFile
from audit_native_inline_codec import attach,task_handoff
from test_evf_selected_gamma import Scenario,component_modules,ap,cp
from still_send_scope import OrdinarySend,SEND
from test_still_identity import DEFAULTS,SEQ
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import build_a9m3_combined as builder


def run(folder,tmp):
    old_c,old_a=component_modules(folder)
    archived=json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))
    old=bytes.fromhex(archived['cpapp']['build_id'])
    path,syms=builder._stamp_linked_cp(cp.build_cp_elf(tmp,inline_research=True))
    image=tmp/'cpapp-b.bin';meta=builder.patch_cpapp_combined(path,syms,image)
    new=bytes.fromhex(meta['build_id']);assert len(new)==16 and new!=old
    component=bytearray(image.read_bytes());pos=meta['build_id_file_offset']
    assert component[pos:pos+16]==new
    component[pos:pos+16]=bytes(16);assert hashlib.sha256(component).digest()[:16]==new
    c=cp.inspect_elf(path)
    # Make an independent test copy of the AP/ELF pair. No changes to machine
    # code, control flow or incoming messages: both on-disk fields are pinned.
    ref=folder/'replay-symbols/a9clut_ap.elf'
    assert hashlib.sha256(ref.read_bytes()).hexdigest()==archived['replay_elf_sha256'][ref.name]
    outputs=[]
    for source in (ref,folder/'lib/appFw.so'):
        dest=tmp/source.name;shutil.copyfile(source,dest)
        with dest.open('r+b') as f:
            off,=ELFFile(f).address_offsets(old_a[1]['a9clut_expected_cp_id'],16)
            f.seek(off);assert f.read(16)==old;f.seek(off);f.write(new)
        outputs.append(dest)
    a=ap.parse_ap_elf(outputs[0]); va,n,text=a[0]['.text']
    with outputs[1].open('rb') as f:
        off,=ELFFile(f).address_offsets(va,n);f.seek(off);assert f.read(n)==text
        f.seek(SEND);gate=f.read(4);f.seek(0x31c9590);entry=f.read(4)
    for pc,pa in ((c,old_a),(old_c,a)):
        s=Scenario(pc,pa);h=s.ap
        assert h.request(ap.REQ_PREVIEW,0)==2 and h.rpc_log==[11]
        assert not h.call('a9clut_ap_frame_selection',h.scratch+0x6100,0)
    s=Scenario(c,a);h,p=s.ap,s.cp;sender=OrdinarySend(h,gate,entry);encode=attach(h,tmp,False)
    def directory(name,*args):return p.call(p.syms['a9photo_dir_'+name],*args)&0xffffffff
    epoch=43;assert directory('session',epoch)==1  # pre-negotiated in this fixture only
    ids={};tagged=[]
    def choose(slot):
        assert h.request(ap.REQ_PREVIEW,slot)==0
        addr=p.SCRATCH+0x4100;assert p.call(p.syms['a9clut_cp_read_selection'],addr)
        ids[slot]=bytes(p.mu.mem_read(addr,72))  # independent oracle only
    choose(0)
    addr=h.scratch+0x6100
    assert h.call('a9clut_ap_cached_cp_id',addr)==2 and bytes(h.mu.mem_read(addr,16))==new
    for i in (0,1):
        b=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,capture_applied=True,receive=False,
                     during=(lambda:choose(1)) if i==0 else None)
        rec=sender.applied[:8]+sender.applied[16:];assert rec==ids[i]
        rc,w=encode(b,epoch,rec);assert rc==1;tagged.append((b,w))
    assert h.request(ap.REQ_OFF)==0 and not p.call(p.syms['a9clut_cp_read_selection'],p.SCRATCH+0x4100)
    assert tagged[0][0]==tagged[1][0] and tagged[0][1]!=tagged[1][1]
    def resolve(w):
        buf=p.SCRATCH+0x9000;out=buf+0xb00
        p.mu.mem_write(buf,bytes(w));p.mu.mem_write(out,b'\xfe'*72)
        rc=directory('receive',buf,len(w),out)
        return rc,bytes(p.mu.mem_read(buf,len(w))),bytes(p.mu.mem_read(out,72))
    for i in (1,0):
        b,w=tagged[i];assert resolve(w)==(1,b,ids[i])
    task_handoff(tmp,p,sender,resolve,tagged,ids)
    print('PASS: matched normalized research CP ID',new.hex(),'; both mixed pairs withheld tables; directory auto-registered in the same CP VM.')

if __name__=='__main__':
    ps=argparse.ArgumentParser(description=__doc__);ps.add_argument('components',type=Path)
    with tempfile.TemporaryDirectory() as d:run(ps.parse_args().components,Path(d))
