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
    path,syms=builder._stamp_linked_cp(cp.build_cp_elf(tmp,inline_research=True,photo_tasks=True))
    image=tmp/'cpapp-b.bin';meta=builder.patch_cpapp_combined(path,syms,image)
    new=bytes.fromhex(meta['build_id']);assert len(new)==16 and new!=old
    component=bytearray(image.read_bytes());pos=meta['build_id_file_offset']
    assert component[pos:pos+16]==new
    component[pos:pos+16]=bytes(16);assert hashlib.sha256(component).digest()[:16]==new
    c=cp.inspect_elf(path)
    # Undo normalization in our RAM copy; verify *all* linked code against
    # the exact full component whose ID is expected by the temporary AP.
    component[pos:pos+16]=new
    for name in ('.slack','.text'):
        va,n,data=c[0][name];off=va-builder.CP_LOAD_BASE
        assert data==component[off:off+n]
    text,n,_=c[0]['.text']
    consumers=('ordinary_creation_begin','ordinary_image_acquired','source_end','copy_begin',
               'bind_st','write_cc1','write_matrix','grid_source','pqd_sources','before_final_return')
    assert all(text<=(c[1]['a9photo_'+name]&~1)<text+n for name in consumers)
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
    # Retained-RAM reset with no clean close: the allocator may have reset.
    # Make the old book inaccessible to detect even a read in boot/prepare/close.
    orphan=cp.CpUnicornHarness(*c,synthetic_gamma=True)
    def life(name):return orphan.call(orphan.syms[name])
    assert not life('a9photo_book_prepare')
    life('a9clut_cp_boot_init');ptr=life('a9photo_book_prepare');assert ptr==orphan.HEAP_BASE
    orphan.mu.mem_protect(ptr,4096,0);end=orphan.heap_ptr
    orphan_frees=[]
    hook=orphan.mu.hook_add(cp.uc.UC_HOOK_CODE,lambda *args:orphan_frees.append(True),begin=0x66f640,end=0x66f640)
    try:
        for _ in range(2):
            life('a9clut_cp_boot_init');assert not life('a9photo_book_prepare') and not life('a9photo_book_close')
    finally:orphan.mu.hook_del(hook)
    from photo_book_stale_callbacks import check as stale_callbacks
    stale_callbacks(orphan,ptr)
    assert orphan.heap_ptr==end and not orphan_frees
    print('PASS retained-RAM orphan: inaccessible old allocation was neither read nor freed; repeated boot did not reopen.')
    for pc,pa in ((c,old_a),(old_c,a)):
        s=Scenario(pc,pa);h=s.ap
        assert h.request(ap.REQ_PREVIEW,0)==2 and h.rpc_log==[11]
        assert not h.call('a9clut_ap_frame_selection',h.scratch+0x6100,0)
    s=Scenario(c,a);h,p=s.ap,s.cp;sender=OrdinarySend(h,gate,entry);attach(h,tmp,False,projector=True)
    projector=(h.syms['a9photo_project_inline'],h.scratch+0x16000,2644)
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
        b=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,job_projector=projector,inline_epoch=epoch,receive=False,
                     during=(lambda:choose(1)) if i==0 else None)
        tagged.append((b,sender.inline_wire))
    native_controls=[]
    for kwargs in ({'selector':0x12,'base':11},{'source_gate':1},{'other_object':True},
                   {'damage':lambda b:b.__setitem__(0x1c9,0xaa)}):
        unmodified=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,job_projector=projector,
                              inline_epoch=epoch,receive=False,apply=False,**kwargs)
        assert sender.inline_wire==sender.native_batch==unmodified
        native_controls.append(unmodified)
    assert h.request(ap.REQ_OFF)==0 and not p.call(p.syms['a9clut_cp_read_selection'],p.SCRATCH+0x4100)
    unmodified=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,job_projector=projector,inline_epoch=epoch,receive=False,apply=False)
    assert unmodified==sender.native_batch==sender.inline_wire
    assert tagged[0][0]==tagged[1][0] and tagged[0][1]!=tagged[1][1]
    from photo_receive_preparation import Prepare
    resolve=Prepare(p)
    resolve.reject_controls(tagged[0][1])
    fl3,veto,other,occupied=native_controls
    assert fl3[0x1c8]==0x14
    for native in (fl3,veto,other,unmodified):
        rc,clean,identity=resolve(native)
        assert (rc,clean,identity)==(0,native,b'\xfe'*72),('native style',hex(native[0x1c8]),hex(rc))
        rx=sender.native.receive(clean);assert rx.batch_count==1 and rx.writes[0].value==native[0x1c8]
    assert resolve(occupied)==(0xffffffff,occupied,b'\xfe'*72)
    # Correct key, epoch AND checksum must not authorize FL3: this control is
    # deliberately generated by an independent oracle that ignores native style.
    from audit_still_inline_identity import tag
    forbidden=tag(fl3,epoch,ids[0]);assert resolve(forbidden)==(0xffffffff,forbidden,b'\xfe'*72)
    bad=bytearray(fl3);bad[0x1c2]^=1
    assert resolve(bad)==(0xffffffff,bad,b'\xfe'*72)
    for i in (1,0):
        b,w=tagged[i];assert resolve(w)==(1,b,ids[i])
    # With a distinguishable original value, verify identity + scalar projection
    # come from the same call, while caller-owned stock bytes stay unchanged.
    choose(0)
    raw_values=(-3,1,-2,2,-1,6,2,4)
    projected=sender.run(DEFAULTS,sequence=SEQ,native_values=raw_values,job_projector=projector,
                         inline_epoch=epoch,receive=False)
    assert sum(x!=y for x,y in zip(projected,sender.native_batch,strict=True))==8
    assert resolve(sender.inline_wire)==(1,projected,ids[0])
    import struct
    partial=[]
    for strength in (50,80):
        edit=h.scratch+0x2100;h.mu.mem_write(edit,struct.pack('<8hHH',*([0]*8),strength,0))
        assert h.request(ap.REQ_PREVIEW,1,settings=edit)==0
        addr=p.SCRATCH+0x4100;assert p.call(p.syms['a9clut_cp_read_selection'],addr)
        identity=bytes(p.mu.mem_read(addr,72));assert struct.unpack_from('<I',identity,12)[0]==strength
        body=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,job_projector=projector,inline_epoch=epoch,receive=False)
        assert resolve(sender.inline_wire)==(1,body,identity)
        partial.append((strength,sender.inline_wire,identity))
    assert h.request(ap.REQ_OFF)==0
    # Isolate the sender-side lifetime boundary: the transfer VM receives the
    # adapter's bytes, not its address. Exercise the actual factory copy, then
    # poison the private input before the simulated OSAL send observes it.
    from audit_id_factory_sender import NativeSend,install_sender,ENTRY,BIAS
    tx=NativeSend(*a,BIAS,{});tx.batch_mode=True;tx.req_ptr=tx.scratch+0x16004
    delivered=[];events=install_sender(folder,tx,2640,lambda raw,src:delivered.append(raw))
    tx.syms['__factory_send']=ENTRY
    relayed=[]
    for b,w in [*tagged,(fl3,fl3),(unmodified,unmodified)]:
        tx.raw=w;events.clear();delivered.clear();tx.mu.mem_write(tx.req_ptr,w)
        # Explicit sixth argument (NULL reply and zero reply length).
        tx.mu.reg_write(ap.A64.UC_ARM64_REG_X5,0)
        tx.call('__factory_send',0x90030001,tx.req_ptr,len(w),0,0)
        assert delivered==[w] and events==['alloc','source','copy','lock','send','unlock']
        assert bytes(tx.mu.mem_read(tx.req_ptr,len(w)))==b'\xcc'*len(w)
        relayed.append((b,delivered[0]))
    for original,wire in relayed[2:]:
        assert resolve(wire)==(0,original,b'\xfe'*72)
        result=sender.native.receive(wire)
        assert result.batch_count==1 and result.writes[0].value==original[0x1c8]
    from receiver_prepared_batch import check as receiver_check,compare_native
    for original,wire in relayed:compare_native(p,wire,original)
    compare_native(p,relayed[0][1],relayed[0][0],color_trace=True)
    from receiver_415f_differential import run as check_415f
    check_415f(p,relayed[0][0],epoch,ids[0])
    from factory_4103_virtual import compare_cases
    compare_cases(p,relayed[0][0],epoch,ids[0])
    from receiver_40ac_differential import run as check_40ac
    check_40ac(p,relayed[0][0],epoch,ids[0])
    damaged=bytearray(relayed[0][1]);damaged[-1]^=1
    receiver_check(p,bytes(damaged),None)
    receiver_check(p,relayed[0][1],None,source=0x80020003)
    receiver_check(p,relayed[0][1],None,length=2639)
    task_handoff(tmp,p,sender,resolve,relayed[:2],ids,linked_tasks=True,partial=partial)
    assert not any(lo<=0x4300000<=hi for lo,hi,_ in p.mu.mem_regions()),'unexpected separate task extension'
    # Re-enter CP color initialization without zero-filling RAM in the VM.
    # Re-publishing the same recipe first may reproduce all 72 identity bytes.
    old_wire=tagged[0][1];old_id=ids[0]
    h.call('a9clut_hook_power_quiesce');p.call(p.syms['a9clut_cp_boot_init']);h.call('a9clut_hook_power_resume')
    assert resolve(old_wire)==(0xffffffff,old_wire,b'\xfe'*72)
    choose(0);assert ids[0]==old_id  # exercise the collision, not just an empty cache
    rc,body,identity=resolve(old_wire)
    assert (rc,body,identity)==(0xffffffff,old_wire,b'\xfe'*72),('old wire after reinit and same publication',rc)
    assert resolve(fl3)==(0,fl3,b'\xfe'*72)
    for retired in (0,epoch-1,epoch):
        assert directory('session',retired)==0 and resolve(old_wire)==(0xffffffff,old_wire,b'\xfe'*72)
    assert directory('session',epoch+1)==1
    choose(1);choose(0)
    fresh=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,job_projector=projector,inline_epoch=epoch+1,receive=False)
    assert resolve(sender.inline_wire)==(1,fresh,ids[0]) and resolve(old_wire)==(0xffffffff,old_wire,b'\xfe'*72)
    print('PASS retained-RAM color reinit: old packet stayed invalid after identical republication; native FL3 passed; new epoch resolved.')
    print('PASS factory sender: 2 tagged + native FL3 and Off; private input poisoned before OSAL send, complete bytes preserved once each.')
    print('PASS: matched normalized research CP ID',new.hex(),'; both mixed pairs withheld tables; directory auto-registered in the same CP VM.')

if __name__=='__main__':
    ps=argparse.ArgumentParser(description=__doc__);ps.add_argument('components',type=Path)
    with tempfile.TemporaryDirectory() as d:run(ps.parse_args().components,Path(d))
