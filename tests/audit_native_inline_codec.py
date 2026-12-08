"""Cross-build the offline codec, then run both halves in separate processor VMs.
The fixture supplies directory storage, epoch and scheduling, not the identity
for each received packet. The reference encoder is only a comparison oracle.
--tasks follows the restored bytes into an offline task/Gamma replay.
"""
import argparse
from tempfile import TemporaryDirectory
from pathlib import Path
from elftools.elf.elffile import ELFFile
from audit_still_inline_identity import tag, OFFSETS
from still_send_scope import OrdinarySend, SEND
from test_still_identity import DEFAULTS, SEQ
from test_evf_selected_gamma import Scenario,component_modules,ap,cp


def attach(h,tmp,thumb,*,directory=False,projector=False):
    name='photo_inline_restore' if thumb else 'photo_inline_encode'
    target='thumb-freestanding-eabi' if thumb else 'aarch64-freestanding-none'
    args=['cc','-target',target]+(['-mcpu=cortex_r5'] if thumb else [])
    addr=0x4600000 if thumb else 0x37000000
    layout=tmp/(name+'.ld'); elf=tmp/(name+'.elf')
    exports=['a9photo_dir_'+x for x in ('open','observe','resolve','bytes')] if directory else []
    binding=''.join(f'{s} = {h.syms[s]:#x};\n' for s in ('a9clut_cp_read_selection','g_a9clut_cp','a9clut_cp_bank_endpoint')) if directory else ''
    if projector:
        assert not thumb
        exports.extend(('a9photo_project_inline','a9photo_send_inline','a9photo_send_workspace_call','a9photo_send_workspace_open','a9photo_send_workspace_retire'))
        binding+=f'clut_exec_infra_cmd = {h.bias+h.syms["clut_exec_infra_cmd"]:#x};\n'
        binding+=f'a9clut_apply_still_send = {h.bias+h.syms["a9clut_apply_still_send"]:#x};\n'
    layout.write_text(binding+f'EXTERN({name} {" ".join(exports)})\nENTRY({name})\nSECTIONS {{ .text {addr:#x} : {{ *(.text*) *(.rodata*) }} /DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) }} }}',encoding='ascii')
    objects=[]
    sources=[cp.COMMON/(src+'.c') for src in ('photo_inline_codec','p4_json')]
    if directory: sources.append(cp.CP_DIR/'photo_inline_directory.c')
    if projector:sources.extend(ap.AP_DIR/n for n in ('photo_inline_project.c','photo_inline_send.c'))
    for src in sources:
        obj=tmp/(name+'_'+src.stem+'.o');objects.append(str(obj))
        cp.run_zig(args+['-O2','-ffreestanding','-fno-stack-protector','-fno-builtin','-ffunction-sections','-fdata-sections','-I'+str(cp.COMMON),'-c',str(src),'-o',str(obj)])
    cp.run_zig(args+['-nostdlib','-Wl,--gc-sections','-Wl,-T,'+str(layout),*objects,'-o',str(elf)])
    with elf.open('rb') as f:
        e=ELFFile(f);text=e.get_section_by_name('.text'); data=text.data(); assert text['sh_addr']==addr
        assert all(s.name=='.text' or not s['sh_flags']&2 or not s['sh_size'] for s in e.iter_sections())
        sym=e.get_section_by_name('.symtab');entry=sym.get_symbol_by_name(name)[0]['st_value']
        for export in exports:h.syms[export]=sym.get_symbol_by_name(export)[0]['st_value']
        h.mu.mem_map(addr,(len(data)+4095)&~4095);h.mu.mem_write(addr,data)
    work=0x4900000;h.mu.mem_map(work,4096); identity=work+3000
    if not thumb:h.syms[name]=entry-h.bias
    def invoke(packet,epoch,record,n=None):
        sentinel=b'\xa5'*8;buf=work+8
        h.mu.mem_write(work,sentinel+bytes(packet)+sentinel)
        if record is not None:
            assert len(record)==72;h.mu.mem_write(identity,record)
        args=(buf,len(packet) if n is None else n,epoch,0 if record is None else identity)
        rc=h.call(entry if thumb else name,*args)&0xffffffff
        assert bytes(h.mu.mem_read(work,8))==bytes(h.mu.mem_read(buf+len(packet),8))==sentinel
        return (-1 if rc==0xffffffff else rc),bytes(h.mu.mem_read(buf,len(packet)))
    return invoke


def task_handoff(tmp,p,sender,resolve,tagged,ids,*,linked_tasks=False,partial=()):
    # No 2728-byte side channel and no test-provided per-task identity. Only
    # the CP directory's output accompanies the restored original batch.
    from audit_photo_source_flow import attach_tasks, SourceFlow, TaskHandoff, CapturePoolReplay
    from test_photo_task_binding import FactoryWork, check_gamma_work
    import json, struct
    from photo_task_color_outputs import PhotoOutputs
    if not linked_tasks: attach_tasks(p,tmp,color_consumers=True)
    model=TaskHandoff(); flow=SourceFlow(model,sender.native,p)
    base=0x12345000; scratch=p.SCRATCH+0x10000;book=scratch
    if linked_tasks:
        prepare=lambda:p.call(p.syms['a9photo_book_prepare'])
        close=lambda:p.call(p.syms['a9photo_book_close'])
        start=p.heap_ptr;p.fail_alloc=True
        assert prepare()==0 and p.heap_ptr==start
        p.fail_alloc=False;p.mu.mem_write(start,b'\xcd'*(3928+16))
        book=prepare();assert book==start and p.heap_ptr==start+3936 and prepare()==book
        assert bytes(p.mu.mem_read(book,3928))==bytes(3928) and not p.fail_alloc
        # Scan the entire book, even a non-current native pool's last slot.
        # Pending, vetoed, claimed and bound occupations all prohibit close.
        last=book+8+489*4
        for state in (1,0x40,0x80,0xc0):
            p.mu.mem_write(last,struct.pack('<I',0x100|state))
            assert close()==0 and prepare()==book
        p.mu.mem_write(last,bytes(4))
        end=p.heap_ptr
    pool=CapturePoolReplay(p,book,base,work=scratch)
    pool.activate(base,4)
    def stage(wire):
        rc,batch,identity=resolve(wire)
        if rc not in (0,1):
            # Do not forward an unknown tagged object to the factory receiver.
            flow.source_call('begin');flow.source_call('end',0);return False
        flow.stage(identity if rc==1 else None,batch)
        return True
    assert stage(tagged[0][1]);model.publish(23); first=flow.capture(pool)
    assert stage(tagged[1][1]); inherited=flow.capture(pool)
    model.mode_copy(0,0);second=flow.capture(pool)
    assert len({t for t,_ in (first,inherited,second)})==3 and all(k for _,k in (first,inherited,second))
    # Off for a new task must not revoke the older tasks' frozen tables.
    assert stage(tagged[0][0]);model.mode_copy(0,0)
    task,ticket=flow.capture(pool);assert not ticket
    colors=PhotoOutputs(pool);colors.check(ticket,task,None,None);pool.release_native(task,registered=False)
    colors.check(first[1],second[0],None,None)  # both live, but ticket belongs to another task
    from photo_task_export_scope import MainExports
    if linked_tasks:assert close()==0 and prepare()==book
    checked={};out=pool.work+0x1100; work=FactoryWork()
    for (task,ticket),idx in ((second,1),(inherited,0),(first,0)):
        assert pool.call('read_selection',ticket,task,out) and bytes(p.mu.mem_read(out,72))==ids[idx]
        assert pool.call('pqd_sources',ticket,task+0x20,out)
        ptrs=struct.unpack('<7I',p.mu.mem_read(out,28))
        name=('acros','velvia')[idx]
        recipe=json.loads((ap.ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes())
        look=ap.m1.look_v2.compile_native(recipe);check_gamma_work(work,p,ptrs,look)
        actual=colors.check(ticket,task,recipe,look)
        assert checked.setdefault(idx,actual)==actual
    exports=MainExports(pool,(first,inherited,second))
    for task,ticket in (second,inherited,first):
        exports.check(task,ticket)
        pool.release_native(task,registered=True)
        colors.check(ticket,task,None,None)  # stale owner must not write
    print('PASS same 3 live task/Image pairs, same SeqID: reverse main JPEG descriptors match each supplied main handle and length, not SCN; no pixels rendered.')
    assert all(x!=y for x,y in zip(checked[0],checked[1],strict=True))
    print('PASS reverse owner color outputs: 24 CC1 coefficients, 16 matrix groups, 405 grid words and 7 Gamma columns per task; Off and released owners do not write.')
    damaged=bytearray(tagged[1][1]);damaged[-1]^=1
    assert stage(tagged[0][1]) and flow.current==ids[0]
    assert not stage(damaged) and flow.current is None
    model.mode_copy(0,0);task,ticket=flow.capture(pool);assert not ticket
    pool.release_native(task,registered=False)
    if partial:
        from test_photo_task_binding import stock_color_observations,check_observed_cc1,check_observed_matrix,check_direct_photo_gamma,DESC
        held=[]
        for strength,wire,identity in partial:
            assert stage(wire);model.mode_copy(0,0)
            task,ticket=flow.capture(pool);assert ticket;held.append((strength,identity,task,ticket))
        observation,matrices=stock_color_observations()
        recipe=json.loads((ap.ROOT/'build/a7m4-public-looks/filters_fuji_velvia.json').read_bytes())
        author=ap.m1.look_v2.compile_native(recipe)
        for strength,identity,task,ticket in reversed(held):
            assert pool.call('read_selection',ticket,task,out) and bytes(p.mu.mem_read(out,72))==identity
            # No globally premixed table can substitute for the per-invocation
            # native endpoint at partial strength.
            assert not pool.call('lookup',ticket,task+DESC)
            p.mu.mem_write(out,b'\xa5'*28);assert not pool.call('pqd_sources',ticket,task+0x20,out)
            assert bytes(p.mu.mem_read(out,28))==b'\xa5'*28
            ctx=scratch+0x1400;choice=ctx+0x40
            p.mu.mem_write(ctx,struct.pack('<II',0,task+DESC));pool.put(choice+8,task+DESC+0x24)
            guard=b'\xa5'*54;p.mu.mem_write(out,guard)
            assert not p.call(p.syms['a9photo_write_cc1'],book,ticket,ctx,choice,stack_words=(out,))
            assert not p.call(p.syms['a9photo_write_matrix'],book,ticket,ctx,0,stack_words=(out,))
            assert bytes(p.mu.mem_read(out,54))==guard
            check_observed_cc1(p,book,task,author['photo'][:48],strength,observation,work=scratch)
            for matrix in matrices:check_observed_matrix(p,book,task,author['photo'][48:624],strength,matrix,work=scratch)
            check_direct_photo_gamma(p,book,task,ticket,recipe,strength,work=scratch)
            ctx=scratch+0x1400;p.mu.mem_write(ctx,struct.pack('<II',0,task+DESC))
            assert pool.call('grid_source',ticket,ctx,out)
            grid=pool.word(out);raw=struct.unpack('1215b',author['grids']['photo'])
            scaled=bytes((((abs(v)*strength+50)//100)*(1 if v>=0 else -1))&255 for v in raw)
            assert bytes(p.mu.mem_read(grid,1215))==scaled
            pool.release_native(task,registered=True)
        print('PASS 50/80 percent from tagged AP batches: frozen identity, observed CC1/matrix endpoints, seven Gamma columns and scaled grid; stale observations rejected.')
    if linked_tasks:
        from unicorn import UC_HOOK_CODE,arm_const
        freed=[]
        hook=p.mu.hook_add(UC_HOOK_CODE,lambda m,*_:freed.append(m.reg_read(arm_const.UC_ARM_REG_R0)),begin=0x66f640,end=0x66f640)
        try:assert close()==1 and close()==prepare()==0
        finally:p.mu.hook_del(hook)
        assert freed==[book] and p.heap_ptr==end and bytes(p.mu.mem_read(book+3928,16))==b'\xcd'*16
        from photo_book_stale_callbacks import check as stale_callbacks
        page=book&~4095;span=((book+3928+4095)&~4095)-page
        p.mu.mem_protect(page,span,0)
        try:stale_callbacks(p,book)
        finally:p.mu.mem_protect(page,span,3)
        print('PASS CP book: one 3928-byte allocation before capture, no shot allocation, live close refused, drained close/free once.')
    print('PASS restored batches -> snapshot -> 3 tasks: Velvia/ACROS/ACROS in reverse, 7 photo Gamma columns each, native Off and invalid input get no ticket.')


def run(folder,tmp,*,tasks=False):
    s=Scenario(*component_modules(folder));h,p=s.ap,s.cp
    encode=attach(h,tmp,False);restore=attach(p,tmp,True,directory=True)
    directory=0x4a00000; staging=directory+0x3000; out=staging+0xb00
    p.mu.mem_map(directory,0x4000)
    def dc(method,*args):return p.call(p.syms['a9photo_dir_'+method],*args)&0xffffffff
    assert dc('bytes')<=0x3000 and dc('open',directory,43)==1
    def resolve(batch):
        guard=b'\xcd'*8;p.mu.mem_write(staging-8,guard+bytes(batch)+guard)
        p.mu.mem_write(out-8,guard+b'\xfe'*72+guard)
        rc=dc('resolve',directory,staging,len(batch),out)
        assert bytes(p.mu.mem_read(staging-8,8))==bytes(p.mu.mem_read(staging+len(batch),8))==guard
        assert bytes(p.mu.mem_read(out-8,8))==bytes(p.mu.mem_read(out+72,8))==guard
        return rc,bytes(p.mu.mem_read(staging,len(batch))),bytes(p.mu.mem_read(out,72))
    with (folder/'lib/appFw.so').open('rb') as f:
        f.seek(SEND);gate=f.read(4);f.seek(0x31c9590);entry=f.read(4)
    sender=OrdinarySend(h,gate,entry);ids={};epoch=43
    def select(slot):
        assert h.request(ap.REQ_PREVIEW,slot)==0;buf=p.SCRATCH+0x6000
        # The fixture schedules the observer after activation (no production hook).
        assert dc('observe',directory)==1 and dc('observe',directory)==1
        assert p.call(p.syms['a9clut_cp_read_selection'],buf);ids[slot]=bytes(p.mu.mem_read(buf,72))
    select(0); tagged=[]
    for i in (0,1):
        batch=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,capture_applied=True,during=(lambda:select(1)) if not i else None)
        rec=sender.applied[:8]+sender.applied[16:];assert rec==ids[i]
        rc,wire=encode(batch,epoch,rec);assert rc==1 and wire==tag(batch,epoch,rec)
        tagged.append((batch,wire))
    assert tagged[0][0]==tagged[1][0] and tagged[0][1]!=tagged[1][1]
    assert h.request(ap.REQ_OFF)==0
    assert dc('observe',directory)==0
    for i in (1,0):
        b,w=tagged[i]
        assert resolve(w)==(1,b,ids[i])
        assert resolve(b)==(0,b,b'\xfe'*72)
        assert restore(w,epoch,ids[i])==(1,b)
        for ep,rec,n in ((epoch,ids[1-i],len(b)),(epoch+1,ids[i],len(b)),(epoch,None,len(b)),(epoch,ids[i],len(b)-1)):
            assert restore(w,ep,rec,n)==(-1,w)
        for off in (OFFSETS[-1],4,0xa4f):
            bad=bytearray(w);bad[off]^=1;assert restore(bad,epoch,ids[i])==(-1,bad)
            assert resolve(bad)==(0xffffffff,bad,b'\xfe'*72)
        assert encode(w,epoch,ids[i])==(-1,w)
        assert encode(b,0,ids[i])==(-1,b)
        assert encode(b,epoch,None)==restore(b,epoch,None)==(0,b)
    from factory_batch_header_inventory import check as header_inventory
    full_headers,_=header_inventory()
    rc,w=encode(full_headers,epoch,ids[0]);assert rc==1
    assert resolve(w)==(1,full_headers,ids[0])
    assert all(w[i]==full_headers[i] for i in range(len(w)) if i not in OFFSETS)
    changed=bytearray(w);changed[0x144]^=1
    assert resolve(changed)==(0xffffffff,changed,b'\xfe'*72)
    from factory_batch_unheaded_records import check as late_values
    for packet in late_values():
        rc,wire=encode(packet,epoch,ids[0]);assert rc==1 and resolve(wire)==(1,packet,ids[0])
        changed=bytearray(wire);changed[0xa30]^=1
        assert resolve(changed)==(0xffffffff,changed,b'\xfe'*72)
    print('PASS codec retains initialized headers/constants and late unheaded payloads; non-color corruption is rejected by whole-batch CRC.')
    fl3=bytearray(tagged[0][0]);fl3[0x1c8]=0x14;fl3=bytes(fl3)
    assert encode(fl3,0,None)==restore(fl3,0,None)==(0,fl3)
    assert encode(fl3,epoch,ids[0])==(-1,fl3)
    forbidden=tag(fl3,epoch,ids[0]);assert restore(forbidden,epoch,ids[0])==(-1,forbidden)
    if tasks: task_handoff(tmp,p,sender,resolve,tagged,ids)
    assert dc('open',directory,epoch)==0 and dc('open',directory,epoch+1)==1
    assert resolve(tagged[0][1])==(0xffffffff,tagged[0][1],b'\xfe'*72)
    # Even a valid wire for the new epoch has no corresponding publication yet.
    _,fresh=encode(tagged[0][0],epoch+1,ids[0]);assert resolve(fresh)==(0xffffffff,fresh,b'\xfe'*72)
    select(0);assert resolve(fresh)==(1,tagged[0][0],ids[0])
    print('PASS CP directory: observed publications, duplicate observation, reversed lookup after Off, closed epoch and empty new directory; no per-packet identity supplied.')
    print('PASS AArch64 encode / Thumb restore: 2 interleaved publications, native Off, reversed delivery, full-batch restoration, unchanged failure buffers.')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('folder',type=Path)
    parser.add_argument('--tasks',action='store_true',help='carry restored batch through the snapshot and photo-task Gamma replay')
    args=parser.parse_args()
    with TemporaryDirectory() as d:run(args.folder,Path(d),tasks=args.tasks)
