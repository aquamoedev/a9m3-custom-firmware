"""Replay one immutable settings job from compiled AP producer to CP reader.

No such joint transport is installed. Capture has no argument for a recipe,
send index, bank, or capture ID; it follows native snapshot words and reads.
The fixture schedules software tasks, not sensor exposures or JPEG encoding.
"""
from pathlib import Path
import hashlib
import json
import struct
import sys
import tempfile
import zlib
import unicorn as uc
from unicorn import arm_const as arm
from elftools.elf.elffile import ELFFile

from factory_capture_publication import BEFORE_COPY, AFTER_COPY, PAYLOAD, PAYLOAD_BYTES, SOURCE
from factory_ordinary_creation import capture_comparison
from factory_still_task_handoff import TaskHandoff
from factory_still_refresh_origin import COLOR
from still_send_scope import OrdinarySend, SEND
from test_evf_selected_gamma import component_modules
from test_photo_task_binding import CapturePoolReplay, SnapshotLook, CP_CAPTURE_ST, ROOT, FILES
from test_still_identity import DEFAULTS, SEQ, APWithCP, ap, cp


class SourceFlow:
    def __init__(self, native, receiver, peer):
        self.native, self.receiver, self.peer = native, receiver, peer
        self.copying = False
        self.source=0x47000000
        self.destination=self.source+0x300
        self.copy_frame=self.source+0x400
        peer.mu.mem_map(self.source,0x1000)
        self.writes = set()
        mu = native.vm
        for addr, fn in ((BEFORE_COPY,self.begin),(AFTER_COPY,self.end)):
            mu.hook_add(uc.UC_HOOK_CODE,fn,begin=addr,end=addr)
        mu.hook_add(uc.UC_HOOK_MEM_WRITE,self.write,begin=PAYLOAD,end=PAYLOAD+PAYLOAD_BYTES-1)

    def resolve(self,job):
        p=self.peer
        addr=p.SCRATCH+0x1b000
        out=addr+0x1000
        p.mu.mem_write(addr,job)
        p.mu.mem_write(out,b'\xa5'*72)
        rc=p.call(p.syms['a9photo_cp_resolve_job'],addr,len(job),out)
        raw=bytes(p.mu.mem_read(out,72))
        if rc!=1: assert raw==b'\xa5'*72
        return rc,raw if rc==1 else None

    def source_call(self,name,*args):
        return self.peer.call(self.peer.syms['a9photo_source_'+name],self.source,*args)

    def sample(self,record):
        out=self.source+0x100
        serial=self.peer.call(self.peer.syms['a9photo_source_sample'],record,out)
        return serial,bytes(self.peer.mu.mem_read(out,72)) if serial else None

    @property
    def current(self):
        return self.sample(self.source)[1]

    @property
    def snapshot(self):
        return self.sample(self.destination)[1]

    def stage(self,raw,batch):
        self.source_call('begin')
        out=self.source+0x200
        try:
            rx=self.receiver.receive(batch)
            self.native.stage(rx.settings_payload)
            if raw is not None: self.peer.mu.mem_write(out,raw)
        except BaseException:
            self.source_call('end',0)
            raise
        self.source_call('end',out if raw is not None else 0)
        return rx

    def deliver(self, job):
        # Only the delivery of the entire immutable object is simulated.
        rc,raw=self.resolve(job)
        if rc not in (0,1):
            self.source_call('begin')
            self.source_call('end',0)
            return False
        rx = self.stage(raw,job[80:-8])
        fields = {(SOURCE+offset,width) for _,offset,width in COLOR}
        assert {(w.address,len(w.stored)) for w in rx.writes} == fields
        return True

    def begin(self, mu, *args):
        vals = tuple(mu.reg_read(reg) for reg in (arm.UC_ARM_REG_R0,arm.UC_ARM_REG_R1,arm.UC_ARM_REG_R2))
        assert vals == (PAYLOAD,SOURCE,PAYLOAD_BYTES)
        assert not self.copying
        self.peer.call(self.peer.syms['a9photo_copy_begin'],self.copy_frame,self.source,self.destination)
        self.copying=True
        self.writes.clear()

    def write(self, mu, access, address, size, value, data):
        if (self.copying and access==uc.UC_MEM_WRITE and
                0x6750c0<=mu.reg_read(arm.UC_ARM_REG_PC)<0x675178):
            # This one-thread replay runs the known aligned copy. An external
            # observer must identify the invocation, not infer it from the offset.
            self.writes.update(range(address-PAYLOAD,address-PAYLOAD+size))
        else:
            self.peer.call(self.peer.syms['a9photo_source_begin'],self.destination)
            self.peer.call(self.peer.syms['a9photo_source_end'],self.destination,0)

    def end(self, mu, *args):
        assert self.copying and self.writes == set(range(PAYLOAD_BYTES))
        self.peer.call(self.peer.syms['a9photo_copy_end'],self.copy_frame,1)
        self.copying=False

    def capture(self,pool,*,refresh=0,inside=None):
        task = pool.take_native()
        frame = []
        def handoff(native):
            mu = native.vm
            sp,dst,src = (mu.reg_read(r) for r in (arm.UC_ARM_REG_SP,arm.UC_ARM_REG_R0,arm.UC_ARM_REG_R1))
            assert src==PAYLOAD and dst==task+0x20
            snap=native.capture()
            serial,raw=self.sample(self.destination)
            frame.append((sp+0x88,serial))
            alloc,site = capture_comparison(sp+0x88,task,pool.word(task+0x5d0c),snap.capture_id)
            look=None
            if raw is not None and snap.state==1:
                gen,bank,strength,digest,slot,rev,uid=struct.unpack('<QII32sII16s',raw)
                look=SnapshotLook(gen,snap.capture_id,CP_CAPTURE_ST,bank,strength,digest,slot,rev,uid)
            assert pool.begin(alloc) and pool.observe(site,look,refresh=refresh)
        capture_id=self.native.capture().capture_id
        # The request number here is a scheduling fixture; it never selects a look.
        self.native._map(task,0x6900)
        def observe(native):
            pool.put(task+0x5d0c,int.from_bytes(native._read(task+0x5d0c,4),'little'))
            handoff(native)
            if inside is not None:
                # A scheduled second writer uses the same snapshot; preserve
                # the interrupted constructor's registers, not its shared RAM.
                regs=native.vm.context_save()
                try: inside()
                finally: native.vm.context_restore(regs)
        self.native.copy_colors(capture_id,refresh,task,before_copy=observe)
        assert len(frame)==1
        if frame[0][1] and not self.peer.call(self.peer.syms['a9photo_source_unchanged'],
                                              self.destination,frame[0][1]):
            outer=frame[0][0]
            assert not pool.creation_event('snapshot_invalidated',outer+8,task)
            assert pool.creation_event('snapshot_invalidated',outer,task)
        pool.mu.mem_write(task+0x20,self.native._read(task+0x20,0x200))
        ticket=pool.acquired(task,pool.image(task),frame=frame[0][0])
        if ticket: assert pool.call('bind_st',ticket,task)
        return task,ticket


def attach_tasks(p,tmp,delivery=False,*,color_consumers=False):
    entries=['a9photo_'+s for s in ('ordinary_creation_begin','ordinary_source_observed',
        'ordinary_snapshot_observed','ordinary_image_acquired','bind_st','read_selection','before_final_return',
        'pqd_sources','ordinary_snapshot_invalidated','source_begin','source_end','source_sample',
        'source_unchanged','copy_begin','copy_end')]+['a9photo_cp_resolve_job']
    delivery_entries=['a9photo_'+s for s in ('lane_init','lane_retire','lane_reopen','rx_piece','rx_start','rx_finish','rx_cancel','rx_receipt')]
    if delivery: entries+=delivery_entries
    imports=['g_a9clut_cp','a9clut_cp_bank_endpoint']
    if color_consumers:
        entries+=['a9photo_'+s for s in ('write_cc1','write_matrix','grid_source')]
        imports+=['a9clut_cp_expand_cc1','a9clut_expand_matrix']
    layout=tmp/'tasks.ld'
    addr=0x04300000
    layout.write_text('EXTERN('+' '.join(entries)+')\n'+
        '\n'.join(f'{s} = {p.syms[s]:#x};' for s in imports)+
        f'\nSECTIONS {{ .text {addr:#x} : {{ *(.text*) *(.rodata*) }} '+
        '/DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }',encoding='ascii')
    objects=[]
    for src in (cp.CP_DIR/'photo_task.c',cp.CP_DIR/'photo_settings_job.c',cp.COMMON/'cache_core.c',
                *((cp.COMMON/'photo_delivery.c',) if delivery else ())):
        obj=tmp/(src.stem+'.o')
        cp.run_zig(['cc','-target','thumb-freestanding-eabi','-mcpu=cortex_r5',
            '-O2','-DA9CLUT_PHOTO_TASKS','-ffreestanding','-fno-builtin','-fno-stack-protector',
            '-ffunction-sections','-fdata-sections','-I'+str(cp.COMMON),'-c',str(src),'-o',str(obj)])
        objects.append(str(obj))
    elf=tmp/'tasks.elf'
    cp.run_zig(['cc','-target','arm-freestanding-eabi','-mcpu=cortex_r5','-nostdlib',
        '-Wl,--gc-sections','-Wl,-T,'+str(layout),*objects,'-o',str(elf)])
    secs,syms=cp.inspect_elf(elf)
    pos,n,data=secs['.text']
    assert pos==addr and 0<n==len(data)<65536
    p.mu.mem_map(addr,(n+4095)&~4095)
    p.mu.mem_write(addr,data)
    p.syms.update({s:syms[s] for s in entries})

def attach_ap_job(host,tmp,delivery=False):
    name='a9photo_ap_project_job'
    addr=host.bias+0x09600000
    layout=tmp/'apjob.ld'
    exports=['a9photo_'+s for s in ('lane_init','lane_retire','lane_reopen','tx_stage','tx_piece','tx_receipt','tx_finish_fallback')] if delivery else []
    layout.write_text(f'ENTRY({name})\nEXTERN({name} '+ ' '.join(exports)+')\na9clut_apply_still_send = '+
        f'{host.bias+host.syms["a9clut_apply_still_send"]:#x};\n'+
        f'SECTIONS {{ .text {addr:#x} : {{ KEEP(*(.text*)) *(.rodata*) }} }}',encoding='ascii')
    elf=tmp/'apjob.elf'
    objects=[]
    for src in (ap.AP_DIR/'photo_settings_job.c',*((cp.COMMON/'photo_delivery.c',) if delivery else ())):
        obj=tmp/('ap_'+src.stem+'.o')
        cp.run_zig(['cc','-target','aarch64-freestanding-none','-O2','-ffreestanding',
            '-ffunction-sections','-fno-builtin','-fno-stack-protector','-Wall','-Werror',
            '-I'+str(cp.COMMON),'-c',str(src),'-o',str(obj)])
        objects.append(str(obj))
    cp.run_zig(['cc','-target','aarch64-freestanding-none','-nostdlib','-Wl,-T,'+str(layout),
                *objects,'-o',str(elf)])
    with elf.open('rb') as src:
        ef=ELFFile(src)
        code=ef.get_section_by_name('.text')
        assert code['sh_addr']==addr and 0<code.data_size<=16384,(hex(code['sh_addr']),code.data_size)
        host.mu.mem_map(addr,(code.data_size+4095)&~4095)
        host.mu.mem_write(addr,code.data())
        entry=ef.get_section_by_name('.symtab').get_symbol_by_name(name)[0]['st_value']
        assert addr<=entry<addr+code.data_size
        for sym in exports:
            value=ef.get_section_by_name('.symtab').get_symbol_by_name(sym)[0]['st_value']
            assert addr<=value<addr+code.data_size
            host.syms[sym]=value-host.bias
    return entry,host.scratch+0x16000,2728


def interrupt_sample(trace, a, b, *, legacy=False):
    """Switch a real source after part of its 72-byte identity was loaded."""
    peer,mu=trace.peer,trace.peer.mu
    raw_a=trace.resolve(a)[1]
    raw_b=trace.resolve(b)[1]
    assert trace.deliver(a)
    source,out=trace.source,trace.source+0x180
    mu.mem_write(out,b'\xa5'*72)
    ready=[]
    def read(*args):
        ready.append(True)
    def pause(vm,*args):
        if ready: vm.emu_stop()
    read_hook=mu.hook_add(uc.UC_HOOK_MEM_READ,read,begin=source+16+32,end=source+16+35)
    step_hook=mu.hook_add(uc.UC_HOOK_CODE,pause)
    sp=peer.STACK_TOP-0x800
    for reg,value in ((arm.UC_ARM_REG_SP,sp),(arm.UC_ARM_REG_R0,source),
                      (arm.UC_ARM_REG_R1,out),(arm.UC_ARM_REG_LR,peer.RET_SENTINEL|1)):
        mu.reg_write(reg,value)
    try:
        mu.emu_start(peer.syms['a9photo_source_sample']|1,peer.RET_SENTINEL,count=8000)
        assert ready and mu.reg_read(arm.UC_ARM_REG_PC)!=peer.RET_SENTINEL
    finally:
        mu.hook_del(read_hook)
        mu.hook_del(step_hook)
    ctx=mu.context_save()
    # Separate stack for the writer (including resolve and command handling).
    peer.STACK_TOP-=0x4000
    try:
        assert trace.deliver(b)
        fresh,identity=trace.sample(source)
        assert fresh and identity==raw_b
    finally:
        peer.STACK_TOP+=0x4000
        mu.context_restore(ctx)
    mu.emu_start(mu.reg_read(arm.UC_ARM_REG_PC)|1,peer.RET_SENTINEL,count=8000)
    assert mu.reg_read(arm.UC_ARM_REG_PC)==peer.RET_SENTINEL and mu.reg_read(arm.UC_ARM_REG_SP)==sp
    serial=mu.reg_read(arm.UC_ARM_REG_R0)
    actual=bytes(mu.mem_read(out,72))
    if legacy:
        assert serial==fresh and actual not in (raw_a,raw_b), (serial,fresh,actual.hex())
        print('Old reader accepted mixed ACROS/Velvia identity with the new serial.')
    else:
        assert not serial and actual==b'\xa5'*72 and trace.sample(source)==(fresh,raw_b)
        print('Interrupted read rejected without output; next read returned all of Velvia.')


def run(folder,tmp,delivery=False,sample_only=None):
    c,a=component_modules(folder)
    with (folder/'lib/appFw.so').open('rb') as f:
        f.seek(SEND); gate=f.read(4)
        f.seek(0x31c9590); entry=f.read(4)
    raws=[(ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes() for name in FILES]
    assert [hashlib.sha256(raw).hexdigest() for raw in raws]==list(FILES.values())
    h=APWithCP(*a,0x10000000,dict(zip(('a.json','b.json'),raws,strict=True)))
    p=h.peer=cp.CpUnicornHarness(*c,synthetic_gamma=False)
    attach_tasks(p,tmp,delivery)
    p.call(p.syms['a9clut_cp_boot_init'])
    assert h.request(ap.REQ_SCAN)==0
    for i in range(2): assert h.request(ap.REQ_IMPORT,i,i)==0
    sender=OrdinarySend(h,gate,entry)
    wrapper=attach_ap_job(h,tmp,delivery)
    model=TaskHandoff()
    trace=SourceFlow(model,sender.native,p)
    base=0x12345000
    pool=CapturePoolReplay(p,p.SCRATCH+0x10000,base)
    pool.activate(base,6)
    def choose(i):
        assert (h.request(ap.REQ_PREVIEW,i) if i is not None else h.request(ap.REQ_OFF))==0
    def send(**kw):
        native=(-3,1,-2,2,-1,6,2,4) if delivery else DEFAULTS
        pkt=sender.run(DEFAULTS,sequence=SEQ,native_values=native,receive=False,job_projector=wrapper,**kw)
        assert sender.job[80:-8]==pkt
        assert zlib.crc32(sender.job[:-4])==struct.unpack_from('<I',sender.job,2724)[0]
        return sender.job
    choose(0)
    other_style=send(selector=0x12,base=11,apply=False)
    assert other_style[80+0x1c8]==0x14 and trace.resolve(other_style)==(0,None)
    a=send(during=lambda:choose(1))
    b=send(during=lambda:choose(None))
    assert a[80:-8]==b[80:-8] and a[:80]!=b[:80]
    if sample_only:
        interrupt_sample(trace,a,b,legacy=sample_only=='old')
        return
    # A and B are both inactive now. Native-only and invalid inputs must
    # not be confused with either prior successful lookup.
    off=send(apply=False)
    if delivery:
        from audit_photo_delivery import check
        check(h,p,trace,a,b,off,sender.native_batch)
        return
    assert trace.resolve(off)==(0,None) and off[80:-8]==a[80:-8]
    for pos in (24,80+0x69,2727):
        bad=bytearray(a); bad[pos]^=1
        assert trace.resolve(bytes(bad))==(0xffffffff,None),pos
    for pos in (0,4,8,16,20,24,28,32,48,80+0x1c8):
        bad=bytearray(a); bad[pos]^=0x80
        struct.pack_into('<I',bad,2724,zlib.crc32(bad[:-4]))
        assert trace.resolve(bytes(bad))==(0xffffffff,None),pos
    assert trace.resolve(a[:-1])==(0xffffffff,None)
    assert trace.deliver(a); model.publish(23)
    first=trace.capture(pool)
    assert trace.deliver(b)
    inherited=trace.capture(pool)  # B has arrived; no complete publication yet.
    model.mode_copy(0,0)           # same native capture ID, same native bytes
    second=trace.capture(pool)
    assert all(t for _,t in (first,inherited,second))
    assert trace.capture(pool,inside=lambda:model.mode_copy(0,0))[1]==0
    assert trace.capture(pool,refresh=1)[1]==0  # partial rewrite, even of identical bytes
    assert trace.capture(pool)[1]==0           # next task cannot inherit stale source
    out=pool.book+0x1100
    assert trace.deliver(off)
    for (task,ticket),expected,raw in ((second,b,raws[1]),(inherited,a,raws[0]),(first,a,raws[0])):
        assert pool.call('read_selection',ticket,task,out)
        assert bytes(pool.mu.mem_read(out,72))==trace.resolve(expected)[1]
        curves=json.loads(raw)['parameters']['photo']['gamma']['records']
        assert pool.call('pqd_sources',ticket,task+0x20,out)
        pointers=struct.unpack('<7I',pool.mu.mem_read(out,28))
        for ptr,curve in zip(pointers,curves,strict=True):
            assert bytes(pool.mu.mem_read(ptr,576))==bytes(curve)+struct.pack('<I',2)
        pool.release_native(task,registered=True)
    # Replace current settings *during* the native word copy. Both jobs
    # have identical native bytes, even when the recipe goes A -> B -> A.
    for replacements in ((b,), (b,a)):
        assert trace.deliver(a)
        seen=[]
        def midway(*args):
            if not seen:
                seen.append(True)
                for job in replacements: assert trace.deliver(job)
        hook=model.vm.hook_add(uc.UC_HOOK_MEM_WRITE,midway,begin=PAYLOAD+0x400,end=PAYLOAD+0x403)
        try: model.mode_copy(0,0)
        finally: model.vm.hook_del(hook)
        assert seen and trace.snapshot is None, 'source changed while copying identical native bytes'
        task,ticket=trace.capture(pool)
        assert not ticket
        pool.release_native(task,registered=False)
        model.mode_copy(0,0)
        assert trace.snapshot==trace.resolve(replacements[-1])[1]
    # Independent writer of the destination: repeating one already copied
    # word is invisible to byte comparison and to the set of written bytes.
    assert trace.deliver(a)
    touched=[]
    def overwrite(mu,*_):
        if touched: return
        touched.append(True)
        addr=PAYLOAD+0x10
        same=bytes(mu.mem_read(addr,4))
        mu.mem_write(addr,same)  # fixture write: Unicorn emits no native store hook
        trace.write(mu,None,addr,4,int.from_bytes(same,'little'),None)
    hook=model.vm.hook_add(uc.UC_HOOK_MEM_WRITE,overwrite,begin=PAYLOAD+0x400,end=PAYLOAD+0x403)
    try: model.mode_copy(0,0)
    finally: model.vm.hook_del(hook)
    assert touched and trace.snapshot is None, 'independent destination write attributed to copy'
    task,ticket=trace.capture(pool)
    assert not ticket
    pool.release_native(task,registered=False)
    model.mode_copy(0,0)
    task,ticket=trace.capture(pool)
    assert ticket and pool.call('read_selection',ticket,task,out)
    assert bytes(pool.mu.mem_read(out,72))==trace.resolve(a)[1]
    pool.release_native(task,registered=True)
    print('AP-authored jobs: identical native batches, distinct ACROS/Velvia, Off and other native style; '
          'CP rejected corrupt and inconsistent records. Reverse B/A/A identity and seven photo curves matched.')


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]),Path(tmp),delivery='--delivery' in sys.argv[2:],
            sample_only='old' if '--old-sample' in sys.argv else 'new' if '--sample' in sys.argv else None)
