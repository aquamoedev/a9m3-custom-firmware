"""Offline upper bound with an atomic (batch, actual AP projection) handoff.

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
import unicorn as uc
from unicorn import arm_const as arm

from factory_capture_publication import BEFORE_COPY, AFTER_COPY, PAYLOAD, PAYLOAD_BYTES, SOURCE
from factory_ordinary_creation import capture_comparison
from factory_still_task_handoff import TaskHandoff
from factory_still_refresh_origin import COLOR
from still_send_scope import OrdinarySend, SEND
from test_evf_selected_gamma import component_modules
from test_photo_task_binding import CapturePoolReplay, SnapshotLook, CP_CAPTURE_ST, ROOT, FILES
from test_still_identity import DEFAULTS, SEQ, APWithCP, ap, cp


class SourceFlow:
    def __init__(self, native, receiver):
        self.native, self.receiver = native, receiver
        self.current = self.snapshot = self.copying = None
        self.writes = set()
        self.epoch = 0
        mu = native.vm
        for addr, fn in ((BEFORE_COPY,self.begin),(AFTER_COPY,self.end)):
            mu.hook_add(uc.UC_HOOK_CODE,fn,begin=addr,end=addr)
        mu.hook_add(uc.UC_HOOK_MEM_WRITE,self.write,begin=PAYLOAD,end=PAYLOAD+PAYLOAD_BYTES-1)

    def deliver(self, item):
        # This object replaces the missing transport, not the capture-to-send
        # mapping. Its two members must come from the same AP invocation.
        packet, applied = item
        rx = self.receiver.receive(packet)
        fields = {(SOURCE+offset,width) for _,offset,width in COLOR}
        assert {(w.address,len(w.stored)) for w in rx.writes} == fields
        self.native.stage(rx.settings_payload)
        self.current = applied

    def begin(self, mu, *args):
        vals = tuple(mu.reg_read(reg) for reg in (arm.UC_ARM_REG_R0,arm.UC_ARM_REG_R1,arm.UC_ARM_REG_R2))
        assert vals == (PAYLOAD,SOURCE,PAYLOAD_BYTES)
        self.snapshot = None
        self.copying = (self.current,)
        self.writes.clear()

    def write(self, mu, access, address, size, value, data):
        self.epoch += 1
        self.snapshot = None
        if self.copying is not None:
            self.writes.update(range(address-PAYLOAD,address-PAYLOAD+size))

    def end(self, mu, *args):
        assert self.copying is not None and self.writes == set(range(PAYLOAD_BYTES))
        self.snapshot, = self.copying
        self.copying = None

    def capture(self,pool,*,refresh=0,inside=None):
        task = pool.take_native()
        frame = []
        def handoff(native):
            mu = native.vm
            sp,dst,src = (mu.reg_read(r) for r in (arm.UC_ARM_REG_SP,arm.UC_ARM_REG_R0,arm.UC_ARM_REG_R1))
            assert src==PAYLOAD and dst==task+0x20
            snap=native.capture()
            frame.append((sp+0x88,self.epoch))
            alloc,site = capture_comparison(sp+0x88,task,pool.word(task+0x5d0c),snap.capture_id)
            raw=self.snapshot
            look=None
            if raw is not None and snap.state==1:
                gen,_,direct,bank,strength,digest,slot,rev,uid=struct.unpack('<Q4I32sII16s',raw)
                assert direct==1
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
        if frame[0][1]!=self.epoch:
            outer=frame[0][0]
            assert not pool.creation_event('snapshot_invalidated',outer+8,task)
            assert pool.creation_event('snapshot_invalidated',outer,task)
        pool.mu.mem_write(task+0x20,self.native._read(task+0x20,0x200))
        ticket=pool.acquired(task,pool.image(task),frame=frame[0][0])
        if ticket: assert pool.call('bind_st',ticket,task)
        return task,ticket


def attach_tasks(p,tmp):
    entries=['a9photo_'+s for s in ('ordinary_creation_begin','ordinary_source_observed',
        'ordinary_snapshot_observed','ordinary_image_acquired','bind_st','read_selection','before_final_return',
        'pqd_sources','ordinary_snapshot_invalidated')]
    layout=tmp/'tasks.ld'
    addr=0x04300000
    layout.write_text('EXTERN('+' '.join(entries)+')\n'+
        '\n'.join(f'{s} = {p.syms[s]:#x};' for s in ('g_a9clut_cp','a9clut_cp_bank_endpoint'))+
        f'\nSECTIONS {{ .text {addr:#x} : {{ *(.text*) *(.rodata*) }} '+
        '/DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }',encoding='ascii')
    objects=[]
    for src in (cp.CP_DIR/'photo_task.c',cp.COMMON/'cache_core.c'):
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


def run(folder,tmp):
    c,a=component_modules(folder)
    with (folder/'lib/appFw.so').open('rb') as f:
        f.seek(SEND); gate=f.read(4)
        f.seek(0x31c9590); entry=f.read(4)
    raws=[(ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes() for name in FILES]
    assert [hashlib.sha256(raw).hexdigest() for raw in raws]==list(FILES.values())
    h=APWithCP(*a,0x10000000,dict(zip(('a.json','b.json'),raws,strict=True)))
    p=h.peer=cp.CpUnicornHarness(*c,synthetic_gamma=False)
    attach_tasks(p,tmp)
    p.call(p.syms['a9clut_cp_boot_init'])
    assert h.request(ap.REQ_SCAN)==0
    for i in range(2): assert h.request(ap.REQ_IMPORT,i,i)==0
    sender=OrdinarySend(h,gate,entry)
    model=TaskHandoff()
    trace=SourceFlow(model,sender.native)
    base=0x12345000
    pool=CapturePoolReplay(p,p.SCRATCH+0x10000,base)
    pool.activate(base,6)
    def choose(i):
        assert (h.request(ap.REQ_PREVIEW,i) if i is not None else h.request(ap.REQ_OFF))==0
    def send(**kw):
        pkt=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,receive=False,capture_applied=True,**kw)
        return pkt,sender.applied
    choose(0)
    a=send(during=lambda:choose(1))
    b=send(during=lambda:choose(None))
    assert a[0]==b[0] and a[1] and b[1] and a[1]!=b[1]
    trace.deliver(a); model.publish(23)
    first=trace.capture(pool)
    trace.deliver(b)
    inherited=trace.capture(pool)  # B has arrived; no complete publication yet.
    model.mode_copy(0,0)           # same native capture ID, same native bytes
    second=trace.capture(pool)
    assert all(t for _,t in (first,inherited,second))
    assert trace.capture(pool,inside=lambda:model.mode_copy(0,0))[1]==0
    assert trace.capture(pool,refresh=1)[1]==0  # partial rewrite, even of identical bytes
    assert trace.capture(pool)[1]==0           # next task cannot inherit stale source
    out=pool.book+0x1100
    for (task,ticket),(_,expected),raw in ((second,b,raws[1]),(inherited,a,raws[0]),(first,a,raws[0])):
        assert pool.call('read_selection',ticket,task,out)
        assert bytes(pool.mu.mem_read(out,72))==expected[:8]+expected[16:]
        curves=json.loads(raw)['parameters']['photo']['gamma']['records']
        assert pool.call('pqd_sources',ticket,task+0x20,out)
        pointers=struct.unpack('<7I',pool.mu.mem_read(out,28))
        for ptr,curve in zip(pointers,curves,strict=True):
            assert bytes(pool.mu.mem_read(ptr,576))==bytes(curve)+struct.pack('<I',2)
        pool.release_native(task,registered=True)
    print('Identical native batches and capture ID: reverse B/A/A identity and seven photo curves matched; overlapping full copy and partial rewrite vetoed.')


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]),Path(tmp))
