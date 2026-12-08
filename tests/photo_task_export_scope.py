"""Run the selected CP export slices inside the existing capture-owner VM.
Image -> task is never written by this adapter. Encoder success and its main/
SCN handles and lengths are explicitly synthetic; no encoded pixel buffer.
"""
from contextlib import contextmanager
import hashlib
from unicorn import UC_HOOK_CODE
from factory_main_jpeg_export import Export,STOCK,STACK
from factory_still_job_buffers import CP_SHA,VA_BASE

@contextmanager
def selected_export(pool):
    # Borrow only known instruction ranges; restore bytes, mappings, CPU state
    # and hooks on exit. Other RAM (the task and its descriptor) stays in place.
    raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
    m=pool.mu;regs=m.context_save();e=Export.__new__(Export);e.vm=m
    e.pages={p for lo,hi,_ in m.mem_regions() for p in range(lo,hi+1,4096)}
    initial=e.pages.copy();saved=[];hook=None
    try:
        for lo,hi,_ in e.ranges:
            e.map(lo,hi-lo);saved.append((lo,bytes(m.mem_read(lo,hi-lo))))
            m.mem_write(lo,raw[lo-VA_BASE:hi-VA_BASE])
        e.map(STACK-4096,8192);e.map(0x1b03048,0x80)
        hook=m.hook_add(UC_HOOK_CODE,e.check_pc)
        yield e
    finally:
        if hook is not None:m.hook_del(hook)
        for lo,buf in saved:m.mem_write(lo,buf)
        m.context_restore(regs)
        for page in sorted(e.pages-initial):m.mem_unmap(page,4096)

class MainExports:
    def __init__(self,pool,owners):
        self.pool=pool;self.expected={};self.images={};self.queue=0x07500000
        with selected_export(pool) as e:
            for i,(task,ticket) in enumerate(owners,1):
                image=pool.acquired_images[(task,ticket)];assert e.words(image,1)==(task,)
                # Don't change exposure/sequence fields to make them unique.
                before=tuple(pool.word(task+off) for off in (0x220,0x5cf4,0x5d0c))
                main,scn,length=0x92000000+i,0x85000000+i,0x40227*i
                e.put(task+0x5c10,main,scn);assert pool.word(task+0x5d18)!=5
                e.encode_result(image,length)
                assert e.words(task+0x5d64+0xcc,3)==(main,0,length)
                self.expected[task]=(*before,main,length);self.images[task]=image
        assert len(set(self.images.values()))==len(owners)
        assert len({row[2] for row in self.expected.values()})==1

    def check(self,task,ticket):
        image=self.images[task];assert self.pool.acquired_images[(task,ticket)]==image
        with selected_export(self.pool) as e:
            e.map(self.queue,0x500);e.vm.mem_write(self.queue,b'\xee'*0x500)
            assert e.export(image,self.queue)==self.expected[task]
