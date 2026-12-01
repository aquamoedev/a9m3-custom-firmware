"""Run the stock heap constructor/allocator/free with the linked research book.
One core, private 64 KiB arena, no kernel tasks or device memory. Heap publication
is performed by the fixture after construction, not a proven camera hook point.
"""
import hashlib
from pathlib import Path
import struct
import tempfile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm_const as a
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from test_a9clut_cp_unicorn import build_cp_elf,inspect_elf,CpUnicornHarness
from audit_factory_heap_wrapper import HEAP,LOCK

ARENA,SIZE=0x08100000,0x10000
RANGES=((0x66d00c,0x66f678),(0x669fdc,0x669fec),(0x66a46c,0x66a650),(0x6757b4,0x6758ec),(0x673798,0x6737a2))


def run(tmp):
    p=CpUnicornHarness(*inspect_elf(build_cp_elf(tmp,inline_research=True,photo_tasks=True)),synthetic_gamma=True)
    raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==CP_SHA
    assert hashlib.sha256(raw[0x66d00c-VA_BASE:0x66f678-VA_BASE]).hexdigest()=='74c417004463d25edd2422a961759e38713b052b1f071e88c1ea25c0514d0155'
    for lo,hi in RANGES:p.mu.mem_write(lo,raw[lo-VA_BASE:hi-VA_BASE])
    del p.stubs[0x66f5a0];del p.stubs[0x66f640]
    for addr in (HEAP&~4095,LOCK&~4095):p.mu.mem_map(addr,4096)
    p.mu.mem_map(ARENA-4096,SIZE+8192)
    p.mu.mem_write(ARENA-16,b'\xa5'*(SIZE+32))
    events=[]
    def guard(m,pc,n,_):
        if pc==p.RET_SENTINEL:return
        if 0x110000<=pc<0x128000:return # own research code
        assert any(lo<=pc and pc+n<=hi for lo,hi in RANGES),('unexpected native path',hex(pc))
        if pc in (0x66f5a0,0x66f640):events.append((pc,m.reg_read(a.UC_ARM_REG_R0)))
    p.mu.hook_add(UC_HOOK_CODE,guard)
    def call(pc,*args):return p.call(pc,*args,thumb=not (0x660000<=pc<0x680000))
    def named(name):return call(p.syms['a9photo_book_'+name])
    # Before native initialization, no heap pointer and no allocation.
    p.call(p.syms['a9clut_cp_boot_init'])
    assert named('prepare')==0
    heap=call(0x66d00c,ARENA,SIZE,1)
    assert ARENA<=heap<ARENA+SIZE
    p.mu.mem_write(HEAP,struct.pack('<I',heap));assert call(0x66a46c,LOCK)==0
    # Occupy the arena before the book's first real allocation. A failed
    # prepare must not permanently close it, clear anyone else's payload,
    # or leave the allocator locked.
    pressure=[]
    for i in range(32):
        q=call(0x66f5a0,3928)
        if not q:break
        p.mu.mem_write(q,bytes([0x40+i])*3928);pressure.append(q)
    else:raise AssertionError('pressure did not exhaust arena')
    assert len(pressure)==16
    events.clear();assert named('prepare')==0 and events==[(0x66f5a0,3928)]
    assert named('close')==0 and struct.unpack('<II',p.mu.mem_read(LOCK,8))==(255,0)
    for i,q in enumerate(pressure):assert bytes(p.mu.mem_read(q,3928))==bytes([0x40+i])*3928
    for q in reversed(pressure):call(0x66f640,q)
    events.clear();book=named('prepare')
    assert book%8==0 and ARENA<=book<ARENA+SIZE-3928
    assert bytes(p.mu.mem_read(book,3928))==bytes(3928) and named('prepare')==book
    assert events==[(0x66f5a0,3928)]
    # Allocate other chunks through the exact stock wrapper; fill and verify
    # all of them after exhausting available arena space.
    allocations=[]
    for i in range(32):
        q=call(0x66f5a0,3928)
        if not q:break
        assert ARENA<=q<=ARENA+SIZE-3928 and q%8==0
        assert all(abs(q-other)>=3928 for other in [book,*allocations])
        p.mu.mem_write(q,bytes([i+1])*3928);allocations.append(q)
    else:raise AssertionError('arena did not exhaust')
    assert allocations and call(0x66f5a0,3928)==0
    assert struct.unpack('<I',p.mu.mem_read(0x1c3cc54,4))==(12,) # actual out-of-space errno write
    assert bytes(p.mu.mem_read(book,3928))==bytes(3928)
    for i,q in enumerate(allocations):assert bytes(p.mu.mem_read(q,3928))==bytes([i+1])*3928
    # No release while any occupation exists, even the final cell.
    p.mu.mem_write(book+8+489*4,struct.pack('<I',0x1c0));before=list(events)
    assert named('close')==0 and events==before
    p.mu.mem_write(book+8+489*4,bytes(4));assert named('close')==1
    assert events[-1]==(0x66f640,book)
    before=list(events);assert named('close')==named('prepare')==0 and events==before
    # The allocator (not the lifecycle manager) may reuse the freed block.
    recycled=call(0x66f5a0,3928);assert recycled==book
    # The same address now belongs to another object, not an inaccessible page.
    # Detect reads as well as writes so plausible new contents cannot conceal
    # use-after-free or a late decrement against the new object's fields.
    foreign=bytes((i*37+9)&255 for i in range(3928));p.mu.mem_write(recycled,foreign)
    touches=[]
    hook=p.mu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,
        lambda m,t,addr,n,value,u:touches.append((t,addr,n)),begin=recycled,end=recycled+3927)
    before=list(events)
    from photo_book_stale_callbacks import check
    try:check(p,book)
    finally:p.mu.hook_del(hook)
    assert not touches and events==before and bytes(p.mu.mem_read(recycled,3928))==foreign
    call(0x66f640,recycled)
    for q in reversed(allocations):call(0x66f640,q)
    large=call(0x66f5a0,48000);assert large and ARENA<=large<=ARENA+SIZE-48000
    call(0x66f640,large)
    assert bytes(p.mu.mem_read(ARENA-16,16))==bytes(p.mu.mem_read(ARENA+SIZE,16))==b'\xa5'*16
    assert struct.unpack('<II',p.mu.mem_read(LOCK,8))==(255,0)
    print('PASS initial arena exhaustion: prepare returned NULL without altering 16 foreign allocations; retry succeeded after release. Reused book address: 16 stale callbacks performed zero reads/writes or allocator calls.')
    print(f'PASS stock 64 KiB heap: zeroed book at {book:#x}, {len(allocations)} further 3928-byte chunks, real exhaustion, exact reuse, coalesced 48000-byte allocation, guards and unlocked state preserved.')

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:run(Path(d))
