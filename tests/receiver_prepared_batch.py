"""One original receiver iteration in the same VM as the research directory.
Stop at dispatcher entry to invoke preparation on another stack, then resume
factory dispatch with a private pointer or return without dispatch on rejection.
No installed interception. 196 source-specific pre-callbacks and 187 non-color
handler bodies are skipped; OSAL and sync are stubs. Private-copy lifetime after
those omitted consumers is NOT established.
"""
from contextlib import contextmanager
import hashlib
import struct
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as a
from factory_still_batch_receive import CODE,COLORS,BY_COMMAND,HANDOFF,SETTINGS,COUNT,COMMAND_TABLE,OUTER_FLAGS
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from audit_factory_cp_batch_lifetime import START,RX,DISPATCH,RELEASE,Q,SRC

RAM=0x07600000
MESSAGE,RECEIPT,STACK=RAM+0x1000,RAM+0x3000,RAM+0xf000
R0,R1,PC,LR,SP=(getattr(a,'UC_ARM_REG_'+r) for r in ('R0','R1','PC','LR','SP'))
SPANS=(*CODE,(0x38e3b8,0x38e3cc),(START,0x504e58),(0xc86a48,0xc86a4e),
       (0xa1e4de,0xa1e4ec),(0x95b876,0x95b878))
STUBS=(RX,RELEASE,0x659a2c,0x638c70,0x638814,0xbba6cc)

@contextmanager
def environment(p):
    m=p.mu;state=m.context_save();saved=[];added=set();replaced={}
    image=STOCK.read_bytes();assert hashlib.sha256(image).hexdigest()==CP_SHA
    def map_range(lo,hi):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if not any(x<=page<=y for x,y,_ in m.mem_regions()):m.mem_map(page,4096);added.add(page)
    try:
        for lo,hi in (*SPANS,(COMMAND_TABLE,COMMAND_TABLE+0x166*20),(OUTER_FLAGS,OUTER_FLAGS+8)):
            map_range(lo,hi);saved.append((lo,bytes(m.mem_read(lo,hi-lo))))
            m.mem_write(lo,image[lo-VA_BASE:hi-VA_BASE]);m.ctl_remove_cache(lo,hi)
        for page,size in ((0x190a000,4096),(0x1b03000,4096),(0x16b7000,8192),(0x1bc8000,4096),(RAM,65536)):
            map_range(page,page+size)
        for pc in STUBS:map_range(pc,pc+4)
        for pc in list(p.stubs):
            if pc in STUBS or any(lo<=pc<hi for lo,hi in SPANS):replaced[pc]=p.stubs.pop(pc)
        yield
    finally:
        p.stubs.update(replaced)
        for lo,data in saved:m.mem_write(lo,data);m.ctl_remove_cache(lo,lo+len(data))
        m.context_restore(state)
        for page in sorted(added):m.mem_unmap(page,4096)


def check(p,wire,expected,*,source=SRC,length=None):
    length=len(wire) if length is None else length
    with environment(p):
        m=p.mu;m.mem_write(MESSAGE-12,struct.pack('<II',source,length));m.mem_write(MESSAGE,bytes(wire))
        m.mem_write(RECEIPT,b'\xa5'*2720);m.mem_write(SETTINGS,bytes(0xef4))
        m.mem_write(0x1b03048,bytes(0x100));m.mem_write(0x1bc83b0,bytes(1))
        events=[];handlers=[];writes=[];input_writes=[];phase=['before'];selected=[];pre_callbacks=[]
        def trace(vm,pc,n,_):
            r=vm.reg_read;put=vm.reg_write
            if pc==RX:
                assert r(R0)==Q and r(a.UC_ARM_REG_R2)==0xffffffff
                if events:events.append('next');vm.emu_stop();return
                vm.mem_write(r(R1),struct.pack('<I',MESSAGE));events.append('receive')
            elif pc==DISPATCH:
                if phase[0]=='before':
                    assert (r(R0),r(R1))==(MESSAGE,source);events.append('handoff');vm.emu_stop()
                return
            elif pc==0x38e272:
                assert RECEIPT+80<=r(R0)<RECEIPT+2720
                pre_callbacks.append((r(a.UC_ARM_REG_R2),r(R0)))
                put(PC,0x38e275);return # skip this uncharacterized pre-callback only
            elif pc==HANDOFF:
                ptr=r(R0);handler=r(R1)&~1;handlers.append(handler)
                assert RECEIPT+80<=ptr<RECEIPT+2720
                if handler in {row[3] for row in COLORS}:return
                put(R0,1);put(PC,r(LR));return
            elif pc==RELEASE:
                assert (r(R0),r(R1))==(Q,MESSAGE);events.append('release')
            elif pc in (0x95b876,0x38e10c,0x95a11a):
                assert r(R0)==RECEIPT+80;selected.append(pc);return
            elif pc in STUBS:pass
            elif any(lo<=pc and pc+n<=hi for lo,hi in SPANS):return
            else:raise AssertionError(('unexamined native instruction',hex(pc)))
            put(R0,0);put(PC,r(LR))
        hook=m.hook_add(UC_HOOK_CODE,trace)
        wh=m.hook_add(UC_HOOK_MEM_WRITE,lambda vm,t,addr,n,v,u:writes.append((vm.reg_read(PC),addr,n)),begin=SETTINGS,end=SETTINGS+0xef3)
        ih=m.hook_add(UC_HOOK_MEM_WRITE,lambda vm,t,addr,n,v,u:input_writes.append(addr),begin=MESSAGE-12,end=MESSAGE+len(wire)-1)
        try:
            m.reg_write(SP,STACK);m.emu_start(START|1,0,count=1000)
            assert m.reg_read(PC)==DISPATCH
            original_context=m.context_save();sp=m.reg_read(SP)
            # Paused outside the callback: no recursively nested emu_start.
            m.hook_del(hook);hook=None
            measured=p.call(p.syms['a9clut_cp_msg_size'],MESSAGE)&0xffffffff
            rc=p.call(p.syms['a9photo_receive_prepare'],MESSAGE,measured,source,RECEIPT)&0xffffffff
            status=struct.unpack('<I',m.mem_read(RECEIPT,4))[0]
            assert status==(2 if expected is not None and rc==1 else 1 if expected is not None and rc==0 else 0)
            m.context_restore(original_context);phase[0]='after'
            if expected is None:
                assert rc==0xffffffff;m.reg_write(R0,1);m.reg_write(PC,m.reg_read(LR))
            else:
                assert rc in (0,1) and bytes(m.mem_read(RECEIPT+80,2640))==expected
                m.reg_write(R0,RECEIPT+80)
            hook=m.hook_add(UC_HOOK_CODE,trace)
            try:m.emu_start(m.reg_read(PC)|1,0,count=400000)
            except Exception as exc:raise AssertionError((hex(m.reg_read(PC)),events,selected,handlers[-3:])) from exc
            assert events==['receive','handoff','release','next'] and m.reg_read(SP)==sp,(events,hex(m.reg_read(SP)),hex(sp),hex(m.reg_read(PC)),len(handlers))
            assert not input_writes and bytes(m.mem_read(MESSAGE,len(wire)))==wire
            if expected is None:assert not handlers and not selected and not writes and not pre_callbacks
            else:
                assert len(handlers)==len(pre_callbacks)==196 and selected==[0x95b876,0x38e10c,0x95a11a]
                assert len(writes)==10 and struct.unpack('<I',m.mem_read(SETTINGS+COUNT,4))==(1,)
                for _,_,off,_,_,dest,width in COLORS:
                    assert bytes(m.mem_read(SETTINGS+dest,width))==bytes([expected[off+8]])+bytes(width-1)
                assert m.mem_read(0x1bc83b0,1)==b'\1'
        finally:
            if hook is not None:m.hook_del(hook)
            m.hook_del(wh);m.hook_del(ih)
    print('PASS receiver -> private preparation ->', 'rejected' if expected is None else '196 dispatches/9 native color writes', '-> release original once')
