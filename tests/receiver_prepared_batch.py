"""One original receiver iteration in the same VM as the research directory.
Stop at dispatcher entry to invoke preparation on another stack, then resume
factory dispatch with a private pointer or return without dispatch on rejection.
No installed interception. All 196 pre-callbacks execute in original order;
190 main handlers execute; 6 explicit context/external-call exceptions remain
skipped. Diagnostic logger,
OSAL and sync are stubs. Private-copy lifetime after
those omitted consumers is NOT established.
"""
from contextlib import contextmanager
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import hashlib
import struct
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
from factory_color_pre_callbacks import ROWS,GETTER
from audit_batch_pre_callbacks import inventory
from receiver_archived_parameters import bound as bound_parameters,CODE as PARAMETER_CODE,LOCK as PARAMETER_LOCK,UNLOCK as PARAMETER_UNLOCK
from factory_4103_virtual import OBJ,TABLE as VTABLE,FLAG,VIRTUAL,INIT,bind_factory_object,DIGESTS
from audit_4022_4023_context import SPANS as CONTEXT_SPANS,CONTEXT
OPTIONS=0x07609000
from unicorn import arm_const as a
from factory_still_batch_receive import CODE,COLORS,BY_COMMAND,HANDOFF,SETTINGS,COUNT,COMMAND_TABLE,OUTER_FLAGS
from factory_still_job_buffers import STOCK,CP_SHA,VA_BASE
from audit_factory_cp_batch_lifetime import START,RX,DISPATCH,RELEASE,Q,SRC

RAM=0x07600000
MESSAGE,RECEIPT,STACK=RAM+0x1000,RAM+0x3000,RAM+0xf000
R0,R1,PC,LR,SP=(getattr(a,'UC_ARM_REG_'+r) for r in ('R0','R1','PC','LR','SP'))
SPANS=(*CODE,(0x38e3b8,0x38e3cc),(START,0x504e58),(0xc86a48,0xc86a4e),
       (0xa1e4de,0xa1e4ec),(0x95b876,0x95b878))
SPANS+=tuple((lo,hi) for _,lo,hi,_ in ROWS)+((GETTER[0],GETTER[1]),)
PRE={command:lo for command,lo,_,_ in ROWS}
# Conservative union of exceptions from the independent two-input audit.
# Context/virtual-dependent handlers remain omitted here rather than seeded.
OMITTED={0x4008,0x4023,0x4097,0x40a2,0x4155,0x4178}
STUBS=(RX,RELEASE,0x659a2c,0x638c70,0x638814,0xbba6cc,0xbdf3e2)

@contextmanager
def environment(p,extra_spans=()):
    m=p.mu;state=m.context_save();saved=[];added=set();replaced={}
    image=STOCK.read_bytes();assert hashlib.sha256(image).hexdigest()==CP_SHA
    for lo,hi,digest in [*(r[1:] for r in ROWS),GETTER,CONTEXT_SPANS[0],CONTEXT_SPANS[2],*DIGESTS]:
        assert hashlib.sha256(image[lo-VA_BASE:hi-VA_BASE]).hexdigest()==digest
    def map_range(lo,hi):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if not any(x<=page<=y for x,y,_ in m.mem_regions()):m.mem_map(page,4096);added.add(page)
    try:
        for lo,hi in (*extra_spans,*SPANS,(COMMAND_TABLE,COMMAND_TABLE+0x166*20),(OUTER_FLAGS,OUTER_FLAGS+8)):
            map_range(lo,hi);saved.append((lo,bytes(m.mem_read(lo,hi-lo))))
            m.mem_write(lo,image[lo-VA_BASE:hi-VA_BASE]);m.ctl_remove_cache(lo,hi)
        for page,size in ((0x190a000,4096),(0x1b03000,4096),(0x16b7000,8192),(0x1bc8000,4096),(RAM,65536)):
            map_range(page,page+size)
        map_range(CONTEXT,CONTEXT+0x38)
        saved.append((CONTEXT+0x34,bytes(m.mem_read(CONTEXT+0x34,4))))
        m.mem_write(CONTEXT+0x34,struct.pack('<I',OPTIONS)) # explicit fixture, not runtime discovery
        for addr,size in ((OBJ,4),(FLAG,1)):
            map_range(addr,addr+size);saved.append((addr,bytes(m.mem_read(addr,size))))
        for pc in STUBS:map_range(pc,pc+4)
        for pc in list(p.stubs):
            if pc in STUBS or any(lo<=pc<hi for lo,hi in SPANS):replaced[pc]=p.stubs.pop(pc)
        yield
    finally:
        p.stubs.update(replaced)
        for lo,data in reversed(saved):m.mem_write(lo,data);m.ctl_remove_cache(lo,lo+len(data))
        m.context_restore(state)
        for page in sorted(added):m.mem_unmap(page,4096)


def check(p,wire,expected,*,source=SRC,length=None,color_trace=False,direct=False,stack_fill=0,virtual_flag=0):
    length=len(wire) if length is None else length
    if direct:assert expected is not None and bytes(wire)==bytes(expected) and source==SRC and length==2640
    body=MESSAGE if direct else RECEIPT+80
    raw,pre_rows=inventory()
    main={r.command:r.handler for r,_,_ in pre_rows}
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);decoded={}
    all_pre={r.command:pre&~1 for r,pre,_ in pre_rows}
    # Windows are admission bounds, not asserted function extents. Unknown
    # execution inside them is still constrained to the current callback.
    extra=tuple((pre,pre+0x800) for pre in sorted(set(all_pre.values())))
    extra+=tuple((v,v+0x400) for k,v in main.items() if k not in OMITTED)+((0x95aa54,0x95aaea),(0xbc8008,0xbc8012))
    extra+=(*VIRTUAL,*INIT,(VTABLE+0x16c,VTABLE+0x170))
    with environment(p,extra), bound_parameters(p):
        m=p.mu
        m.reg_write(SP,STACK);bind_factory_object(m)
        assert 0<=virtual_flag<=255;m.mem_write(FLAG,bytes([virtual_flag]))
        m=p.mu;m.mem_write(MESSAGE-12,struct.pack('<II',source,length));m.mem_write(MESSAGE,bytes(wire))
        m.mem_write(RECEIPT,b'\xa5'*2720);m.mem_write(SETTINGS,bytes(0xef4))
        assert 0<=stack_fill<=255
        m.mem_write(STACK-4096,bytes([stack_fill])*4096)
        m.mem_write(0x1b03048,bytes(0x100));m.mem_write(0x1bc83b0,bytes(1))
        table_rows={}
        for i in range(0x166):
            at=COMMAND_TABLE+20*i;command=struct.unpack('<I',m.mem_read(at,4))[0]
            if command in PRE:
                assert struct.unpack('<I',m.mem_read(at+16,4))[0]==PRE[command]|1
                table_rows[command]=at
                if color_trace:m.mem_write(at+12,struct.pack('<I',1)) # diagnostic comparison input
        events=[];handlers=[];writes=[];input_writes=[];phase=['before'];selected=[];pre_callbacks=[]
        executed=[];pre_reads=[];logs=[];active_pre=[None];pre_writes=[]
        active_main=[None];main_return=[0];main_executed=[];skipped=[];main_stores=[]
        parameter_events=[];parameter_ids=[];parameter_held=[False]
        def trace(vm,pc,n,_):
            r=vm.reg_read;put=vm.reg_write
            if pc in (PARAMETER_LOCK,PARAMETER_UNLOCK):
                assert active_main[0]==0x40ac and r(R0)==0x1234
                assert parameter_held[0]==(pc==PARAMETER_UNLOCK)
                parameter_held[0]=pc==PARAMETER_LOCK;parameter_events.append(pc)
                put(R0,0);put(PC,r(LR));return
            if pc==0xc83c08:
                assert active_main[0]==0x40ac;parameter_ids.append(r(R0))
            if active_main[0] is not None:
                if pc==main_return[0]:active_main[0]=None
                else:
                    command=active_main[0];entry=main[command]
                    assert entry<=pc<entry+0x400 or (command in (0x407e,0x407f,0x4080) and 0x95aa54<=pc<0x95aaea) or (command==0x4022 and 0xbc8008<=pc<0xbc8012) or (command==0x4103 and any(lo<=pc and pc+n<=hi for lo,hi in VIRTUAL)) or (command==0x40ac and any(lo<=pc and pc+n<=hi for lo,hi in PARAMETER_CODE)),('new handler path',hex(command),hex(pc))
                    if pc not in decoded:decoded[pc]=next(md.disasm(raw[pc-VA_BASE:pc-VA_BASE+n],pc))
                    ins=decoded[pc]
                    if ins.mnemonic in ('bl','blx'):
                        assert (command in (0x407e,0x407f,0x4080) and ins.op_str=='#0x95aa54') or (command==0x4022 and ins.op_str=='#0xbc8008') or (command==0x4103 and ins.op_str in ('#0x844fd4','#0x8916ce')) or (command==0x40ac and ins.op_str in ('#0x384dfc','#0x4f8b70','#0x566c70','#0xc83c08','#0xc83b4e','#0xc842e4','#0xc8437a','#0xc843ae','#0x6750c0','#0x64b8f8','#0x64bc40')),('new call',hex(command),hex(pc),ins.op_str)
                    return
            if pc==RX:
                assert r(R0)==Q and r(a.UC_ARM_REG_R2)==0xffffffff
                if events:events.append('next');vm.emu_stop();return
                vm.mem_write(r(R1),struct.pack('<I',MESSAGE));events.append('receive')
            elif pc==DISPATCH:
                if phase[0]=='before':
                    assert (r(R0),r(R1))==(MESSAGE,source);events.append('handoff');vm.emu_stop()
                return
            elif pc==0x38e272:
                assert body<=r(R0)<body+2640
                pre_callbacks.append((r(a.UC_ARM_REG_R2),r(R0)))
                command=r(a.UC_ARM_REG_R5)
                assert r(a.UC_ARM_REG_R2)==all_pre[command]|1
                assert r(R1)==int(color_trace and command in PRE)
                active_pre[0]=command;executed.append(command);return
            elif pc==0x38e274:
                active_pre[0]=None;return
            elif pc==HANDOFF:
                ptr=r(R0);handler=r(R1)&~1;handlers.append(handler)
                assert body<=ptr<body+2640
                command=executed[-1];assert handler==main[command]
                if command not in OMITTED:
                    active_main[0]=command;main_return[0]=r(LR)&~1;main_executed.append(command);return
                skipped.append(command);put(R0,1);put(PC,r(LR));return
            elif pc==RELEASE:
                assert (r(R0),r(R1))==(Q,MESSAGE);events.append('release')
            elif pc in (0x95b876,0x38e10c,0x95a11a):
                if pc==0x95b876 and active_pre[0] is not None:return # shared no-op callback
                assert r(R0)==body;selected.append(pc);return
            elif pc==0xbdf3e2:
                # Record diagnostic scalar arguments, never claim logger execution.
                logs.append((r(a.UC_ARM_REG_R2),r(a.UC_ARM_REG_R3)))
                assert logs[-1][0]==0
            elif pc in STUBS:pass
            elif active_pre[0] is not None and (all_pre[active_pre[0]]<=pc<all_pre[active_pre[0]]+0x800 or GETTER[0]<=pc<GETTER[1]):return
            elif any(lo<=pc and pc+n<=hi for lo,hi in SPANS):return
            else:raise AssertionError(('unexamined native instruction',hex(pc)))
            put(R0,0);put(PC,r(LR))
        def on_read(vm,t,addr,n,value,u):
            pc=vm.reg_read(PC)
            if active_pre[0] is not None:pre_reads.append((addr,n))
        def pre_write(vm,t,addr,n,value,u):
            if active_main[0] is not None and not RAM+0xe000<=addr<STACK:main_stores.append((active_main[0],addr,n,value))
            if active_pre[0] is not None and not RAM+0xe000<=addr<STACK:pre_writes.append((addr,n,value))
        pw=m.hook_add(UC_HOOK_MEM_WRITE,pre_write)
        ph=m.hook_add(UC_HOOK_MEM_READ,on_read,begin=body,end=body+2639)
        hook=m.hook_add(UC_HOOK_CODE,trace)
        wh=m.hook_add(UC_HOOK_MEM_WRITE,lambda vm,t,addr,n,v,u:writes.append((vm.reg_read(PC),addr,n)),begin=SETTINGS,end=SETTINGS+0xef3)
        ih=m.hook_add(UC_HOOK_MEM_WRITE,lambda vm,t,addr,n,v,u:input_writes.append(addr),begin=MESSAGE-12,end=MESSAGE+len(wire)-1)
        try:
            m.reg_write(SP,STACK);m.emu_start(START|1,0,count=1000)
            assert m.reg_read(PC)==DISPATCH
            original_context=m.context_save();sp=m.reg_read(SP)
            # Paused outside the callback: no recursively nested emu_start.
            m.hook_del(hook);hook=None
            if direct:
                rc=0 # preparation is deliberately not called in this control
            else:
                measured=p.call(p.syms['a9clut_cp_msg_size'],MESSAGE)&0xffffffff
                rc=p.call(p.syms['a9photo_receive_prepare'],MESSAGE,measured,source,RECEIPT)&0xffffffff
                status=struct.unpack('<I',m.mem_read(RECEIPT,4))[0]
                assert status==(2 if expected is not None and rc==1 else 1 if expected is not None and rc==0 else 0)
            m.context_restore(original_context);phase[0]='after'
            if expected is None:
                assert rc==0xffffffff;m.reg_write(R0,1);m.reg_write(PC,m.reg_read(LR))
            else:
                assert rc in (0,1) and bytes(m.mem_read(body,2640))==expected
                m.reg_write(R0,body)
            hook=m.hook_add(UC_HOOK_CODE,trace)
            try:m.emu_start(m.reg_read(PC)|1,0,count=400000)
            except Exception as exc:raise AssertionError((hex(m.reg_read(PC)),events,selected,handlers[-3:])) from exc
            assert events==['receive','handoff','release','next'] and m.reg_read(SP)==sp,(events,hex(m.reg_read(SP)),hex(sp),hex(m.reg_read(PC)),len(handlers))
            assert not input_writes and bytes(m.mem_read(MESSAGE,len(wire)))==wire
            if expected is None:assert not handlers and not selected and not writes and not pre_callbacks
            else:
                assert len(handlers)==len(pre_callbacks)==196 and selected==[0x95b876,0x38e10c,0x95a11a]
                assert executed==[r.command for r,_,_ in pre_rows] and not pre_writes
                assert pre_reads==([(body+row[2]+8,1) for row in COLORS] if color_trace else [])
                assert len(logs)==(sum(expected[row[2]+8]!=0 for row in COLORS) if color_trace else 0)
                for at in table_rows.values():assert bytes(m.mem_read(at+12,4))==bytes(4)
                assert main_executed==[r.command for r,_,_ in pre_rows if r.command not in OMITTED]
                assert set(skipped)==OMITTED and len(main_executed)==190
                assert not parameter_held[0] and parameter_events==[PARAMETER_LOCK,PARAMETER_UNLOCK]*len(parameter_ids)
                assert len(parameter_ids)>=2
                assert all(SETTINGS<=addr and addr+n<=SETTINGS+0xef4 for _,addr,n,_ in main_stores)
                color_writes=[w for w in writes if any(lo<=w[0]<hi for _,_,_,lo,hi,_,_ in COLORS)]
                assert len(color_writes)==9 and struct.unpack('<I',m.mem_read(SETTINGS+COUNT,4))==(1,)
                for _,_,off,_,_,dest,width in COLORS:
                    assert bytes(m.mem_read(SETTINGS+dest,width))==bytes([expected[off+8]])+bytes(width-1)
                assert m.mem_read(0x1bc83b0,1)==b'\1'
            if direct:assert bytes(m.mem_read(RECEIPT,2720))==b'\xa5'*2720
            # Compare actual destination addresses/values without normalization;
            # only input-pointer coordinates are explicitly made relative.
            result=(bytes(m.mem_read(SETTINGS,0xef4)),tuple(main_stores),tuple(writes),
                    tuple(executed),tuple(handlers),tuple(logs),tuple(events),
                    tuple((target,ptr-body) for target,ptr in pre_callbacks),
                    tuple((ptr-body,n) for ptr,n in pre_reads),tuple(skipped),tuple(parameter_ids),tuple(parameter_events))
        finally:
            if hook is not None:m.hook_del(hook)
            m.hook_del(wh);m.hook_del(ih);m.hook_del(ph);m.hook_del(pw)
    print('PASS receiver -> direct native ->' if direct else 'PASS receiver -> private preparation ->', 'rejected' if expected is None else f'196 pre-callbacks + 190 main handlers ({len(main_stores)} settings stores); 6 explicit skips', '-> release original once; color pre-callbacks:', 'none' if expected is None else 'diagnostic comparison' if color_trace else 'disabled comparison')
    return result

def compare_native(p,wire,clean,*,color_trace=False):
    native=check(p,clean,clean,direct=True,color_trace=color_trace)
    restored=check(p,wire,clean,color_trace=color_trace)
    assert restored==native,'direct and private-copy receiver observations differ'
    print('PASS direct versus prepared: all 3828 settings bytes and ordered writes/callbacks match; only input pointer bases normalized; 6 handlers still omitted.')
