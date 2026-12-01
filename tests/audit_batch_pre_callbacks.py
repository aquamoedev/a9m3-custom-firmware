"""Finite-input inventory of all 196 actually selected CP pre-callbacks.
Execute original code; only the diagnostic logger is replaced. Stop at unknown
calls, read errors or a bounded local window. Equal events do not prove general
pointer lifetime safety or diagnostic sink behavior.
"""
import argparse
from collections import Counter
import hashlib
import struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm_const as a
from factory_still_batch_receive import FactoryStillBatchReceive,_example_packet,COMMAND_TABLE,SETTINGS,BASE
from factory_color_pre_callbacks import GETTER

PACKET,STACK,END=0x04100000,0x04300000,0x04400000
REG=[getattr(a,'UC_ARM_REG_R'+str(i)) for i in range(13)]
LOGGER=0xbdf3e2
HELPERS=((0xbc8008,0xbc8012,'71806b9ca839f476cf10206049076ac4947d50a63e8b057b26316409291c1144'),
         (0x95ab30,0x95ab72,'1946a2b45e94547b03b688aa3b9b0404398066962e3f21bd6eb0910d88b63b5c'))
CONTEXT,OPTIONS=0x17dc468,0x04500000

def inventory():
    rx=FactoryStillBatchReceive();records=rx.receive(_example_packet()).dispatch_order
    table={}
    for i in range(0x166):
        cmd,handler,flag,arg,pre=struct.unpack_from('<5I',rx.stock,COMMAND_TABLE-BASE+20*i)
        assert cmd not in table;table[cmd]=(pre,arg)
    rows=[(r,*table[r.command]) for r in records]
    assert len(rows)==196 and all(pre&1 and arg==0 for _,pre,arg in rows)
    return rx.stock,rows

def run(verbose=False):
    raw,rows=inventory();md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);decode={}
    lo,hi,sha=GETTER;assert hashlib.sha256(raw[lo-BASE:hi-BASE]).hexdigest()==sha
    for x,y,digest in HELPERS:assert hashlib.sha256(raw[x-BASE:y-BASE]).hexdigest()==digest
    for varied in (False,True):
        packet=_example_packet()
        if varied:
            b=bytearray((i*17+13)%251 for i in range(len(packet)));b[:8]=packet[:8]
            for r,_,_ in rows:b[r.packet_offset:r.packet_offset+8]=packet[r.packet_offset:r.packet_offset+8]
            packet=bytes(b)
        for arg in (0,1):
            outcomes=[]
            for ptr in (PACKET,PACKET+0x10000):
                vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A15)
                vm.mem_map(BASE,(len(raw)+4095)&~4095);vm.mem_write(BASE,raw)
                vm.mem_protect(BASE,(len(raw)+4095)&~4095,5)
                for page,size in ((SETTINGS&~4095,8192),(ptr,4096),(STACK,4096),(END,4096),(CONTEXT&~4095,4096),(OPTIONS,4096)):
                    vm.mem_map(page,size)
                vm.mem_write(CONTEXT+12,struct.pack('<I',OPTIONS));vm.mem_write(OPTIONS+0xdd4,struct.pack('<I',int(varied)))
                vm.mem_write(ptr,packet);vm.mem_protect(ptr,4096,1)
                vm.reg_write(a.UC_ARM_REG_SP,STACK+0xf00);ctx=vm.context_save();results=[]
                for r,pre,_ in rows:
                    entry=pre&~1;status=['limit',entry];reads=[];writes=[];logs=[]
                    vm.context_restore(ctx);vm.mem_write(STACK,bytes(4096));vm.mem_write(SETTINGS&~4095,bytes(8192))
                    vm.reg_write(REG[0],ptr+r.packet_offset);vm.reg_write(REG[1],arg);vm.reg_write(a.UC_ARM_REG_LR,END|1)
                    def code(m,pc,n,_):
                        rd=m.reg_read
                        if pc==END:status[:]=['returned',pc];m.emu_stop();return
                        if pc==LOGGER:
                            # Raw arguments are observations; an unchanged
                            # incoming r4/etc is not a consumed argument.
                            logs.append(tuple(rd(x) for x in REG[:4]))
                            m.reg_write(REG[0],0);m.reg_write(a.UC_ARM_REG_PC,rd(a.UC_ARM_REG_LR));return
                        if not (entry<=pc<entry+0x800 or lo<=pc<hi or (r.command==0x40a2 and any(x<=pc<y for x,y,_ in HELPERS))):
                            status[:]=['outside',pc];m.emu_stop();return
                        if pc not in decode:
                            decode[pc]=next(md.disasm(raw[pc-BASE:pc-BASE+n],pc),None)
                        ins=decode[pc]
                        assert ins is not None
                        if ins.mnemonic in ('bl','blx'):
                            target=int(ins.op_str[1:],16) if ins.op_str.startswith('#0x') else None
                            if target not in (lo,LOGGER) and not (r.command==0x40a2 and target in [x for x,_,_ in HELPERS]):
                                status[:]=['unknown_call',pc];m.emu_stop()
                    def read(m,t,addr,n,v,u):reads.append((addr-ptr,n))
                    def write(m,t,addr,n,v,u):
                        if not STACK<=addr<STACK+4096:writes.append((addr,n,v))
                    hooks=[vm.hook_add(UC_HOOK_CODE,code),vm.hook_add(UC_HOOK_MEM_READ,read,begin=ptr,end=ptr+len(packet)-1),vm.hook_add(UC_HOOK_MEM_WRITE,write)]
                    try:vm.emu_start(pre,0,count=4000)
                    except UcError:status[:]=['memory_or_instruction_unmodeled',vm.reg_read(a.UC_ARM_REG_PC)]
                    finally:
                        for hook in hooks:vm.hook_del(hook)
                    if status[0]=='returned':assert vm.reg_read(a.UC_ARM_REG_SP)==STACK+0xf00
                    results.append((tuple(status),reads,writes,logs))
                outcomes.append(results)
            counts=Counter();unknown=[]
            for (r,pre,_),left,right in zip(rows,*outcomes,strict=True):
                status,reads,writes,logs=left
                assert status==right[0] and reads==right[1]
                verdict=status[0]
                if verdict=='returned':
                    if writes or right[2]:verdict='returned_with_stores'
                    elif logs!=right[3]:verdict='returned_address_dependent_log'
                    else:verdict='returned_no_external_stores'
                else:unknown.append((hex(r.command),hex(pre&~1),status[0],hex(status[1])))
                counts[verdict]+=1
                if verbose:print(hex(r.command),hex(pre&~1),verdict,'reads',len(reads),'logs',len(logs))
            print('varied=',varied,'arg=',arg,dict(counts));print('unresolved:',unknown)
            assert counts=={'returned_no_external_stores':196} and not unknown
            if arg==0:assert all(not x[1] and not x[3] for x in outcomes[0])
    return counts

if __name__=='__main__':
    ps=argparse.ArgumentParser(description=__doc__);ps.add_argument('--verbose',action='store_true');run(ps.parse_args().verbose)
