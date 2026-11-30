"""Compare synchronous leaf effects when an ordinary batch is placed at two addresses.
Replay each of the actual 196 handler selections separately, without skipping its
body. Stop before unknown callees (record packet-range arguments); do not model
their ownership. Compare *all* non-stack store events, including addresses and
values, and flag any observed store of a packet address. Finite inputs only.
"""
import argparse
from collections import Counter
from dataclasses import dataclass
import struct
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_ERR_FETCH_UNMAPPED
import hashlib
from unicorn import arm_const as arm
from factory_still_batch_receive import FactoryStillBatchReceive, _example_packet, SETTINGS, BASE

RAM,STACK,END=0x4100000,0x4300000,0x4400000
ARGS=[getattr(arm,'UC_ARM_REG_R'+str(i)) for i in range(4)]
@dataclass
class Result:
    status:str
    stores:list
    args:tuple
    dest:int

# Factory initializer stores the table pointer; the file's uninitialized object
# is not itself evidence of a binding. Replay only through that first store.
OBJ,TABLE,FLAG=0x15ebd48,0xe227b8,0x18f3321
VIRTUAL=((0x844fd4,0x844fe8),(0x8916ce,0x8916d8),(0x891d18,0x891d26))
INIT=((0x88684e,0x88685c),(0x8916d8,0x8916f0))
GETTERS=((0xbc8008,0xbc8012),(0xb2f286,0xb2f28a))
CONTEXT,OPTIONS=0x17dc468,0x4560000

def bind_factory_object(vm):
    assert bytes(vm.mem_read(TABLE+0x16c,4))==struct.pack('<I',0x891d19)
    vm.mem_write(OBJ,b'\xa5'*4)
    vm.emu_start(INIT[0][0]|1,INIT[1][1],count=32)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==INIT[1][1] and bytes(vm.mem_read(OBJ,4))==struct.pack('<I',TABLE)

def run_leaf(vm,record,ptr):
    writes=[]; state=['limit',0,()]
    def write(m,typ,addr,n,v,user):
        if not STACK<=addr<STACK+4096:writes.append((addr,n,v & ((1<<(8*n))-1)))
    def step(m,pc,size,user):
        if pc==END:
            state[:]=['returned',pc,()];m.emu_stop();return
        if record.command in (0x4022,0x4023,0x40a2) and any(lo<=pc<hi for lo,hi in GETTERS):return
        if record.command==0x4103 and any(lo<=pc<hi for lo,hi in VIRTUAL):return
        if not record.handler<=pc<record.handler+0x400 and not (record.command in (0x407e,0x407f,0x4080) and 0x95aa54<=pc<0x95aaea):
            state[:]=['outside',pc,tuple(m.reg_read(r) for r in ARGS)];m.emu_stop()
    hooks=[vm.hook_add(UC_HOOK_MEM_WRITE,write),vm.hook_add(UC_HOOK_CODE,step)]
    vm.reg_write(ARGS[0],ptr+record.packet_offset)
    vm.reg_write(arm.UC_ARM_REG_LR,END|1)
    try:
        vm.emu_start(record.handler|1,0,count=2500)
    except UcError as e:
        state[:]=['outside' if e.errno==UC_ERR_FETCH_UNMAPPED else 'unmapped_or_unmodeled',vm.reg_read(arm.UC_ARM_REG_PC),tuple(vm.reg_read(r) for r in ARGS)]
    finally:
        for h in hooks:vm.hook_del(h)
    return Result(state[0],writes,state[2],state[1])

def run(verbose=False, patterned=False):
    rx=FactoryStillBatchReceive(); packet=_example_packet(); records=rx.receive(packet).dispatch_order
    assert hashlib.sha256(rx.stock[0x95aa54-BASE:0x95aaea-BASE]).hexdigest()=='2668bad2666ec53606d5b444cf1c5274704a2d9995e81fee2082dca647c0c6c7'
    if patterned:
        # Synthetic field variation, not an assertion that the combination is a
        # valid physical mode. Preserve all embedded header bytes and outer ID.
        varied=bytearray((i*17+13)%251 for i in range(len(packet)));varied[:8]=packet[:8]
        for rec in records:
            off=rec.packet_offset;varied[off:off+8]=packet[off:off+8]
        packet=bytes(varied)
    bases=[RAM,RAM+0x10000]; rows=[]
    for ptr in bases:
        vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB);vm.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        # Map only tested handler code and stock constant pages on demand by
        # explicit address. Read-only code prevents modification of the image.
        pages={p for rec in records for p in (rec.handler&~4095,(rec.handler+0x400)&~4095)}
        pages.update(lo&~4095 for lo,_ in (*VIRTUAL,*INIT,*GETTERS));pages.add((TABLE+0x16c)&~4095)
        for p in pages:
            vm.mem_map(p,4096);vm.mem_write(p,rx.stock[p-BASE:p-BASE+4096]);vm.mem_protect(p,4096,5)
        for p,n in [(STACK,4096),(END,4096),(ptr,4096),(SETTINGS&~4095,8192),(0x1b03000,4096),(OBJ&~4095,4096),(FLAG&~4095,4096),(CONTEXT&~4095,4096),(OPTIONS,8192)]:vm.mem_map(p,n)
        # Fixture dependencies behind the factory context getter. Not a
        # recovered live object graph. Keep them away from both packet bases.
        vm.mem_write(CONTEXT+0x34,struct.pack('<I',OPTIONS));vm.mem_write(CONTEXT+12,struct.pack('<I',OPTIONS+4096))
        vm.mem_write(ptr,packet);vm.mem_protect(ptr,4096,1)
        vm.reg_write(arm.UC_ARM_REG_SP,STACK+0xfe0)
        registers=vm.context_save(); results=[]
        for rec in records:
            vm.context_restore(registers);vm.mem_write(STACK,bytes(4096));vm.mem_write(SETTINGS&~4095,bytes(8192));vm.mem_write(0x1b03000,bytes(4096))
            if rec.command==0x4103:
                bind_factory_object(vm);vm.context_restore(registers)
                # Discriminate whether the receiver actually called the virtual
                # getter: raw 4 maps to 7 exactly when the global flag is set.
                for flag,value,want in ((0,4,4),(1,4,7),(1,3,3)):
                    vm.mem_protect(ptr,4096,3);vm.mem_write(ptr+rec.packet_offset+8,bytes([value]));vm.mem_protect(ptr,4096,1)
                    vm.mem_write(FLAG,bytes([flag]));vm.context_restore(registers)
                    control=run_leaf(vm,rec,ptr)
                    assert control.status=='returned' and control.stores==[(SETTINGS+0xd84,4,want)],control
                vm.mem_protect(ptr,4096,3);vm.mem_write(ptr,packet);vm.mem_protect(ptr,4096,1)
                vm.mem_write(FLAG,bytes([int(patterned)]));vm.context_restore(registers)
            results.append(run_leaf(vm,rec,ptr))
        rows.append(results)
    totals=Counter(); boundaries=[]; escapes=[]
    for rec,l,r in zip(records,*rows,strict=True):
        assert (l.status,l.dest)==(r.status,r.dest)
        offsets=tuple(i for i,(a,b) in enumerate(zip(l.args,r.args)) if 0<=a-bases[0]<len(packet) and a-bases[0]==b-bases[1])
        verdict=l.status
        if verdict=='returned':
            if l.stores!=r.stores: verdict='location_dependent_store';escapes.append(hex(rec.command))
            elif any(0<=v-bases[0]<len(packet) for _,_,v in l.stores):verdict='possible_pointer_value'
            else:verdict='same_stores_return'
        elif verdict=='outside' and offsets:
            verdict='outside_with_packet_reg';boundaries.append((hex(rec.command),hex(rec.handler),hex(l.dest),offsets))
        totals[verdict]+=1
        if verbose: print(hex(rec.command),hex(rec.handler),verdict,hex(l.dest),len(l.stores),offsets)
    assert len({r.handler for r in records})==196
    assert totals==Counter(same_stores_return=188 if patterned else 190, outside=7 if patterned else 5,
                           unmapped_or_unmodeled=1),totals
    print(dict(totals));print('external boundaries with a packet-range register (not proof of argument consumption):',boundaries);print('differential non-stack stores among returned handlers:',escapes)
    return totals

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--verbose',action='store_true')
    args=p.parse_args()
    for patterned in (False,True):
        print('varied fields' if patterned else 'neutral fields');run(args.verbose,patterned)
