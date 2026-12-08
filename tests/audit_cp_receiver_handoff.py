"""Replay the 4.00 ReceiverTaskFunc handoff identified in the historical IDA review.
The receive has already returned an OSAL message; scheduling and header contents
are fixture inputs. This neither executes the device queue nor identifies a live CP.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import arm_const as arm
from factory_still_job_buffers import STOCK, VA_BASE, CP_SHA
from test_evf_selected_gamma import ap, cp, component_modules

START, DISPATCH, SOURCE = 0x504dd8, 0x38e2ac, 0xc86a48
RAM, MESSAGE, STACK = 0x4000000, 0x4000500, 0x400f000
AP_SOURCE = 0x80020002


def handoff(image, req, src):
    vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    vm.mem_map(VA_BASE,(len(image)+4095)&~4095); vm.mem_write(VA_BASE,image)
    vm.mem_map(RAM,0x10000)
    vm.mem_write(MESSAGE-12,struct.pack('<II',src,len(req))); vm.mem_write(MESSAGE,req)
    # Start just before the factory source getter. r6 is the retained input
    # pointer and r0 is the argument to that getter; r1 is deliberately poison.
    vm.reg_write(arm.UC_ARM_REG_R0,MESSAGE); vm.reg_write(arm.UC_ARM_REG_R6,MESSAGE)
    vm.reg_write(arm.UC_ARM_REG_R1,0xdeadbeef); vm.reg_write(arm.UC_ARM_REG_SP,STACK)
    seen=[]; calls=[]
    def external(mu,pc,n,_):
        calls.append(pc)
        mu.reg_write(arm.UC_ARM_REG_R0,0)
        mu.reg_write(arm.UC_ARM_REG_PC,mu.reg_read(arm.UC_ARM_REG_LR))
    vm.hook_add(UC_HOOK_CODE,external,begin=0x638c70,end=0x638c70)
    vm.hook_add(UC_HOOK_MEM_READ,lambda m,t,a,n,v,u: seen.append((m.reg_read(arm.UC_ARM_REG_PC),a,n)),begin=MESSAGE-12,end=MESSAGE-9)
    vm.emu_start(START|1,DISPATCH,count=100)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==DISPATCH and calls==[0x638c70]
    assert seen==[(SOURCE,MESSAGE-12,4)]
    assert vm.reg_read(arm.UC_ARM_REG_LR)==0x504e49
    ptr,source=(vm.reg_read(r) for r in (arm.UC_ARM_REG_R0,arm.UC_ARM_REG_R1))
    assert (ptr,source)==(MESSAGE,src)
    return vm,bytes(vm.mem_read(ptr,len(req))),source


def finish_factory_dispatch(vm):
    # Continue the very same VM through the out-of-range return, rather than
    # assuming that the range check necessarily suppresses a negative reply.
    # Permit only the dispatcher and its diagnostic logger; no mock sender.
    external=[]
    def guard(mu,pc,n,_):
        if DISPATCH<=pc<0x38e3ce: return
        external.append(pc)
        assert pc==0xbdf3e2, ('unexpected external call',hex(pc))
        mu.reg_write(arm.UC_ARM_REG_R0,0)
        mu.reg_write(arm.UC_ARM_REG_PC,mu.reg_read(arm.UC_ARM_REG_LR))
    vm.mem_map(0x190a000,4096)
    vm.hook_add(UC_HOOK_CODE,guard)
    vm.emu_start(DISPATCH|1,0x504e48,count=120)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==0x504e48 and external==[0xbdf3e2]*2
    print('Factory returned to receiver with only two logging calls and no reply-sender call.')


class Request(ap.ApUnicornHarness):
    def _on_code(self,m,addr,size,data):
        if self.stubs.get(addr)=='exec_infra_cmd':
            self.raw=bytes(m.mem_read(m.reg_read(ap.A64.UC_ARM64_REG_X1),m.reg_read(ap.A64.UC_ARM64_REG_X2)))
            return
        super()._on_code(m,addr,size,data)


def run(folder):
    c,a=component_modules(folder); h=Request(*a,0x10000000,{})
    h.call('a9clut_ap_read_cp_build_id',h.scratch+0x6100)
    assert len(h.raw)==32 and h.raw[:4]==bytes.fromhex('050bf041')
    stock=STOCK.read_bytes(); image=(folder/'cp/cpapp-b.bin').read_bytes()
    assert hashlib.sha256(stock).hexdigest()==CP_SHA
    meta=json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))['cpapp']
    for lo,hi in ((START,0x504e48),(SOURCE,SOURCE+6)):
        assert image[lo-VA_BASE:hi-VA_BASE]==stock[lo-VA_BASE:hi-VA_BASE]
    peer=cp.CpUnicornHarness(*c,synthetic_gamma=True); peer.call(peer.syms['a9clut_cp_boot_init'])
    # Resume the candidate at its gate with the observed argument bytes and
    # value, translated to its VM. Candidate OSAL send is simulated.
    for src in (AP_SOURCE,AP_SOURCE+1):
        vm,req,actual=handoff(stock,h.raw,src)
        if src==AP_SOURCE: finish_factory_dispatch(vm)
        peer.receive_ipc(req,source=actual)
        if src==AP_SOURCE:
            assert len(peer.replies)==1
            dst,reply=peer.replies[0]; assert dst==actual and reply[16:].hex()==meta['build_id']
        else: assert not peer.replies and peer.stock_fallthroughs[-1]=='stock_ipc'
        print(folder.name,'factory ReceiverTaskFunc: R1 from payload[-12] =',hex(actual),'candidate ID replies',len(peer.replies))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('components',type=Path)
    run(parser.parse_args().components)
