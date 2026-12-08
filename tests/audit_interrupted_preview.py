"""Queue another choice during the AP's first acknowledged preview WRITE."""
import argparse
import struct
from pathlib import Path
from test_evf_selected_gamma import component_modules
from test_photo_look_apply import APWithCP, ap, cp


def run(directory, kind, slot):
    c,a = component_modules(directory)
    files = {name+'.json':(ap.ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes()
             for name in ('acros','velvia')}
    h = APWithCP(*a,0x10000000,files)
    peer = h.peer = cp.CpUnicornHarness(*c,synthetic_gamma=True)
    peer.call(peer.syms['a9clut_cp_boot_init'])
    assert h.request(ap.REQ_SCAN)==0
    for i in range(2):
        assert h.request(ap.REQ_IMPORT,i,i)==0
    first=h.call('a9clut_worker_submit',ap.REQ_PREVIEW,0)
    assert first
    job=h.registered_jobs[-1][1]
    vt,=struct.unpack('<Q',h.mu.mem_read(job,8))
    entry,=struct.unpack('<Q',h.mu.mem_read(vt+16,8))
    m,r=h.mu,ap.A64
    m.reg_write(r.UC_ARM64_REG_SP,h.stack_top-0x400)
    m.reg_write(r.UC_ARM64_REG_X0,job)
    m.reg_write(r.UC_ARM64_REG_X30,h.ret_sentinel)
    h.pause_after_op=cp.OP_WRITE
    m.emu_start(entry,h.ret_sentinel,timeout=60_000_000)
    assert h.pause_after_op is None and h.rpc_log[-1]==cp.OP_WRITE
    start=len(h.rpc_log)
    saved=m.context_save()
    h.stack_top-=0x20000
    try:
        second=h.call('a9clut_worker_submit',kind,slot)
    finally:
        h.stack_top+=0x20000
        m.context_restore(saved)
    assert second and second!=first
    m.emu_start(m.reg_read(r.UC_ARM64_REG_X30),h.ret_sentinel,timeout=60_000_000)
    assert m.reg_read(r.UC_ARM64_REG_PC)==h.ret_sentinel and h.poll(second)=='waiting'
    successor=h.registered_jobs[-1][1]
    assert successor!=job
    first_ops=h.rpc_log[start:]
    if kind==ap.REQ_OFF or slot!=0:
        assert first_ops==[ap.OP_ABORT]
    else:
        assert first_ops[-1]==ap.OP_COMMIT
    h.callback(job,1)  # normal deletion of the completed first job
    assert h.poll(second)=='waiting'
    h.callback(successor,2)
    assert h.poll(second)==0
    ops=h.rpc_log[start:]
    print('remaining RPC operations:',ops)
    if kind==ap.REQ_OFF:
        assert ops==[ap.OP_ABORT,cp.OP_OFF]
        assert not peer.call(peer.syms['a9clut_cp_read_selection'],peer.SCRATCH+0x4000)
    else:
        if slot:
            assert ops[:2]==[ap.OP_ABORT,cp.OP_BEGIN] and ops[2:-1] and set(ops[2:-1])=={cp.OP_WRITE}
            assert ops[-1]==ap.OP_COMMIT
        else:
            assert ops[:-2] and set(ops[:-2])=={cp.OP_WRITE} and ops[-2:]==[ap.OP_COMMIT,ap.OP_SELECT]
        addr=peer.SCRATCH+0x4000
        assert peer.call(peer.syms['a9clut_cp_read_selection'],addr)
        assert struct.unpack('<I',peer.mu.mem_read(addr+48,4))[0]==slot


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory',type=Path)
    folder=p.parse_args().directory
    run(folder,ap.REQ_OFF,0)
    run(folder,ap.REQ_COMMIT,1)
    run(folder,ap.REQ_COMMIT,0)
