"""Fill the real paired cache; distinguish an unavailable new strength from a resident one."""
from pathlib import Path
import struct
import sys
from test_evf_selected_gamma import component_modules
from test_photo_look_apply import APWithCP, ap, cp


def run(folder):
    c,a=component_modules(folder)
    paths=sorted((ap.ROOT/'build/a7m4-public-looks').glob('filters_fuji_*.json'))[:7]
    assert len(paths)==7
    h=APWithCP(*a,0x10000000,{p.name:p.read_bytes() for p in paths})
    p=h.peer=cp.CpUnicornHarness(*c,synthetic_gamma=False)
    p.call(p.syms['a9clut_cp_boot_init'])
    assert h.request(ap.REQ_SCAN)==0
    for i in range(7):
        assert h.request(ap.REQ_IMPORT,i,i)==0
    def choose(i,kind=ap.REQ_PREVIEW):
        h.rpc_log.clear()
        h.mu.mem_write(h.scratch,struct.pack('<8hHH',*([0]*8),(1+i%10)*10,0))
        return h.request(kind,i//10,0,h.scratch)
    for i in range(63):
        assert choose(i)==0 and cp.OP_COMMIT in h.rpc_log,i
    before=dict(h.internal_fs)
    rc=choose(63)
    print('64th distinct preview: worker result',rc,'CP operations',h.rpc_log)
    assert rc==3 and h.rpc_log==[cp.OP_BEGIN] and before==h.internal_fs
    assert not h.call('a9clut_ap_frame_selection',h.scratch+0x6000,0)
    assert choose(63,ap.REQ_COMMIT)==3 and h.rpc_log==[cp.OP_BEGIN]
    assert before!=h.internal_fs # confirmed settings saved; no CP table was activated
    assert choose(0)==0 and h.rpc_log==[cp.OP_SELECT]
    assert p.send_rpc(cp.OP_STATUS,701)[1:]==(0,0xc0,1)
    p.call(p.syms['a9clut_cp_boot_init'])
    assert choose(63)==0 and cp.OP_COMMIT in h.rpc_log
    print('First cached strength remained selectable. After CP restart the new strength loaded.')


if __name__=='__main__':
    run(Path(sys.argv[1]))
