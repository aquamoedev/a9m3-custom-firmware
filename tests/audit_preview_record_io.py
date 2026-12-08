"""Count internal record I/O for warm preview, confirmation and a lost CP table."""
import sys
from pathlib import Path
from audit_cursor_gamma import CursorPeer
from test_evf_selected_gamma import Scenario, component_modules, ap, cp


def run(folder):
    s=Scenario(*component_modules(folder),ap_type=CursorPeer)
    h=s.ap
    assert h.request(ap.REQ_PREVIEW,0)==h.request(ap.REQ_PREVIEW,1)==0
    def choose(kind):
        h.file_calls.clear()
        h.rpc_log.clear()
        rc=h.request(kind,0)
        opens=[path for nr,path,_ in h.file_calls if nr==56]
        return rc,opens
    rc,paths=choose(ap.REQ_PREVIEW)
    print('Warm ACROS preview: internal file opens',paths,'CP requests',h.rpc_log)
    assert rc==0 and not h.file_calls and h.rpc_log==[cp.OP_SELECT]
    s.refresh(0,2)
    s.check_mode2(s.records[0])
    s.cp.call(s.cp.syms['a9clut_cp_boot_init'])
    rc,paths=choose(ap.REQ_PREVIEW)
    assert rc==0 and paths and h.rpc_log[:2]==[cp.OP_SELECT,cp.OP_BEGIN]
    assert cp.OP_COMMIT in h.rpc_log
    # Deliberately lose BOTH verified record representations after publication.
    # RAM preview still has the selected table; an explicit save must fail.
    root='/setting/clut/looks/'
    for name in ('C00.BIN','L00.JSON'):
        del h.internal_fs[root+name]
    rc,paths=choose(ap.REQ_PREVIEW)
    assert rc==0 and not paths and h.rpc_log==[cp.OP_SELECT]
    before=dict(h.internal_fs)
    rc,paths=choose(ap.REQ_COMMIT)
    assert rc<0 and paths and not h.rpc_log and h.internal_fs==before
    print('Empty peer reloaded record; missing backing records prevented confirmation without changing the index.')


if __name__=='__main__':
    run(Path(sys.argv[1]))
