"""Drop a resident look's SELECT reply, then use the selector again."""
import sys
from pathlib import Path
from test_evf_selected_gamma import Scenario, component_modules, ap, cp


def replay(pair, *, mismatch=False):
    s=Scenario(*pair)
    h=s.ap
    s.refresh(None,2)
    for i in (0,1):
        s.select(i)
    h.rpc_log.clear()
    h.lose_reply_op=cp.OP_SELECT
    assert h.request(ap.REQ_PREVIEW,0)==2 and h.rpc_log==[cp.OP_SELECT]
    assert not h.call('a9clut_ap_frame_selection',h.scratch+0x4800,0)
    h.lose_reply_op=None
    assert h.request(ap.REQ_PREVIEW,1)==2
    h.seconds+=6
    h.request(ap.REQ_OFF)
    assert h.rpc_log==[cp.OP_SELECT]
    if mismatch: h.bad_identity_op=11
    rc=h.request(ap.REQ_PREVIEW,1)
    print('retry:',rc,h.rpc_log)
    if mismatch:
        assert rc==2 and h.rpc_log==[cp.OP_SELECT,11]
        h.bad_identity_op=None
    else:
        assert rc==0 and h.rpc_log==[cp.OP_SELECT,11,cp.OP_SELECT]
        s.refresh(1,2)
        s.check_mode2(s.records[1])
        h.lose_reply_op=cp.OP_SELECT
        assert h.request(ap.REQ_PREVIEW,0)==2
        h.lose_reply_op=None
    h.seconds+=60
    count=len(h.rpc_log)
    assert h.request(ap.REQ_PREVIEW,0)==2 and len(h.rpc_log)==count
    assert not h.call('a9clut_ap_frame_selection',h.scratch+0x4800,0)


if __name__=='__main__':
    modules=component_modules(Path(sys.argv[1]))
    replay(modules)
    replay(modules,mismatch=True)
