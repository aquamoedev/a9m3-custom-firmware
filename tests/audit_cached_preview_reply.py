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
    h.request(9)  # MENU reverts to saved Off; never claim a user retry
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


def cp_cannot_reply(pair, fault):
    # A resident SELECT actually runs on CP. The simulated OSAL either has no
    # buffer or rejects the send; no reply is ever offered to the AP mailbox.
    s = Scenario(*pair)
    h, peer = s.ap, s.cp
    s.select(0)
    s.select(1)
    assert h.call('a9clut_ap_frame_selection', h.scratch+0x4800, 0)
    before = dict(h.internal_fs)
    h.rpc_log.clear()
    peer.reply_fault = fault
    assert h.request(ap.REQ_PREVIEW, 0) == 2
    expected = ['msg_alloc'] if fault == 'alloc' else ['msg_alloc','msg_set_source','msg_send','msg_release']
    assert peer.reply_events == expected and h.rpc_log == [cp.OP_SELECT]
    assert not h.call('a9clut_ap_frame_selection', h.scratch+0x4800, 0)
    assert h.internal_fs == before and not peer.replies and not peer.reply_owned
    peer.reply_fault = None
    assert peer.send_rpc(cp.OP_STATUS, 701)[2] == 0xc0
    # A later deliberate choice may recover after the cooldown, not by
    # repeating an upload or silently trusting the CP's new state.
    h.seconds += 6
    assert h.request(ap.REQ_PREVIEW, 1) == 0
    assert h.rpc_log == [cp.OP_SELECT,11,cp.OP_SELECT]
    assert peer.send_rpc(cp.OP_STATUS, 702)[2] == 0xc1
    print('CP reply '+fault+' failure: CP selected ACROS once, AP withheld its identity; explicit Velvia recovered')


def explicit_off(pair, request, mismatch=False):
    s=Scenario(*pair)
    h=s.ap
    for i in (0,1): s.select(i)
    h.lose_reply_op=cp.OP_SELECT
    assert h.request(ap.REQ_PREVIEW,0)==2
    h.lose_reply_op=None
    def marker():
        status,_,value,*_=s.cp.send_rpc(cp.OP_STATUS,701)
        assert status==0
        return value
    before=marker()
    assert before>=0xc0
    h.rpc_log.clear()
    assert h.request(ap.REQ_PREVIEW,16)==2 and not h.rpc_log
    h.seconds+=6
    if mismatch: h.bad_identity_op=11
    rc=h.request(request,16)
    after=marker()
    print('explicit Off:',request,'mismatch:',mismatch,'rc:',rc,'ops:',h.rpc_log,'marker:',before,'->',after)
    if mismatch:
        assert rc==2 and h.rpc_log==[11] and after==before
    else:
        assert rc==0 and h.rpc_log==[11,cp.OP_OFF] and after==0


if __name__=='__main__':
    modules=component_modules(Path(sys.argv[1]))
    if 'a9clut_cp_msg_alloc' in modules[0][1]:
        for fault in ('alloc', 'send'):
            cp_cannot_reply(modules, fault)
    for req in (ap.REQ_PREVIEW,ap.REQ_OFF): explicit_off(modules,req)
    explicit_off(modules,ap.REQ_OFF,mismatch=True)
    replay(modules)
    replay(modules,mismatch=True)
