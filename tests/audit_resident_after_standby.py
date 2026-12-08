"""Does a new menu choice reuse a still-resident table after AP standby?"""
from pathlib import Path
import sys
from test_evf_selected_gamma import Scenario, component_modules, ap, cp


def run(folder):
    s=Scenario(*component_modules(folder))
    h,p=s.ap,s.cp
    def choice(slot):
        h.rpc_log.clear()
        assert h.request(ap.REQ_PREVIEW,slot)==0
        status,bank,marker,gen=p.send_rpc(cp.OP_STATUS,701)
        assert status==0 and marker==bank+0xc0
        return bank,gen
    def sleep_wake(reset=False):
        h.rpc_log.clear()
        h.call('a9clut_hook_power_quiesce')
        if reset: p.call(p.syms['a9clut_cp_boot_init'])
        h.call('a9clut_hook_power_resume')
        assert not h.rpc_log and not h.call('a9clut_ap_frame_selection',h.scratch+0x4800,0)
    a=choice(0)
    b=choice(1)
    sleep_wake()
    same=choice(0)
    print('CP retained tables:',a,'->',same,'ops',h.rpc_log)
    assert same==a and h.rpc_log==[11,cp.OP_SELECT]
    assert choice(1)==b and h.rpc_log==[cp.OP_SELECT]
    sleep_wake(reset=True)
    new=choice(1)
    assert h.rpc_log[:3]==[11,cp.OP_SELECT,cp.OP_BEGIN] and cp.OP_COMMIT in h.rpc_log
    assert new==a  # reused bank and generation, now containing Velvia
    restored=choice(0)
    assert restored!=new and cp.OP_COMMIT in h.rpc_log
    assert choice(1)==new and h.rpc_log==[cp.OP_SELECT]
    s.refresh(1,2)
    s.check_mode2(s.records[1])
    print('Cleared CP: missing bank rejected and uploaded; same number with another look did not select the wrong curve.')
    sleep_wake()
    h.lose_reply_op=cp.OP_SELECT
    assert h.request(ap.REQ_PREVIEW,1)==2 and h.rpc_log==[11,cp.OP_SELECT]
    assert not h.call('a9clut_ap_frame_selection',h.scratch+0x4800,0)
    h.lose_reply_op=None
    sleep_wake()
    h.bad_identity_op=11
    assert h.request(ap.REQ_PREVIEW,1)==2 and h.rpc_log==[11]
    print('Missing selection ACK or mismatched CP identity: no upload or frame attribution.')


if __name__=='__main__':
    run(Path(sys.argv[1]))
