"""Final C6 key callback with a non-null synthetic native router (no screen or SD)."""
import argparse
import struct
from pathlib import Path
from audit_cursor_gamma import CursorPeer
from test_evf_selected_gamma import Scenario,component_modules,ap

OK,DOWN,MENU=0x0201000c,0x02010003,0x0201000f


def run(pair,case):
    s=Scenario(*pair,ap_type=CursorPeer);h=s.ap
    ctrl=h.scratch+0x31000; router=ctrl+0x200; vt=ctrl+0x300; ret=ctrl+0x400
    h.mu.mem_write(ctrl+0x170,struct.pack('<Q',router));h.mu.mem_write(router,struct.pack('<Q',vt))
    h.mu.mem_write(vt+32,struct.pack('<Q',ret));h.mu.mem_write(ret,bytes.fromhex('c0035fd6'))
    backs=[]
    def leave(mu,*_):
        assert h.word(0)==0 and (mu.reg_read(ap.A64.UC_ARM64_REG_X0),mu.reg_read(ap.A64.UC_ARM64_REG_X1))==(router,ctrl+0x168)
        backs.append(True)
    h.mu.hook_add(ap.uc.UC_HOOK_CODE,leave,begin=ret,end=ret)
    assert h.call('a9clut_ui_open_selector')==0;h.paint()
    if case=='silent':h.lose_reply_op=11
    h.key(DOWN);h.callback(h.registered_jobs[-1][1],2);h.paint()
    baseline=dict(h.internal_fs);n=len(h.registered_jobs)
    if case=='refused':h.mock_manager=0
    if case=='standby':h.on_register='standby'
    h.call('a9clut_hook_c6_dispatch',ctrl,0,OK)
    assert OK not in h.forwarded and h.internal_fs==baseline
    if case=='refused':
        h.paint();assert not backs and h.word(0)==1 and h.labels[-1]=='Save unconfirmed. Reopen.'
        return
    if case=='standby':
        assert h.word(0)==0 and not backs;return
    assert backs==[True] and len(h.registered_jobs)==n+1 and h.word(0)==0
    job=h.registered_jobs[-1][1]
    if case=='failure':
        for name in ('C00.BIN','L00.JSON'): del h.internal_fs['/setting/clut/looks/'+name]
    if case=='early':
        assert h.call('a9clut_ui_open_selector')==0;h.paint();assert h.labels[-1]=='Saving...'
    h.callback(job,2)
    if case!='early':assert h.call('a9clut_ui_open_selector')==0
    h.paint();h.paint()
    assert backs==[True]
    if case=='failure':
        assert h.labels[-1]=='Save unconfirmed. Reopen.' and len(h.registered_jobs)==n+2
        h.callback(h.registered_jobs[-1][1],2);assert backs==[True];return
    assert h.word(0)==1 and h.word(12)==h.word(16)==0 and h.internal_fs!=baseline
    cp_id=bytes(s.cp.mu.mem_read(s.cp.syms['a9clut_cp_build_id'],16))
    assert h.labels[-1]==('Saved. No ID reply' if case=='silent' else 'Saved. CP OK: '+cp_id.hex()[:8]),h.labels[-1]
    h.key(DOWN);assert h.word(12)==1 and len(h.registered_jobs)==n+2
    print(case,'one parent navigation, receipt retained, reopened list editable')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('components',type=Path)
    pair=component_modules(parser.parse_args().components)
    for case in ('match','silent','early','failure','refused','standby'):run(pair,case)
    print('PASS: failure, registration refusal and reentrant standby handled; no stock OK replay.')
