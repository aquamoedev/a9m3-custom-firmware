"""Present only the ID actually returned during this power session."""
import json
import sys
from pathlib import Path
from audit_cursor_gamma import CursorPeer
from test_evf_selected_gamma import Scenario, component_modules, cp


def run(folder):
    pair=component_modules(folder)
    manifest=json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))
    paired=bytes.fromhex(manifest['cpapp']['build_id'])
    for mode in ('match','other','no_id','lost_select'):
        s=Scenario(*pair,ap_type=CursorPeer)
        h=s.ap
        actual=bytearray(paired)
        if mode=='other':
            actual[-1]^=0x40  # intentionally identical displayed prefix
            s.cp.mu.mem_write(s.cp.syms['a9clut_cp_build_id'],bytes(actual))
        if mode=='no_id': h.lose_reply_op=11
        assert h.call('a9clut_ui_open_selector')==0
        h.paint()
        assert h.labels[-1]=='Off' and not h.rpc_log
        h.key(0x02010003)
        h.callback(h.registered_jobs[-1][1],2)
        def paint():
            before=(tuple(h.rpc_log),len(h.registered_jobs),len(h.file_calls),len(h.sd_calls))
            for _ in range(2): h.paint()
            assert before==(tuple(h.rpc_log),len(h.registered_jobs),len(h.file_calls),len(h.sd_calls))
            return h.labels[-1]
        prefix=actual.hex()[:8]
        label=paint()
        if mode=='other': assert label=='Other CP: '+prefix
        elif mode=='no_id': assert label=='Native only. No CP ID'
        else: assert label.startswith('LUT 01:')
        if mode=='lost_select': h.lose_reply_op=cp.OP_SELECT
        h.key(0x0201000c)
        h.callback(h.registered_jobs[-1][1],2)
        label=paint()
        assert label=={'match':'Saved. CP OK: '+prefix,'other':'Saved. Other CP: '+prefix,
                       'no_id':'Saved. No CP ID','lost_select':'Saved. CP OK; LUT unconfirmed'}[mode],label
        buf=h.scratch+0x4800
        sentinel=bytes([0xa5])*16
        h.mu.mem_write(buf,sentinel)
        assert h.call('a9clut_ap_cached_cp_id',buf)=={'match':2,'lost_select':2,'other':3,'no_id':1}[mode]
        assert h.mu.mem_read(buf,16)==(sentinel if mode=='no_id' else bytes(actual))
        h.call('a9clut_hook_power_quiesce')
        h.mu.mem_write(buf,sentinel)
        assert h.call('a9clut_ap_cached_cp_id',buf)==0 and h.mu.mem_read(buf,16)==sentinel
        print(mode,label)


if __name__=='__main__': run(Path(sys.argv[1]))
