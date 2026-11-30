"""Present only the ID actually returned during this power session."""
import json
import sys
from pathlib import Path
from audit_cursor_gamma import CursorPeer
from test_evf_selected_gamma import Scenario, component_modules, cp


class ProbePeer(CursorPeer):
    def _on_code(self, mu, addr, size, data):
        # Change only the simulated wire reply; the AP still has to accept,
        # classify, cache and paint it. A bad sequence must not count as a NACK.
        rpc = self.stubs.get(addr) == 'exec_infra_cmd'
        super()._on_code(mu, addr, size, data)
        if rpc and self.rpc_log[-1] == 11 and self.have_ack:
            if self.fault == 'reject': mu.mem_write(self.reply_buf+12, b'\xff'*4)
            if self.fault == 'empty': mu.mem_write(self.reply_buf+16, bytes(16))
            if self.fault == 'wrong_seq': mu.mem_write(self.reply_buf+8, bytes(4))


def run(folder, legacy=False):
    pair=component_modules(folder)
    manifest=json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))
    paired=bytes.fromhex(manifest['cpapp']['build_id'])
    negatives={'no_id':('No ID reply',1),'wrong_seq':('No ID reply',1),
               'not_ready':('CP not ready',4),'reject':('ID request rejected',5),
               'empty':('Empty CP ID',6)}
    for mode in ('match','other','lost_select',*negatives):
        s=Scenario(*pair,ap_type=ProbePeer,boot_peer=mode!='not_ready')
        h=s.ap
        h.fault=mode
        if mode in negatives:
            reason,state=('No CP ID',1) if legacy else negatives[mode]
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
        elif mode in negatives: assert label=='Native only. '+reason,(mode,label)
        else: assert label.startswith('LUT 01:')
        if mode=='lost_select': h.lose_reply_op=cp.OP_SELECT
        h.key(0x0201000c)
        h.callback(h.registered_jobs[-1][1],2)
        label=paint()
        if mode in negatives:
            assert label=='Saved. '+reason,(mode,label)
            assert h.rpc_log==[11] and not h.call('a9clut_ap_frame_selection',h.scratch+0x4a00,0)
        else:
            assert label=={'match':'Saved. CP OK: '+prefix,'other':'Saved. Other CP: '+prefix,
                           'lost_select':'Saved. CP OK; LUT unconfirmed'}[mode],label
        buf=h.scratch+0x4800
        sentinel=bytes([0xa5])*16
        h.mu.mem_write(buf,sentinel)
        assert h.call('a9clut_ap_cached_cp_id',buf)==(state if mode in negatives else {'match':2,'lost_select':2,'other':3}[mode])
        assert h.mu.mem_read(buf,16)==(sentinel if mode in negatives else bytes(actual))
        h.call('a9clut_hook_power_quiesce')
        h.mu.mem_write(buf,sentinel)
        assert h.call('a9clut_ap_cached_cp_id',buf)==0 and h.mu.mem_read(buf,16)==sentinel
        print(mode,label)


if __name__=='__main__': run(Path(sys.argv[1]), '--legacy' in sys.argv[2:])
