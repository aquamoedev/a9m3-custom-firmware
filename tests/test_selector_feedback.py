"""Replay selector feedback after a rejected preview or save, using a packaged AP."""
import sys
import struct
from pathlib import Path
from test_evf_selected_gamma import component_modules, ap

def verify(folder):
    _, elf = component_modules(folder)
    files = {'a.json': (ap.ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes()}
    h = ap.SelectorHarness(*elf, 0x10000000, files)
    assert h.request(ap.REQ_SCAN) == h.request(ap.REQ_IMPORT, 0) == 0
    assert h.call('a9clut_ui_open_selector') == 0
    h.paint()
    assert h.labels[-1] == 'Off'
    before = dict(h.internal_fs)
    h.mock_manager = 0
    h.key(0x02010003)
    h.paint()
    assert h.labels[-1] == 'Preview unavailable', h.labels[-1]
    ok, menu = 0x0201000c, 0x0201000f
    h.key(ok)
    h.paint()
    assert h.labels[-1] == 'Save unconfirmed. Reopen.' and ok not in h.forwarded
    assert h.internal_fs == before
    h.key(menu)
    assert h.word(0) == 0 and h.forwarded[-1] == menu
    print('PASS: refused preview and confirm stay explicit, do not persist, and MENU exits.')

    if 'a9clut_recv_imaging' in elf[1]:
        target=elf[1]['a9clut_recv_imaging']
        with (folder/'lib/appFw.so').open('rb') as f:
            f.seek(0x3320e58)
            assert f.read(4)==struct.pack('<I',0x94000000|(((target-0x3320e58)//4)&0x3ffffff))
        class Silent(ap.SelectorHarness):
            elapsed_sleeps=0
            def _on_code(self,mu,addr,size,data):
                if self.stubs.get(addr)=='usleep':
                    self.elapsed_sleeps+=1
                    self.seconds+=1  # scheduling delay beyond the actual deadline
                if self.stubs.get(addr)=='exec_infra_cmd':
                    x=ap.A64
                    assert [mu.reg_read(reg) for reg in (x.UC_ARM64_REG_X3,
                        x.UC_ARM64_REG_X4,x.UC_ARM64_REG_X5)]==[0,0,0]
                    self.rpc_log.append('no reply')
                    return
                super()._on_code(mu,addr,size,data)
        h=Silent(*elf,0x10000000,files)
        assert h.request(ap.REQ_SCAN)==h.request(ap.REQ_IMPORT,0)==0
        assert h.call('a9clut_ui_open_selector')==0
        h.paint()
        h.key(0x02010003)
        h.callback(h.registered_jobs[-1][1],2)
        h.paint()
        fallback='a9clut_ap_read_native_preview' in elf[1]
        observed='a9clut_ap_cached_cp_id' in elf[1]
        no_id = 'No CP ID' if '--legacy-id-label' in sys.argv[2:] else 'No ID reply'
        assert h.labels[-1]==('Native only. '+no_id if observed else
                              'Native only. LUT unconfirmed' if fallback else 'Preview unavailable')
        assert h.rpc_log==['no reply']
        h.key(ok)
        h.callback(h.registered_jobs[-1][1],2)
        h.paint()
        assert h.labels[-1]==('Saved. '+no_id if observed else
                              'Saved. LUT unconfirmed' if fallback else 'Save unconfirmed. Reopen.')
        assert 1<=len(h.rpc_log)<=2 and h.elapsed_sleeps==len(h.rpc_log)
        count=len(h.rpc_log)
        if fallback:
            assert h.refresh_requests
            reader='a9clut_ap_frame_selection' if 'a9clut_ap_frame_selection' in elf[1] else 'a9clut_ap_frame_look'
            assert not h.call(reader,h.scratch+0x4800)
        h.key(menu)
        req=h.scratch+0x2800
        h.mu.mem_write(req+0xf0,struct.pack('<II',0,0))
        h.call('a9clut_tramp_capture_cmd',req,0)
        assert h.capture_seen==1 and h.rpc_log==['no reply']*count
        print('PASS: silent peer: no stock reply waiter, both workers return, capture forwards.')

if __name__ == '__main__':
    verify(Path(sys.argv[1]))
