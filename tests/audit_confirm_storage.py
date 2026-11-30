"""Count real filesystem operations from confirming a recipe in a paired AP/CP replay."""
import argparse
from pathlib import Path
from test_evf_selected_gamma import component_modules
from test_photo_look_apply import APWithCP, ap, cp


class Trace(APWithCP):
    def _on_svc(self,mu,intno,data):
        if hasattr(self,'unlinks') and mu.reg_read(ap.A64.UC_ARM64_REG_X8)==35:
            self.unlinks.append(self._read_cstr(mu.reg_read(ap.A64.UC_ARM64_REG_X1)))
        super()._on_svc(mu,intno,data)


def run(folder):
    c,a=component_modules(folder)
    raw=(ap.ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes()
    def machine(fs=None):
        h=Trace(*a,0x10000000,{'acros.json':raw})
        h.peer=cp.CpUnicornHarness(*c,synthetic_gamma=True)
        h.peer.call(h.peer.syms['a9clut_cp_boot_init'])
        if fs is not None: h.internal_fs.update(fs)
        return h
    h=machine()
    assert h.request(ap.REQ_SCAN)==h.request(ap.REQ_IMPORT,0)==h.request(ap.REQ_PREVIEW,0)==0
    h.unlinks=[]
    before=dict(h.internal_fs)
    assert h.request(ap.REQ_COMMIT,0)==0
    changes=[p for p in h.internal_fs if h.internal_fs[p]!=before.get(p)]
    print('Confirm:',len(h.unlinks),'unlink calls; changed',changes)
    assert len(changes)==1 and changes[0].endswith(('IDX0.BIN','IDX1.BIN'))
    assert not h.unlinks
    cold=machine(h.internal_fs)
    orphan='/setting/clut/looks/L63.JSON'
    cold.internal_fs[orphan]=raw
    assert cold.request(10)==0  # selector metadata; like first open after power-on
    assert cold.call('a9clut_ui_open_selector')==0
    ui=cold.call('a9clut_ui_get_state')
    assert bytes(cold.mu.mem_read(ui+12,8))==bytes(8)  # focused_slot and saved_slot
    cold.unlinks=[]
    assert cold.request(ap.REQ_COMMIT,0)==0 and not cold.unlinks
    assert orphan in cold.internal_fs
    assert cold.request(ap.REQ_SCAN)==0 and orphan not in cold.internal_fs
    assert cold.request(ap.REQ_DELETE,0,1)==0
    assert '/setting/clut/looks/L00.JSON' not in cold.internal_fs


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    run(parser.parse_args().folder)
