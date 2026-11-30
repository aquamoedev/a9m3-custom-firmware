"""Replay selector feedback after a rejected preview or save, using a packaged AP."""
import sys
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

if __name__ == '__main__':
    verify(Path(sys.argv[1]))
