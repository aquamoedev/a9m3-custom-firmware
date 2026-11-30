"""Replace a displayed slot while its combined selector is open, then press OK."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

import test_a9clut_ap_unicorn as ap


def run(elf, old=False):
    files = {str(i)+'.json': (ap.ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes()
             for i,name in enumerate(('acros','velvia'))}
    h = ap.SelectorHarness(*elf,0x10000000,files)
    assert h.request(ap.REQ_SCAN)==h.request(ap.REQ_IMPORT,0,0)==0
    assert h.call('a9clut_ui_open_selector')==0
    h.key(0x02010003)
    h.callback(h.registered_jobs[-1][1],2)
    h.paint()
    assert h.word(12)==0
    assert h.request(ap.REQ_IMPORT,0,1)==0
    saved = dict(h.internal_fs)
    traffic = len(h.rpc_log)
    h.key(0x0201000c)
    h.callback(h.registered_jobs[-1][1],2)
    h.paint()
    if old:
        assert h.labels[-1].startswith('Saved.') and h.internal_fs!=saved
        print('Previous AP saved the replacement from the stale page:',h.labels[-1])
        return
    assert h.labels[-1]=='Save unconfirmed. Reopen.' and h.internal_fs==saved
    assert len(h.rpc_log)==traffic
    h.key(0x0201000f)
    assert h.word(0)==0
    # Reopen using a fresh AP session and the unmodified post-import storage.
    fresh = ap.SelectorHarness(*elf,0x10000000,files)
    fresh.internal_fs.update(saved)
    fresh.call('a9clut_ui_open_selector')
    fresh.callback(fresh.registered_jobs[-1][1],2)
    fresh.paint()
    fresh.key(0x02010003)
    fresh.key(0x0201000c)
    fresh.callback(fresh.registered_jobs[-1][1],2)
    fresh.paint()
    assert fresh.labels[-1].startswith('Saved.') and fresh.internal_fs!=saved
    print('Stale selection refused without writes or peer traffic; refreshed selection saved.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--elf',type=Path)
    parser.add_argument('--old',action='store_true')
    args=parser.parse_args()
    with TemporaryDirectory() as tmp:
        run(ap.parse_ap_elf(args.elf or ap.build_ap_m3_elf(Path(tmp))),args.old)
