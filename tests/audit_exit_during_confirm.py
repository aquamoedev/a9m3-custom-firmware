"""Exit the selector during confirmation or just before its next repaint."""
import struct
import sys
from pathlib import Path
from audit_cursor_gamma import CursorPeer
from test_evf_selected_gamma import component_modules
from test_photo_look_apply import ap, cp


def run(folder, in_flight, *, failed=False, old=False):
    c, a = component_modules(folder)
    raw = (ap.ROOT/'build/a7m4-public-looks/filters_fuji_acros.json').read_bytes()
    h = CursorPeer(*a, 0x10000000, {'acros.json': raw})
    h.peer = cp.CpUnicornHarness(*c, synthetic_gamma=True)
    h.peer.call(h.peer.syms['a9clut_cp_boot_init'])
    assert h.request(ap.REQ_SCAN) == h.request(ap.REQ_IMPORT, 0) == 0
    assert h.call('a9clut_ui_open_selector') == 0
    h.paint()
    h.key(0x02010003)
    h.callback(h.registered_jobs[-1][1], 2)
    h.key(0x0201000c)
    job = h.registered_jobs[-1][1]
    count = len(h.registered_jobs)
    menu = 0x0201000f
    if failed:
        # Exit while the save is still queued, then lose the stored recipe.
        # The CP still previews ACROS; the durable selection is Off.
        magic,ticket=struct.unpack('<II',h.mu.mem_read(job+80,8))
        assert magic==0x434c5554 and h.poll(ticket)=='waiting'
        h.key(menu)
        assert h.word(0)==0 and h.forwarded[-1]==menu
        for name in ('C00.BIN','L00.JSON'):
            del h.internal_fs['/setting/clut/looks/'+name]
        h.rpc_log.clear()
        h.callback(job,2)
        rc=h.poll(ticket)
        assert rc<0
        if old:
            assert len(h.registered_jobs)==count and h.rpc_log==[cp.OP_OFF]
        else:
            assert len(h.registered_jobs)==count+1 and not h.rpc_log
            restore=h.registered_jobs[-1][1]
            addr=h.peer.SCRATCH+0x4000
            active=lambda: h.peer.call(h.peer.syms['a9clut_cp_read_selection'],addr)
            assert restore!=job and active()
            h.callback(job,1)  # late old destructor cannot cancel the new job
            h.callback(restore,2)
            assert h.rpc_log==[cp.OP_OFF] and not active() and h.poll(ticket)==rc
        print('MENU + failed save:', 'inline Off' if old else 'separate restore callback; save error retained')
        return
    if in_flight:
        m, r = h.mu, ap.A64
        vt, = struct.unpack('<Q', m.mem_read(job, 8))
        entry, = struct.unpack('<Q', m.mem_read(vt+16, 8))
        m.reg_write(r.UC_ARM64_REG_SP, h.stack_top-0x400)
        m.reg_write(r.UC_ARM64_REG_X0, job)
        m.reg_write(r.UC_ARM64_REG_X30, h.ret_sentinel)
        h.pause_after_op = ap.OP_SELECT
        m.emu_start(entry, h.ret_sentinel, timeout=60_000_000)
        assert h.pause_after_op is None and h.rpc_log[-1] == ap.OP_SELECT
        saved = m.context_save()
        h.stack_top -= 0x20000
        try:
            h.key(menu)
        finally:
            h.stack_top += 0x20000
            m.context_restore(saved)
        m.emu_start(m.reg_read(r.UC_ARM64_REG_X30), h.ret_sentinel, timeout=60_000_000)
        assert m.reg_read(r.UC_ARM64_REG_PC) == h.ret_sentinel
    else:
        h.callback(job, 2)
        h.key(menu)  # Saving screen has not observed the result yet.
    assert h.word(0) == 0 and h.forwarded[-1] == menu
    extra = len(h.registered_jobs) - count
    print('MENU during confirm' if in_flight else 'MENU before repaint', 'extra jobs:', extra)
    assert extra == 0


if __name__ == '__main__':
    if '--old-failure' in sys.argv:
        run(Path(sys.argv[1]),False,failed=True,old=True)
    else:
        for running in (True, False):
            run(Path(sys.argv[1]), running)
        run(Path(sys.argv[1]),False,failed=True)
