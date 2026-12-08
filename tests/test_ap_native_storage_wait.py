"""Offline fault replay of the native-adjustment and combined AP storage menus."""
import argparse
import json
import struct
import sys
import tempfile
from pathlib import Path

import test_a9clut_ap_unicorn as ap
from test_a9clut_slot_manager import ACTION, CARD, CHAIN, CONFIRM, Manager, ROOT, SAVING, SLOTS

DELALL = 9
DOWN, OK, MENU = 0x02010003, 0x0201000c, 0x0201000f


class Faults(Manager):
    clock_error = sd_read_error = False
    allow_runtime_rpc = False
    short_write = None
    pause_index_sync = False
    pause_sd_read = False
    injected = 0

    def __init__(self, args, files):
        super().__init__(args, files)
        self.routes = []
        self.wait_forwarded = []
        for name in ('clut_orig_import_wait_dispatch','clut_orig_delete_wait_dispatch'):
            if name not in self.syms:
                continue
            addr = self.bias + self.syms[name]
            if not any(lo <= addr <= hi for lo, hi, _ in self.mu.mem_regions()):
                self.mu.mem_map(addr & ~4095,4096)
            self.mu.mem_write(addr, bytes.fromhex('c0035fd6'))
            self.stubs[addr] = name
            self.mu.hook_add(ap.uc.UC_HOOK_CODE,self._on_code,begin=addr,end=addr)
        self.router = self.ctrl + 0x300
        vt = self.ctrl + 0x400
        self.mu.mem_write(self.router, struct.pack('<Q', vt))
        for i in (0, 3, 4):
            addr = self.ctrl + 0x500 + i * 4
            self.mu.mem_write(vt + i * 8, struct.pack('<Q', addr))
            self.mu.mem_write(addr, bytes.fromhex('c0035fd6'))
            self.mu.hook_add(ap.uc.UC_HOOK_CODE, self._route, i, begin=addr, end=addr)

    def _route(self, mu, _addr, _size, kind):
        a = ap.A64
        assert mu.reg_read(a.UC_ARM64_REG_X0) == self.router
        assert mu.reg_read(a.UC_ARM64_REG_X1) == self.ctrl + 0x168
        scene = struct.unpack('<I', mu.mem_read(mu.reg_read(a.UC_ARM64_REG_X2), 4))[0] if kind != 4 else None
        self.routes.append((kind, scene))

    def _on_code(self, mu, addr, size, data):
        name = self.stubs[addr]
        if name in ('clut_orig_import_wait_dispatch','clut_orig_delete_wait_dispatch'):
            self.wait_forwarded.append((name, *(mu.reg_read(r) for r in
                (ap.A64.UC_ARM64_REG_X0,ap.A64.UC_ARM64_REG_X1,ap.A64.UC_ARM64_REG_X2))))
            mu.reg_write(ap.A64.UC_ARM64_REG_X0,0x71)
            return
        assert self.allow_runtime_rpc or name != 'exec_infra_cmd'
        if self.sd_read_error and name == 'fsys_read':
            self.injected += 1
            mu.reg_write(ap.A64.UC_ARM64_REG_X0, 1)
            return
        super()._on_code(mu, addr, size, data)
        if self.pause_sd_read and name == 'fsys_read':
            self.pause_sd_read = False
            # The stub has returned bytes; resume at its caller, without
            # invoking the simulated read a second time on the same buffer.
            mu.reg_write(ap.A64.UC_ARM64_REG_PC, mu.reg_read(ap.A64.UC_ARM64_REG_X30))
            mu.emu_stop()

    def _on_svc(self, mu, num, data):
        a = ap.A64
        nr = mu.reg_read(a.UC_ARM64_REG_X8)
        fd = mu.reg_read(a.UC_ARM64_REG_X0)
        if self.clock_error and nr == 113:
            mu.reg_write(a.UC_ARM64_REG_X0, (-5) & ((1 << 64) - 1))
            return
        if nr == 64 and self.short_write and self.injected < 2 and self.fds[fd]['path'].endswith(self.short_write):
            n = mu.reg_read(a.UC_ARM64_REG_X2)
            if self.injected or n > 1:
                # A short write is retried. Then simulate a write making no progress.
                mu.reg_write(a.UC_ARM64_REG_X2, 0 if self.injected else n - 1)
                self.injected += 1
        super()._on_svc(mu, num, data)
        if nr == 82 and self.pause_index_sync and self.fds[fd]['path'].endswith(('IDX0.BIN', 'IDX1.BIN')):
            self.pause_index_sync = False
            mu.emu_stop()

    def open_delete_all(self):
        scene = self.scratch + 0xe100
        self.mu.mem_write(scene, struct.pack('<I', 0x161))
        self.mu.mem_write(self.cells['clut_native_menu_mid'], struct.pack('<I', 0x5a6))
        assert self.call('a9clut_hook_menu_route', self.ctrl, scene) == 0x616
        assert self.word(0) == DELALL

    def result_header(self, offset):
        return struct.unpack('<I', self.mu.mem_read(self.bias + offset, 4))[0]

    def key(self,event,message=0):
        # Exercise the live controller/router, not SelectorHarness's null
        # controller fallback (combined C6 OK exits via router slot4).
        return self.call('a9clut_hook_c6_dispatch',self.ctrl,message,event)

    def open_selector(self):
        self.mu.mem_write(self.cells['clut_native_menu_mid'], struct.pack('<I', 0x5a4))
        scene = self.scratch + 0xe100
        self.mu.mem_write(scene, struct.pack('<I', 0xc6))
        assert self.call('a9clut_hook_menu_route', self.ctrl, scene) == 0x616

    def pause_worker(self):
        mu, a = self.mu, ap.A64
        job = self.registered_jobs[-1][1]
        vt, = struct.unpack('<Q', mu.mem_read(job, 8))
        execute, = struct.unpack('<Q', mu.mem_read(vt + 16, 8))
        mu.reg_write(a.UC_ARM64_REG_X0, job)
        mu.reg_write(a.UC_ARM64_REG_SP, self.stack_top - 0x400)
        mu.reg_write(a.UC_ARM64_REG_X30, self.ret_sentinel)
        mu.emu_start(execute, self.ret_sentinel, timeout=60_000_000)
        assert mu.reg_read(a.UC_ARM64_REG_PC) != self.ret_sentinel
        self.stack_top -= 0x20000
        return mu.context_save()

    def resume_worker(self, worker):
        self.stack_top += 0x20000
        self.mu.context_restore(worker)
        self.mu.emu_start(self.mu.reg_read(ap.A64.UC_ARM64_REG_PC), self.ret_sentinel, timeout=60_000_000)
        assert self.mu.reg_read(ap.A64.UC_ARM64_REG_PC) == self.ret_sentinel


def refused_metadata(args, saved):
    h = Faults(args, saved)
    # The cold manager cannot queue metadata behind an existing storage owner.
    ticket = h.call('a9clut_worker_submit', ap.REQ_SCAN)
    assert ticket and h.route() == 0x616 and len(h.registered_jobs) == 1
    h.finish()
    assert h.poll(ticket) == 0
    label = h.rows()[0]
    assert label == 'Look A', f'completed worker left slot 0 showing {label!r}'
    h.choose(0, ACTION)
    assert len(h.registered_jobs) == 1

    h = Faults(args, saved)
    h.clock_error = True
    assert h.route() == 0x616 and not h.registered_jobs
    assert h.rows() == ['(Unavailable)'] * 16
    h.clock_error = False
    h.choose(0, SLOTS)  # explicit OK retries; paint doesn't enqueue jobs
    assert len(h.registered_jobs) == 1 and not h.file_calls and not h.sd_calls
    h.finish()
    assert h.rows()[0] == 'Look A'
    h.choose(0, ACTION)
    assert h.internal_fs == saved


def waits_finish(args, saved):
    for fault in ('missing_manager', 'sd_read_error', 'short_write'):
        h = Faults(args, {})
        h.route()
        h.finish()
        h.choose(0, CARD)
        h.pick_file(0)
        assert h.word(0) == CONFIRM
        if fault == 'missing_manager':
            h.mock_manager = 0
        elif fault == 'sd_read_error':
            h.sd_read_error = True
        else:
            h.short_write = 'L00.JSON'
        assert h.hook('confirm_ok', 7) == 1 and h.word(0) == SAVING
        assert h.routes[-1] == (0, 0x298)
        if fault != 'missing_manager':
            h.finish()
            assert h.injected == (2 if fault == 'short_write' else 1)
        assert h.hook('wait_tick') == 1 and h.word(0) == SLOTS
        assert h.routes[-1] == (3, 0x156)
        assert h.result_header(0x5700f08) == 0x0200ab6f, (fault, hex(h.result_header(0x5700f08)))
        assert h.rows()[0] == '(Empty)'

    for fault in ('missing_manager', 'short_write', 'no_callback'):
        h = Faults(args, saved)
        h.open_delete_all()
        if fault == 'missing_manager':
            h.mock_manager = 0
        elif fault == 'short_write':
            h.short_write = 'IDX1.BIN'
        assert h.hook('delall_ok', 6) == 1 and h.word(0) == SAVING
        assert h.routes == [(0, 0x29a)]
        if fault == 'short_write':
            h.finish()
            assert h.injected == 2
        elif fault == 'no_callback':
            assert h.hook('delall_wait_tick') == 1 and h.word(0) == SAVING
            assert h.routes == [(0, 0x29a)]
            h.seconds += 15
        assert h.hook('delall_wait_tick') == 1 and h.word(0) == DELALL
        assert h.routes[-1] == (4, None)
        expected = {'missing_manager': 0x0200ab6f, 'short_write': 0x0200ab80, 'no_callback': 0x0200ab81}
        assert h.result_header(0x5701418) == expected[fault], (fault, hex(h.result_header(0x5701418)))
        assert h.internal_fs[ROOT + 'L00.JSON'] == saved[ROOT + 'L00.JSON']
        reopened = Faults(args, h.internal_fs)
        reopened.route()
        reopened.finish()
        assert reopened.rows()[0] == 'Look A'


def selector_after_slow_delete(args, saved):
    h = Faults(args, saved)
    h.open_delete_all()
    assert h.hook('delall_ok', 6) == 1 and h.word(0) == SAVING

    # Pause the cold delete worker on its first internal read, before it can
    # publish metadata. The UI times out, but the live job keeps ownership.
    h.pause_read = True
    worker = h.pause_worker()
    assert not h.pause_read
    h.seconds += 120
    assert h.hook('delall_wait_tick') == 1 and h.word(0) == DELALL
    assert h.result_header(0x5701418) == 0x0200ab80  # result unconfirmed
    assert h.hook('delall_ok', 6) == 1 and h.word(0) == 0  # dismiss result

    h.open_selector()
    assert h.word(0) == 1 and h.word(12) == 0xffffffff and h.word(128) == 0
    h.paint()
    assert h.labels[-1] == 'Storage busy. MENU: back'
    assert h.word(12) == 0xffffffff and len(h.registered_jobs) == 1

    h.resume_worker(worker)
    assert ROOT + 'L00.JSON' not in h.internal_fs

    reads = len(h.file_calls)
    h.paint()
    assert h.labels[-1] == 'Off', f'completed delete left selector showing {h.labels[-1]!r}'
    assert h.word(124) == 0 and h.word(12) == 16
    assert h.key(DOWN) == 1 and h.word(12) == 16 # no selectable empty row after delete
    assert len(h.file_calls) == reads and len(h.registered_jobs) == 1 and not h.sd_calls


def leave_before_storage_claim(args, saved):
    # The fixture delivers standby from the native registration call or the
    # menu transition before dispatch. A late scheduler callback is real AP
    # code, but these event orderings are not a device timing measurement.
    for kind, action, state in (('scan','card_confirm',8), ('import','confirm_ok',7),
                                ('delete','delall_ok',6)):
        for exit_at in ('register', 'queued'):
            h = Faults(args, saved)
            if kind == 'delete':
                h.open_delete_all()
            else:
                h.route(); h.finish(); h.choose(1, CARD)
                if kind == 'import':
                    h.pick_file(1)
            h.routes.clear()
            if exit_at == 'register':
                h.on_register = 'standby'
            assert h.hook(action,state) == 1
            h.on_register = None
            if exit_at == 'register':
                assert h.word(0) == 0 and not h.routes, (kind,h.routes)
            else:
                assert h.routes == [(0,0x29a if kind == 'delete' else 0x298)]
                # A different menu route closes the waiting flow even before
                # its scheduler callback has run (no standby session change).
                assert h.route(0x5a0) == 0x515 and h.word(0) == 0
            old = h.registered_jobs[-1][1]
            before = len(h.file_calls), len(h.sd_calls), dict(h.internal_fs), list(h.routes)
            h.callback(old,2)
            assert before == (len(h.file_calls),len(h.sd_calls),h.internal_fs,h.routes)
            h.route()
            # A stray completion from the delete controller does not pop the
            # newly opened slot manager or publish the old ticket's error.
            before = list(h.routes)
            assert h.hook('delall_wait_tick') == 1 and h.word(0) == SLOTS
            assert h.routes == before
            if h.rows()[0] == '(Busy)':
                h.finish()
            assert h.rows()[0] == 'Look A'


def distinct_wait_pages(args, saved):
    for delete in (False,True):
        h = Faults(args,saved)
        if delete:
            h.open_delete_all()
            h.hook('delall_ok',6)
        else:
            h.route(); h.finish(); h.choose(1,CARD); h.pick_file(1)
            h.hook('confirm_ok',7)
        h.finish()
        before = list(h.routes)
        # Both writes are SAVING but the two factory pages have distinct
        # completion handlers. The wrong one must not consume this result.
        wrong,right = ('wait_tick','delall_wait_tick') if delete else ('delall_wait_tick','wait_tick')
        assert h.hook(wrong) == 1 and h.word(0) == SAVING and h.routes == before
        assert h.hook(right) == 1 and h.word(0) == (0 if delete else SLOTS)
        assert h.routes[-1] == ((4,None) if delete else (3,0x156))


def leave_coalesced_delete(args, saved):
    h = Faults(args, saved)
    h.open_delete_all()
    preview = h.call('a9clut_worker_submit', ap.REQ_PREVIEW,0,0,0)
    assert preview and len(h.registered_jobs) == 1
    h.hook('delall_ok',6)
    ticket, = struct.unpack('<I',h.mu.mem_read(h.bias+h.syms['wait_ticket'],4))
    assert ticket and ticket != preview and len(h.registered_jobs) == 1
    h.route(0x5a0)
    h.finish()
    assert h.poll(ticket) == -1410 and h.internal_fs == saved
    assert not h.file_calls and not h.sd_calls and not h.rpc_log


def leave_during_sd_read(elf,bias):
    looks = Path(__file__).resolve().parents[1]/'build/a7m4-public-looks'
    raw = (looks/'filters_fuji_acros.json').read_bytes()
    for standby in (False,True):
        h = Faults((*elf,bias,{'acros.json':raw}),{})
        h.route(); h.finish(); h.choose(0,CARD); h.pick_file(0)
        h.hook('confirm_ok',7)
        h.pause_sd_read = True
        worker = h.pause_worker()
        assert not h.pause_sd_read
        if standby:
            h.standby()
        else:
            assert h.route(0x5a0) == 0x515
        assert h.word(0) == 0
        routes = list(h.routes)
        h.resume_worker(worker)
        assert h.word(0) == 0 and h.routes == routes
        if standby:
            assert ROOT+'L00.JSON' not in h.internal_fs
        else:
            assert h.internal_fs[ROOT+'L00.JSON'] == raw


def menu_in_wait_pages(args, saved):
    h = Faults(args,saved)
    h.route(); h.finish(); h.choose(1,CARD); h.hook('card_confirm',8)
    h.routes.clear()
    assert h.call('a9clut_hook_import_wait_dispatch',h.ctrl,h.scratch,MENU) == 1
    assert h.routes == [(3,0x156)] and h.word(0) == SLOTS
    h.finish()
    assert h.internal_fs == saved and h.routes == [(3,0x156)]
    for delete in (False,True):
        dispatch = 'delete' if delete else 'import'
        name = f'a9clut_hook_{dispatch}_wait_dispatch'
        original = f'clut_orig_{dispatch}_wait_dispatch'
        for phase in ('queued','running','finished'):
            h = Faults(args,saved)
            message = h.scratch+0xec00
            def event(e):
                return h.call(name,h.ctrl,message,e)
            assert event(MENU) == 0x71  # ordinary/sound flow
            if delete:
                h.open_delete_all(); h.hook('delall_ok',6)
            else:
                h.route(); h.finish(); h.choose(1,CARD); h.pick_file(1); h.hook('confirm_ok',7)
            if phase == 'running':
                h.pause_index_sync = True
                worker = h.pause_worker()
                assert not h.pause_index_sync
            elif phase == 'finished':
                h.finish()
            # The native shooting-screen event must still reach the original
            # dispatcher with all arguments while the custom page is waiting.
            assert event(0x020f0106) == 0x71
            assert h.wait_forwarded == [(original,h.ctrl,message,e) for e in (MENU,0x020f0106)]
            h.routes.clear()
            assert event(MENU) == 1 and len(h.wait_forwarded) == 2
            assert h.routes == ([(4,None)] if delete else [(3,0x156)])
            mode = (0 if phase == 'finished' else DELALL) if delete else SLOTS
            assert h.word(0) == mode
            before = list(h.routes)
            if phase == 'queued':
                h.finish()
                assert h.internal_fs == saved
            elif phase == 'running':
                assert h.result_header(0x5701418 if delete else 0x5700f08) == 0x0200ab80
                h.resume_worker(worker)
            assert h.routes == before and h.word(0) == mode
            if phase != 'queued':
                if delete:
                    assert ROOT+'L00.JSON' not in h.internal_fs
                else:
                    assert ROOT+'L01.JSON' in h.internal_fs


def selector_during_warm_write(args, saved, operations=(True, False), combined=False):
    for delete in operations:
        h = Faults(args, saved)
        h.open_selector()
        h.paint()
        assert h.labels[-1] == 'Loading looks...'
        h.finish()
        h.paint()
        assert h.labels[-1] == 'Off'
        assert h.key(DOWN) == 1 and h.key(OK) == 1
        h.allow_runtime_rpc = combined  # SELECT uses the simulated CP in the combined build
        h.finish()
        h.allow_runtime_rpc = False
        if combined:
            assert h.word(0) == 0 and h.cp_active_marker != 0  # OK closes the list
            # Consume the completed exit receipt before starting this unrelated
            # storage-wait scenario; do not carry a stale save ticket into it.
            h.open_selector();h.paint();assert h.word(124)==0
            assert h.key(MENU)==1
            h.allow_runtime_rpc=True;h.finish();h.allow_runtime_rpc=False
        else:
            h.paint()
            assert h.labels[-1] == 'Saved. MENU: back'
            assert h.key(MENU) == 1

        if delete:
            h.open_delete_all()
            assert h.hook('delall_ok', 6) == 1 and h.word(0) == SAVING
        else:
            h.route()
            h.choose(1, CARD)
            h.pick_file(1)
            assert h.hook('confirm_ok', 7) == 1 and h.word(0) == SAVING

        h.pause_index_sync = True
        h.allow_runtime_rpc = combined and delete  # deactivate the old selection before deletion
        worker = h.pause_worker()
        h.allow_runtime_rpc = False
        assert not h.pause_index_sync
        h.seconds += 120
        if delete:
            assert h.hook('delall_wait_tick') == 1 and h.word(0) == DELALL
            assert h.hook('delall_ok', 6) == 1 and h.word(0) == 0
        else:
            assert h.hook('wait_tick') == 1 and h.word(0) == SLOTS
            assert h.hook('slot_list_cancel') == 0x616 and h.word(0) == 0

        def activity():
            return len(h.file_calls), len(h.sd_calls), len(h.registered_jobs)

        before = activity()
        for cancel in (True, False):  # MENU can leave and reopen while the write owns storage.
            h.open_selector()
            h.paint()
            assert h.word(12) == 0xffffffff, f'{"delete" if delete else "import"} adopted {h.labels[-1]!r}'
            assert h.labels[-1] == 'Storage busy. MENU: back', (h.labels[-1],h.word(124),delete,cancel)
            # Original shooting-screen input is unrelated to editing. Its
            # dispatch must survive a storage wait in either build.
            shooting = 0x02070000
            msg = h.scratch + 0x1b000
            h.mu.mem_write(msg, struct.pack('<4I', 7, 0x87, shooting, 0x65))
            forwarded = len(h.forwarded)
            h.key(shooting, msg)
            assert h.forwarded[forwarded:] == [shooting], 'shooting input swallowed during storage wait'
            assert h.key(DOWN) == h.key(OK) == 1 and h.word(12) == 0xffffffff
            assert activity() == before
            if cancel:
                assert h.key(MENU) == 1 and h.word(0) == 0
        h.resume_worker(worker)

        before = activity()
        h.paint()
        assert h.word(124) == 0
        assert (h.word(12), h.word(80), h.labels[-1]) == (
            (16, 0, 'Off') if delete else (0, 3, 'LUT 01: Look A'))
        assert activity() == before  # publication/redraw never enqueues a second write
        assert h.key(DOWN) == 1
        assert h.word(12) == (16 if delete else 1) # empty library has only Off
        h.paint()
        if not delete:
            assert h.labels[-1] == 'LUT 02: Look B'
        assert h.key(MENU) == 1 and h.word(0) == 0
        if combined:  # navigating a ready list can enqueue a preview/revert
            assert activity()[:2] == before[:2]
        else:
            assert activity() == before


def verify_wait_dispatchers(directory, symbols):
    from elftools.elf.elffile import ELFFile
    slots = {0x5440878: symbols['a9clut_hook_import_wait_dispatch'],
             0x5440a18: symbols['a9clut_hook_delete_wait_dispatch']}
    with (directory/'lib/appFw.so').open('rb') as f:
        elf = ELFFile(f)
        dynamic = next(s for s in elf.iter_segments() if s['p_type'] == 'PT_DYNAMIC')
        tags = {t.entry.d_tag:t.entry.d_val for t in dynamic.iter_tags()}
        assert tags['DT_RELAENT'] == 24
        off, = elf.address_offsets(tags['DT_RELA'],tags['DT_RELASZ'])
        f.seek(off)
        entries = [(va,info,target) for va,info,target in
                   struct.iter_unpack('<QQq',f.read(tags['DT_RELASZ'])) if va in slots]
        assert sorted(entries) == sorted((va,1027,target) for va,target in slots.items())
        for va,target in slots.items():
            off, = elf.address_offsets(va,8)
            f.seek(off)
            assert struct.unpack('<Q',f.read(8)) == (target,)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--elf', type=Path, help='replay the exact linked AP ELF from the partition build')
    source.add_argument('--components', type=Path,
                        help='verify a combined archive, then replay storage faults and cold selector reads on its AP')
    parser.add_argument('--combined', action='store_true', help='test the combined AP with the simulated CP')
    options = parser.parse_args()
    sample = ap.m1.look_v2.encode(ap.m1.make_valid_look(name='Look A'))
    other = ap.m1.look_v2.encode(ap.m1.make_valid_look(
        name='Look B', uid='22345678-1234-4234-8234-123456789abc'))
    with tempfile.TemporaryDirectory() as tmp:
        if options.components:
            from test_evf_selected_gamma import component_modules
            sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
            from build_a9m3_combined import verify_component_files
            manifest = json.loads((options.components/'build-manifest.json').read_text(encoding='utf-8'))
            if not manifest.get('replay_elf_sha256'):
                raise ValueError('archive has no recorded replay ELF hashes')
            verify_component_files(options.components, manifest)
            _, elf = component_modules(options.components)
            verify_wait_dispatchers(options.components,elf[1])
            options.combined = True
        else:
            path = options.elf or ap.build_ap_m3_elf(Path(tmp), native_scalars=not options.combined, chain_stubs=CHAIN)
            elf = ap.parse_ap_elf(path)
        for bias in (0x10000000, 0x40000000):
            args = (*elf, bias, {'01.json': sample, '02.json': other})
            seed = ap.ApUnicornHarness(*args)
            assert seed.request(ap.REQ_SCAN) == seed.request(ap.REQ_IMPORT, 0) == 0
            waits_finish(args, seed.internal_fs)
            refused_metadata(args, seed.internal_fs)
            leave_before_storage_claim(args, seed.internal_fs)
            distinct_wait_pages(args, seed.internal_fs)
            leave_during_sd_read(elf,bias)
            menu_in_wait_pages(args,seed.internal_fs)
            if options.combined:
                leave_coalesced_delete(args, seed.internal_fs)
            selector_during_warm_write(args, seed.internal_fs, combined=options.combined)
            selector_after_slow_delete(args, seed.internal_fs)
            if options.components:
                files = {'01_fl2.json': ap.m1.look_v2.encode(
                    ap.m1.make_valid_look(with_grid=True, name='AP_Unicorn_FL2'))}
                ap.run_selector(*elf, bias, files)
            print(f'PASS {"combined" if options.combined else "native"} AP storage waits and selector recovery at {bias:#x}')


if __name__ == '__main__':
    main()
