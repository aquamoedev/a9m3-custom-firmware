"""Three offline slot-manager cases, for both AP workers and both load biases."""
import struct
import tempfile
from pathlib import Path

import test_a9clut_ap_unicorn as ap


ROOT = '/setting/clut/looks/'
CHAIN = [('clut_chain_menu_route', 0x09580100), ('clut_chain_slot_list_confirm', 0x09580200)]
SLOTS, ACTION, CARD, SCAN, FILES, CONFIRM, SAVING = 3, 4, 5, 6, 7, 8, 10


class Manager(ap.SelectorHarness):
    def __init__(self, args, files):
        super().__init__(*args)
        self.internal_fs = dict(files)
        self.ctrl = self.scratch + 0xc000
        self.table = self.bias + 0x0e000000
        self.mu.mem_map(self.table, 0x21b000)
        self.mu.mem_map(self.bias + 0x056ff000, 0x3000)
        self.cells = {name: self.scratch + 0xe000 + 4*i for i, name in enumerate((
            'clut_native_menu_mid', 'clut_0008_selected_row', 'clut_0004_selected_row',
            'clut_0004_file_count1', 'clut_0004_file_count2'))}
        self.stock_state = 0
        self.chained = []
        # Non-null router with no-op navigation, so MENU exercises the native cancel callback.
        self.mu.mem_write(self.ctrl + 0x170, struct.pack('<Q', self.ctrl + 0x300))
        for name in (*self.cells, 'clut_orig_slot_list_pres_update', 'clut_native_text_item',
                     'clut_original_menu_route', 'clut_native_controller_state',
                     'clut_orig_slot_list_cancel', *(n for n, _ in CHAIN)):
            addr = self.bias + self.syms[name]
            if not any(lo <= addr <= hi for lo, hi, _ in self.mu.mem_regions()):
                self.mu.mem_map(addr & ~4095, 4096)
            self.mu.mem_write(addr, bytes.fromhex('c0035fd6'))
            self.stubs[addr] = name
            self.mu.hook_add(ap.uc.UC_HOOK_CODE, self._on_code, begin=addr, end=addr)

    def _on_code(self, mu, addr, size, data):
        name = self.stubs[addr]
        if name in self.cells:
            val = self.cells[name]
        elif name == 'clut_native_controller_state':
            val = self.stock_state
        elif name == 'clut_native_text_item':
            val = self.table
        elif name.startswith('clut_chain_'):
            self.chained.append((name, mu.reg_read(ap.A64.UC_ARM64_REG_X0)))
            val = 0x515
        elif name in ('clut_original_menu_route', 'clut_orig_slot_list_cancel'):
            val = 0x616
        else:
            return super()._on_code(mu, addr, size, data)
        mu.reg_write(ap.A64.UC_ARM64_REG_X0, val)

    def route(self, mid=0x5a5):
        self.mu.mem_write(self.cells['clut_native_menu_mid'], struct.pack('<I', mid))
        scene = self.scratch + 0xe100
        self.mu.mem_write(scene, struct.pack('<I', 0x156))
        return self.call('a9clut_hook_menu_route', self.ctrl, scene)

    def hook(self, name, state=0):
        self.stock_state = state
        return self.call('a9clut_hook_' + name, self.ctrl, 0)

    def rows(self):
        self.labels.clear()
        self.call('a9clut_hook_slot_list_pres_update', self.presenter)
        assert len(self.labels) == 32
        return self.labels[1::2]  # all16 backing rows; native viewport selects six

    def finish(self):
        self.callback(self.registered_jobs[-1][1], 2)

    def choose(self, slot, mode):
        self.mu.mem_write(self.cells['clut_0008_selected_row'], struct.pack('<I', slot))
        assert self.hook('slot_list_confirm') == 1 and self.word(0) == mode

    def pick_file(self, index):
        assert self.hook('card_confirm', 8) == 1 and self.word(0) == SCAN
        self.finish()
        assert self.hook('wait_tick') == 1 and self.word(0) == FILES
        self.mu.mem_write(self.cells['clut_0004_selected_row'], struct.pack('<I', index))
        assert self.hook('file_confirm') == 1 and self.word(0) == CONFIRM

    def save(self, expected=0):
        assert self.hook('confirm_ok', 7) == 1 and self.word(0) == SAVING
        ticket, = struct.unpack('<I', self.mu.mem_read(self.bias + self.syms['wait_ticket'], 4))
        self.finish()
        assert self.poll(ticket) == expected
        assert self.hook('wait_tick') == 1 and self.word(0) == SLOTS


def occupied_and_busy(args, saved):
    h = Manager(args, saved)
    assert h.route() == 0x616 and h.rows() == ['(Busy)'] * 16
    h.choose(0, SLOTS)
    assert len(h.registered_jobs) == 1 and not h.file_calls and not h.rpc_log and not h.sd_calls
    h.finish()
    assert h.rows()[:2] == ['Look A', '(Empty)']
    h.assert_read_only(saved)
    assert any(p == ROOT + 'IDX0.BIN' for _, p, _ in h.file_calls)
    # Interrupt a real worker with the P4 operation lock held. Neither the
    # previous known mask nor a BUSY result is permission to enter a flow.
    ticket = h.call('a9clut_worker_submit', ap.REQ_SCAN)
    job = h.registered_jobs[-1][1]
    vt, = struct.unpack('<Q', h.mu.mem_read(job, 8))
    execute, = struct.unpack('<Q', h.mu.mem_read(vt + 16, 8))
    mu, a = h.mu, ap.A64
    mu.reg_write(a.UC_ARM64_REG_X0, job)
    mu.reg_write(a.UC_ARM64_REG_SP, h.stack_top - 0x400)
    mu.reg_write(a.UC_ARM64_REG_X30, h.ret_sentinel)
    h.pause_read = True
    mu.emu_start(execute, h.ret_sentinel, timeout=60_000_000)
    assert not h.pause_read and mu.reg_read(a.UC_ARM64_REG_PC) != h.ret_sentinel
    suspended = mu.context_save()
    h.stack_top -= 0x20000
    before = len(h.file_calls)
    assert h.rows() == ['(Busy)'] * 16
    h.choose(0, SLOTS)
    h.choose(1, SLOTS)
    assert len(h.file_calls) == before and len(h.registered_jobs) == 2 and not h.sd_calls
    h.stack_top += 0x20000
    mu.context_restore(suspended)
    mu.emu_start(mu.reg_read(a.UC_ARM64_REG_PC), h.ret_sentinel, timeout=60_000_000)
    assert mu.reg_read(a.UC_ARM64_REG_PC) == h.ret_sentinel and h.poll(ticket) == 0
    h.choose(0, ACTION)
    assert not h.rpc_log


def corrupt_cancel_retry(args, saved):
    broken = {**saved, ROOT + 'IDX0.BIN': b'bad0', ROOT + 'IDX1.BIN': b'bad1'}
    h = Manager(args, broken)
    h.route()
    old = h.registered_jobs[-1][1]
    assert h.hook('slot_list_cancel') == 0x616 and h.word(0) == 0
    assert h.route(0x5a0) == 0x515 and h.hook('slot_list_confirm') == 0x515
    assert h.chained == [(n, h.ctrl) for n, _ in CHAIN]
    h.route()
    h.callback(old, 2)
    h.callback(old, 1)
    assert not h.file_calls and len(h.registered_jobs) == 2
    h.finish()
    assert h.rows() == ['(Unavailable)'] * 16
    h.choose(0, SLOTS)
    for name, state in [('slot_action_confirm', 5), ('card_confirm', 8), ('confirm_ok', 7)]:
        h.hook(name, state)
        assert h.word(0) == SLOTS and len(h.registered_jobs) == 2
    assert h.hook('slot_list_cancel') == 0x616
    h.assert_read_only(broken)
    assert struct.unpack('<I', h.mu.mem_read(h.bias + 0x05700f08, 4))[0] == 0x02008c7b
    h.internal_fs = dict(saved)
    h.route()
    h.finish()
    assert h.rows()[0] == 'Look A'
    h.choose(0, ACTION)
    h.assert_read_only(saved)


def import_replace_delete(args):
    h = Manager(args, {})
    h.route()
    h.finish()
    h.choose(0, CARD)
    h.pick_file(0)
    h.save()
    assert h.rows()[0] == 'Look A'

    h.choose(1, CARD)
    h.pick_file(2)  # C selected for an empty slot; another request fills it with B.
    assert h.request(ap.REQ_IMPORT, 1, 1) == 0
    before = dict(h.internal_fs), len(h.file_calls), len(h.sd_calls)
    h.save(expected=-1405)  # P4L_CHANGED, before an SD read or index write
    assert (h.internal_fs, len(h.file_calls), len(h.sd_calls)) == before
    assert h.rows()[:2] == ['Look A', 'Look B']

    h.choose(1, ACTION)
    assert h.hook('slot_action_confirm', 5) == 1 and h.word(0) == CARD  # explicit Replace
    h.pick_file(2)
    h.save()
    assert h.rows()[:2] == ['Look A', 'Look C']
    h.choose(1, ACTION)
    assert h.hook('slot_action_confirm', 4) == 1 and h.word(0) == CONFIRM
    h.save()
    assert h.rows()[:2] == ['Look A', '(Empty)'] and not h.rpc_log
    reboot = Manager(args, h.internal_fs)
    reboot.route()
    reboot.finish()
    assert reboot.rows()[:2] == ['Look A', '(Empty)']


def main():
    sd = {f'{i}.json': ap.m1.look_v2.encode(ap.m1.make_valid_look(
        uid=f'{i}2345678-1234-4234-8234-123456789abc', name='Look ' + letter))
          for i, letter in enumerate('ABC', 1)}
    with tempfile.TemporaryDirectory() as td:
        for library_only in (False, True):
            image = ap.parse_ap_elf(ap.build_ap_m3_elf(Path(td), library_only=library_only, chain_stubs=CHAIN))
            for bias in (0x10000000, 0x40000000):
                args = (*image, bias, sd)
                seed = ap.ApUnicornHarness(*args)
                assert seed.request(ap.REQ_SCAN) == seed.request(ap.REQ_IMPORT, 0, 0) == 0
                saved = {**seed.internal_fs, ROOT + 'L63.JSON': b'orphan retained during metadata reads'}
                occupied_and_busy(args, saved)
                corrupt_cancel_retry(args, saved)
                import_replace_delete(args)
                print(f'[PASS] {"library-only" if library_only else "combined AP"} {bias:#x}: '
                      'occupied/BUSY, corruption/MENU/retry/chain, import/race/replace/delete')


if __name__ == '__main__':
    main()
