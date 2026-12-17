"""Offline replay of the paired Pilot library, AP RPC and CP record in two VMs.

The fixture models one ELF object, serialized mutex calls, time and message
transport. No hardware, threads, bootloader or physical memory are accessed.
"""
import argparse
from ctypes import c_int32
from pathlib import Path
import hashlib
import json
import struct
import zlib

from elftools.elf.elffile import ELFFile
from test_evf_selected_gamma import APWithCP, ap, cp, component_modules

KEY = 0x50494c4f54000001
GET, PUT = 14, 16
CAPACITY = 4096


class RecordHarness(APWithCP):
    def bind_library(self, folder):
        """Use exactly the packaged AArch64 implementation with simulated libc imports."""
        lib = folder / 'lib/libpilot_a9m3.so'
        manifest = json.loads((folder / 'build-manifest.json').read_text(encoding='utf-8'))
        assert hashlib.sha256(lib.read_bytes()).hexdigest() == manifest['pilot_lib']['sha256']
        assert manifest['cp_record']['cp_build_id'] == self.fixture_cp_id.hex()
        base = 0x30000000
        info = self.scratch + 0x22000
        self.mu.mem_map(base, 0x50000)
        self.worker = None
        self.blocks = set()
        self.callbacks = []
        assert manifest['cp_record']['protocol'] == 2 and manifest['cp_record']['capacity'] == CAPACITY
        self.async_supported = manifest['cp_record'].get('async_queue_depth') == 16
        assert self.async_supported
        self.callback_va = base + 0x41000
        self.mu.mem_write(self.callback_va, bytes.fromhex('c0035fd6'))
        def completed(mu, addr, size, data):
            self.callbacks.append((c_int32(mu.reg_read(ap.A64.UC_ARM64_REG_X0)).value,
                                   mu.reg_read(ap.A64.UC_ARM64_REG_X1)))
        self.mu.hook_add(ap.uc.UC_HOOK_CODE, completed, begin=self.callback_va, end=self.callback_va)
        with (folder / 'lib/appFw.so').open('rb') as f:
            app = ELFFile(f)
            f.seek(app['e_phoff'])
            self.mu.mem_write(info + 512, f.read(app['e_phnum'] * app['e_phentsize']))
            self.mu.mem_write(info + 128, b'/usr/lib/appFw.so\0')
            self.mu.mem_write(info, struct.pack('<QQQH', self.bias, info+128, info+512, app['e_phnum']))
        with lib.open('rb') as stream:
            elf = ELFFile(stream)
            for seg in elf.iter_segments(type='PT_LOAD'):
                self.mu.mem_write(base+seg['p_vaddr'], seg.data())
            syms = elf.get_section_by_name('.dynsym')
            for name in ('pilot_a9m3_open', 'pilot_a9m3_close'):
                symbol, = syms.get_symbol_by_name(name)
                self.syms[name] = base + symbol['st_value'] - self.bias
            for rel in elf.get_section_by_name('.rela.dyn').iter_relocations():
                assert rel['r_info_type'] == 1027
                self.mu.mem_write(base+rel['r_offset'], struct.pack('<Q', base+rel['r_addend']))
            def libc(mu, addr, size, name):
                r = ap.A64
                x0 = mu.reg_read(r.UC_ARM64_REG_X0)
                x1 = mu.reg_read(r.UC_ARM64_REG_X1)
                if name == 'dl_iterate_phdr':
                    mu.reg_write(r.UC_ARM64_REG_X0, info)
                    mu.reg_write(r.UC_ARM64_REG_X1, 32)
                    mu.reg_write(r.UC_ARM64_REG_X2, x1)
                    mu.reg_write(r.UC_ARM64_REG_PC, x0)
                elif name == 'strcmp':
                    mu.reg_write(r.UC_ARM64_REG_X0, int(self._read_cstr(x0) != self._read_cstr(x1)))
                elif name == 'sysconf':
                    mu.reg_write(r.UC_ARM64_REG_X0, 4096)
                elif name in ('pthread_mutex_lock', 'pthread_mutex_unlock', 'pthread_cond_broadcast'):
                    mu.reg_write(r.UC_ARM64_REG_X0, 0)
                elif name == 'malloc':
                    assert 0 < x0 <= 2*CAPACITY + 128
                    buf = self.heap_ptr
                    self.heap_ptr += (x0 + 4095) & ~4095
                    self.blocks.add(buf)
                    mu.reg_write(r.UC_ARM64_REG_X0, buf)
                elif name == 'free':
                    self.blocks.remove(x0)
                elif name == 'pthread_create':
                    # Deterministic schedule: park the worker until close has
                    # stopped admission. Host tests separately use real threads.
                    assert self.worker is None
                    self.worker = (mu.reg_read(r.UC_ARM64_REG_X2), mu.reg_read(r.UC_ARM64_REG_X3))
                    mu.mem_write(x0, struct.pack('<Q', 1))
                    mu.reg_write(r.UC_ARM64_REG_X0, 0)
                elif name == 'pthread_join':
                    assert x0 == 1 and self.worker is not None
                    run, queue = self.worker
                    self.worker = None
                    mu.reg_write(r.UC_ARM64_REG_X0, queue)
                    mu.reg_write(r.UC_ARM64_REG_PC, run)
                else:
                    raise AssertionError(f'unexpected dependency {name}')
            for i, rel in enumerate(elf.get_section_by_name('.rela.plt').iter_relocations()):
                assert rel['r_info_type'] == 1026
                va = base+0x40000+4*i
                self.mu.mem_write(va, bytes.fromhex('c0035fd6'))
                self.mu.mem_write(base+rel['r_offset'], struct.pack('<Q', va))
                self.mu.hook_add(ap.uc.UC_HOOK_CODE, libc, syms.get_symbol(rel['r_info_sym']).name,
                                 begin=va, end=va)

    def start(self, flags):
        api = self.call('pilot_a9m3_open', flags)
        assert api, 'Pilot did not bind to paired AP'
        version, size, features = struct.unpack('<III', self.mu.mem_read(api, 12))
        assert version == 2 and size == 88 and bool(features & 64) == bool(flags & 4)
        table, = struct.unpack('<Q', self.mu.mem_read(api+72, 8))
        assert bool(features & 128) == (self.async_supported and bool(flags & 4))
        assert bool(features & 256) == bool(flags & 4)
        names = ('read', 'write', 'patch', 'write_async', 'patch_async')
        for name, addr in zip(names, struct.unpack('<5Q', self.mu.mem_read(table+8, 40))):
            self.syms[name] = addr - self.bias

    def invoke(self, name, *args, offset=0):
        return c_int32(self.call(name, KEY+offset, *args)).value


def verify(folder, previous):
    c, a = component_modules(folder)
    h = RecordHarness(*a, 0x10000000, {})
    h.bind_library(folder)
    h.peer = p = cp.CpUnicornHarness(*c, synthetic_gamma=True)
    out, src, old = (h.scratch + i for i in (0x6000, 0x8000, 0xa000))
    h.start(0)
    assert h.invoke('write', src, 1) == -1 and not h.rpc_log
    h.call('pilot_a9m3_close')
    h.start(4)
    assert h.invoke('write', src, CAPACITY+1) == -3 and not h.rpc_log
    assert h.invoke('read', out, 2, offset=CAPACITY-1) == -3 and not h.rpc_log
    assert h.invoke('write_async', src, 1, h.callback_va, 1, offset=CAPACITY) == -3
    assert not h.rpc_log and not h.callbacks and not h.blocks
    assert h.invoke('write', src, 1) == -1  # CP not initialized
    p.call(p.syms['a9clut_cp_boot_init'])
    selection = p.send_rpc(cp.OP_STATUS, 100)
    assert p.send_rpc(PUT, 101, 0, 1, 0, 1 << 16, b'x')[0] == -4  # bad CRC
    assert p.send_rpc(PUT, 102, 0, 2, 0, 2 << 16, b'x')[0] == -1  # short body
    assert p.send_rpc(GET, 103, CAPACITY)[0] == -1
    assert p.send_rpc(PUT, 104, 1, 1, zlib.crc32(b'x'), 1 << 16, b'x')[0] == -3
    assert p.send_rpc(PUT, 105, 0, 1, 0, (2 << 16) | 4095, b'x')[0] == -1
    # An abandoned first frame must never become visible. Reject malformed continuations.
    def chunk(pos, payload):
        req = struct.pack('<BBH7I', 5, PUT, cp.A9CLUT_IPC_API_ID, cp.A9CLUT_RPC_MAGIC,
                          106+pos, 0, len(payload), zlib.crc32(b'ABCD'), (4 << 16) | 7, pos)
        p.receive_ipc(req + payload)
        return struct.unpack_from('<i', p.replies[0][1], 12)[0]
    assert chunk(0, b'AB') == 0 and chunk(3, b'D') == -7
    assert chunk(2, b'CZ') == -4 and chunk(2, b'CD') == -7
    assert chunk(0, b'AB') == 0

    def read(want, offset=0):
        h.mu.mem_write(out-1, b'\xa5'*(len(want)+2))
        assert h.invoke('read', out, len(want), offset=offset) == 0
        assert bytes(h.mu.mem_read(out-1,len(want)+2)) == b'\xa5'+want+b'\xa5'

    read(bytes(32))
    data = bytes(range(256))*16
    h.mu.mem_write(src, data)
    h.lose_reply_op = PUT
    assert h.invoke('write', src, CAPACITY) == -5 and h.rpc_log.count(PUT) == 1
    h.lose_reply_op = None
    h.call('pilot_a9m3_close')
    h.start(4)
    read(bytes(CAPACITY))
    assert h.invoke('write', src, CAPACITY) == 0 and h.rpc_log.count(PUT) == 5
    read(data)
    start, n = 1023, 2049
    h.mu.mem_write(old, b'K'*n)
    assert h.invoke('patch', src+start, old, n, offset=start) == 0
    read(data[:start] + b'K'*n + data[start+n:])
    assert h.invoke('write', src+start, n, offset=start) == 0
    read(data[-1:], CAPACITY-1)
    assert h.rpc_log.count(PUT) == 11
    read(data)
    puts = h.rpc_log.count(PUT)
    assert h.invoke('write', src, 32) == 0 and h.rpc_log.count(PUT) == puts
    h.mu.mem_write(old, bytes(32))
    assert h.invoke('patch', old, src, 32) == -4 and h.rpc_log.count(PUT) == puts
    assert h.invoke('patch', src, old, 32) == 0
    read(bytes(32)+data[32:48])
    h.lose_reply_op = PUT
    assert h.invoke('write', src, 32) == -5 and h.rpc_log.count(PUT) == puts+2
    assert h.invoke('write', src, 32) == -1 and h.rpc_log.count(PUT) == puts+2
    h.lose_reply_op = None
    h.call('pilot_a9m3_close')
    h.start(4)
    read(data[:32])  # the commit happened even though the ACK was lost
    assert p.send_rpc(cp.OP_STATUS, 105) == selection
    p.call(p.syms['a9clut_cp_boot_init'])
    read(bytes(32))
    if h.async_supported:
        h.mu.mem_write(old, b'R'*32)
        start = len(h.rpc_log)
        assert h.invoke('write_async', src, 32, h.callback_va, 1) == 0
        for tag in (2, 3):
            h.mu.reg_write(ap.A64.UC_ARM64_REG_X5, tag)
            assert h.invoke('patch_async', src, old, 32, h.callback_va) == 0
        h.mu.mem_write(src, bytes(32))
        h.mu.mem_write(old, bytes(32))
        assert not h.callbacks and len(h.blocks) == 3 and len(h.rpc_log) == start
        h.call('pilot_a9m3_close')
        assert h.callbacks == [(0, 1), (0, 2), (-4, 3)], h.callbacks
        assert not h.blocks and h.worker is None and h.rpc_log[start:].count(PUT) == 2
        h.start(4)
        read(b'R'*32)
        h.lose_reply_op = PUT
        start = len(h.rpc_log)
        for tag in (4, 5):
            assert h.invoke('write_async', src, 32, h.callback_va, tag) == 0
        h.call('pilot_a9m3_close')
        assert h.callbacks[-2:] == [(-5, 4), (-1, 5)] and h.rpc_log[start:].count(PUT) == 1
        assert not h.blocks and h.worker is None
        h.lose_reply_op = None
        h.start(4)
        read(bytes(32))
        h.mu.mem_write(src, data)
        h.mu.mem_write(old, b'Z'*CAPACITY)
        start = len(h.rpc_log)
        assert h.invoke('write_async', src, CAPACITY, h.callback_va, 6) == 0
        h.mu.reg_write(ap.A64.UC_ARM64_REG_X5, 7)
        assert h.invoke('patch_async', src+1, old, CAPACITY-1, h.callback_va, offset=1) == 0
        h.mu.mem_write(src, bytes(CAPACITY))
        h.mu.mem_write(old, bytes(CAPACITY))
        h.call('pilot_a9m3_close')
        assert h.callbacks[-2:] == [(0, 6), (0, 7)] and h.rpc_log[start:].count(PUT) == 8
        assert not h.blocks and h.worker is None
        h.start(4)
        read(data[:1]+b'Z'*(CAPACITY-1))
        print('[PASS] Paired async enqueue, copied input, callbacks, conflict, failed ACK, drain and reopen')
    if previous:
        prior, _ = component_modules(previous)
        h.peer = cp.CpUnicornHarness(*prior, synthetic_gamma=True)
        h.peer.call(h.peer.syms['a9clut_cp_boot_init'])
        start = len(h.rpc_log)
        assert h.invoke('write', src, 32) == -1 and h.rpc_log[start:] == [11]
    h.call('pilot_a9m3_close')
    print('[PASS] Paired Pilot ABI -> AP -> CP record, 4096-byte readback, slice patch, incomplete frame, '
          'conflict, CRC, no-op, lost ACK, reset and LUT isolation. Previous peer checked:', bool(previous))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run without -O to retain validation')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--previous', type=Path)
    options = parser.parse_args()
    verify(options.folder, options.previous)
