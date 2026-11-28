"""Interleave two real A7M4 looks on independent simulated capture-pool owners.

The harness supplies native lifetime events, ordinary ST classification and
the carried ticket. It does not insert an allocator/ISP hook or render pixels.
"""
import ctypes
import hashlib
import json
import struct
import tempfile
from pathlib import Path

from factory_grid_work import FactoryGridWork
from test_factory_gamma_work import FactoryWork
from test_photo_look_apply import APWithCP, ap, cp

ROOT = Path(__file__).resolve().parents[1]
STRIDE, DESC = 0x6900, 0x343c
FILES = {
    'acros': 'ffd83376abc31fcbe1d67241064db69af0f36e631ea81e4b0dd3ea6c5eda3dff',
    'velvia': '1622a5110557acfd83de60d9069f23c1b412e4173491622af7ab7be56b272baa',
}


def check_payload(peer, ptr, look):
    assert ptr
    cls = ap.m1.BankPayload
    value = cls.from_buffer_copy(bytes(peer.mu.mem_read(ptr, ctypes.sizeof(cls))))
    photo, grid = look['photo'], look['grids']['photo']
    assert value.strength == 100 and value.has_grid == bool(grid)
    assert bytes(value.photo_cc1) == photo[:48]
    assert bytes(value.photo_blk13) == photo[48:624]
    assert bytes(value.photo_grid) == grid
    for col, rec in enumerate(value.photo_gamma):
        start = 624 + 572 * col
        assert bytes(rec) == photo[start:start + 572] + struct.pack('<I', 2)


def check_gamma_work(vm, peer, pointers, look):
    """Supply native direct-mode input from this *owner*, after global Off."""
    vm.mu.mem_write(vm.TEST_TABLE, struct.pack('<7I', *pointers))
    for col, record in enumerate(pointers):
        vm.import_record(record, bytes(peer.mu.mem_read(record, 576)))
        off = 624 + 572*col
        want = look['photo'][off:off+572]
        vm.run(vm.TEST_TABLE, col, vm.PHOTO, record, want[:516], want[516:528])


def main():
    originals, looks, docs = {}, [], []
    for name, sha in FILES.items():
        raw = (ROOT / 'build/a7m4-public-looks' / f'filters_fuji_{name}.json').read_bytes()
        assert hashlib.sha256(raw).hexdigest() == sha
        originals[name + '.json'] = raw
        docs.append(json.loads(raw))
        looks.append(ap.m1.look_v2.compile_native(docs[-1]))
    for start, end in [(0, 48), (48, 624)] + [(624+572*i, 1196+572*i) for i in range(7)]:
        assert looks[0]['photo'][start:end] != looks[1]['photo'][start:end]
    assert looks[0]['grids']['photo'] != looks[1]['grids']['photo']
    originals['z-disabled.json'] = ap.m1.look_v2.encode(ap.m1.make_valid_look(with_grid=False))
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        peer = cp.CpUnicornHarness(*cp.inspect_elf(cp.build_cp_elf(tmp, photo_tasks=True)),
                                   synthetic_gamma=True)
        host = APWithCP(*ap.parse_ap_elf(ap.build_ap_m3_elf(tmp)), 0x10000000, originals)
        host.peer = peer
        peer.call(peer.syms['a9clut_cp_boot_init'])
        assert host.request(ap.REQ_SCAN) == 0
        for i in range(3):
            assert host.request(ap.REQ_IMPORT, i, i) == 0
        book, base = peer.SCRATCH + 0x10000, 0x12345000
        def call(name, *args):
            return peer.call(peer.syms['a9photo_' + name], book, *args)
        assert not call('take', base)
        assert not call('configure', 0xffff0000, 2 + 1)
        assert not call('configure', base, 491)
        assert call('configure', base, 490)
        assert not any(call('take', v) for v in (base-4, base+2, base+490*STRIDE))
        ta, tb, tc, td_disable = base, base+489*STRIDE, base+STRIDE, base+2*STRIDE
        for task in (ta, tb):
            peer.mu.mem_map((task+DESC+0x1a0) & ~0xfff, 0x1000)
        def lookup(ticket, task):
            return call('lookup', ticket, task + DESC)
        grid_ctx = book+0x1600
        def grid_source(ticket, task, expected=None, *, null_ctx=False, null_out=False):
            out = book+0x1700
            sentinel = bytes(range(12))
            peer.mu.mem_write(grid_ctx, struct.pack('<2I', 0, task+DESC))
            peer.mu.mem_write(out-4, sentinel)
            args = (0 if null_ctx else grid_ctx, 0 if null_out else out)
            ok = call('develop_grid', *args) if ticket is None else call('grid_source', ticket, *args)
            actual = bytes(peer.mu.mem_read(out-4, len(sentinel)))
            if expected is None:
                assert not ok and actual == sentinel
                return
            assert ok == 1 and actual == sentinel[:4] + struct.pack('<I', expected) + sentinel[8:]
            return struct.unpack_from('<I', actual, 4)[0]
        def pqd(ticket, p, present):
            out = book+0x1200
            sentinel = bytes(range(32))
            peer.mu.mem_write(out-2, sentinel)
            assert bool(call('pqd_sources', ticket, p, out)) == present
            data = bytes(peer.mu.mem_read(out-2, 32))
            if not present:
                assert data == sentinel
                return ()
            assert data[:2] == sentinel[:2] and data[-2:] == sentinel[-2:]
            return struct.unpack('<7I', data[2:-2])
        def cc1(ticket, task, look):
            ctx, out = book+0x1000, book+0x1100
            peer.mu.mem_write(ctx, struct.pack('<III', 0, task+DESC, 0))
            sentinel = bytes(range(50))
            peer.mu.mem_write(out-2, sentinel + b'ZZ')
            ok = call('develop_cc1', ctx, out) if ticket is None else call('write_cc1', ticket, ctx, out)
            if look is None:
                assert not ok and bytes(peer.mu.mem_read(out-2, 52)) == sentinel + b'ZZ'
                return
            # The native delta helper is stubbed with these eight adjustments.
            src = struct.unpack('<24h', look['photo'][:48])
            first = [a+b for a,b in zip(src[:8], (1,-1,2,-2,3,-3,4,-4), strict=True)]
            expanded = first + [first[i%8]+v for i,v in enumerate(src[8:])]
            expected = struct.pack('<24H', *(v & 0xffff for v in expanded))
            assert ok and bytes(peer.mu.mem_read(out-2, 52)) == sentinel[:2] + expected + b'ZZ'
        def select(slot):
            assert host.request(ap.REQ_PREVIEW, slot) == 0
        def matrix(ticket, task, look, diagonal, group):
            ctx, out = book+0x1400, book+0x1500
            sentinel = bytes(range(58))
            peer.mu.mem_write(out-2, sentinel)
            peer.mu.mem_write(ctx, struct.pack('<III', 0, task+DESC, 0))
            peer.mu.mem_write(task+DESC+0x1a0, struct.pack('<3H', *diagonal))
            if ticket is None:
                ok = call('develop_matrix', ctx, group, out)
            else:
                ok = peer.call(peer.syms['a9photo_write_matrix'], book, ticket, ctx, group,
                               stack_words=(out,))
            actual = bytes(peer.mu.mem_read(out-2, len(sentinel)))
            if look is None:
                assert not ok and actual == sentinel
                return
            terms = struct.unpack('<288h', look['photo'][48:624])
            expected = []
            for e in range(3):
                i = (16*e+group)*6
                expected.extend(ap.m1.native_codec.expand_matrix(list(terms[i:i+6]), diagonal))
            assert ok and actual == sentinel[:2] + struct.pack('<27h', *expected) + sentinel[-2:]
        select(0)
        a = call('take', ta)
        assert a and not call('take', ta) and not lookup(a, ta)
        assert not call('bind_st', a, ta) and not call('created', a, tb)
        assert call('created', a, ta) and not call('configure', base, 2)
        select(1)
        b = call('take', tb)
        assert b and b != a and call('created', b, tb)
        assert not call('created', a, ta) and not call('bind_st', a, tb)
        assert not lookup(a, ta) and not lookup(b, tb)
        grid_source(a, ta)
        grid_source(b, tb)
        assert not lookup(a, tb) and not lookup(b, ta)
        assert not call('lookup', a, ta+0x341c)
        assert host.request(ap.REQ_OFF) == 0
        # Both ordinary objects are classified only now, after Off. Neither
        # late ST decision can consult the current menu choice.
        assert call('bind_st', b, tb) and call('bind_st', a, ta)
        assert not call('bind_st', a, ta)
        unbound = call('take', tc)
        assert unbound and not call('bind_st', unbound, tc) and not lookup(unbound, tc)
        vm = FactoryWork()
        grid_vm = FactoryGridWork(peer)
        grid_outputs = {}
        for n,(ticket, task, look) in enumerate([(b, tb, 1), (a, ta, 0), (b, tb, 1), (a, ta, 0)]):
            # Last two synchronous dispatches receive A only; Gamma still
            # requires the explicit owner before splitting by output handle.
            synchronous = ticket if n < 2 else None
            ptr = lookup(ticket, task)
            check_payload(peer, ptr, looks[look])
            source = grid_source(synchronous, task, ptr + ap.m1.BankPayload.photo_grid.offset)
            packed = grid_vm.run(grid_ctx, source, docs[look]['parameters']['grid']['photo'])
            assert grid_outputs.setdefault(look, packed) == packed
            if 1-look in grid_outputs:
                assert packed != grid_outputs[1-look]
            cc1(synchronous, task, looks[look])
            for group in range(16):
                matrix(synchronous, task, looks[look], [1024+group, 2048-group, 1536], group)
            check_gamma_work(vm, peer, pqd(ticket, task+0x20, True), looks[look])
        domain = looks[0]['semantics']['photo']['diagonal_domain']
        for row, (lo, hi) in enumerate(domain):
            for bound in (lo, hi):
                d = [1536]*3; d[row] = bound
                matrix(a, ta, looks[0], d, 0)
            if hi < 65535:
                d = [1536]*3; d[row] = hi+1
                matrix(a, ta, None, d, 0)
        matrix(a, tb, None, [1536]*3, 0)
        matrix(b, tb, None, [1536]*3, 16)
        pqd(a, tb+0x20, False)
        pqd(a, ta+DESC, False)
        cc1(a, tb, None)
        cc1(unbound, tc, None)
        grid_source(a, tb)
        grid_source(unbound, tc)
        grid_source(a, ta, null_ctx=True)
        grid_source(a, ta, null_out=True)
        grid_source(0, ta)
        assert call('return', a) and not lookup(a, ta) and not call('return', a)
        cc1(None, ta, None)
        grid_source(None, ta)
        matrix(None, ta, None, [1536]*3, 0)
        for invalid in (ta+4, base-STRIDE, base+490*STRIDE, -DESC):
            grid_source(None, invalid)
        off = call('take', ta)
        assert off and off != a and call('created', off, ta)
        select(0)
        assert call('bind_st', off, ta) and not lookup(off, ta)
        cc1(None, ta, None)
        grid_source(None, ta)
        assert not lookup(unbound, tc)
        cc1(off, ta, None)
        cc1(a, ta, None)
        grid_source(off, ta)
        grid_source(a, ta)
        matrix(off, ta, None, [1536]*3, 0)
        matrix(a, ta, None, [1536]*3, 0)
        pqd(a, ta+0x20, False)
        pqd(off, ta+0x20, False)
        assert not call('created', a, ta) and not call('bind_st', a, ta) and not call('return', a)
        check_payload(peer, lookup(b, tb), looks[1])
        select(2)
        disabled = call('take', td_disable)
        assert disabled and call('created', disabled, td_disable)
        grid_source(disabled, td_disable)
        select(0)
        assert call('bind_st', disabled, td_disable) and lookup(disabled, td_disable)
        grid_source(disabled, td_disable, 0)
        grid_source(None, td_disable, 0)
        grid_source(disabled, tb)
        for t in (off, unbound, b, disabled):
            assert call('return', t)
        assert call('configure', 0, 0) and not lookup(b, tb)
        assert call('configure', base, 2)
        newer = call('take', ta)
        select(1)  # original A address is now a new native owner of Velvia
        grid_source(None, ta)
        assert newer not in (0, off, a) and call('created', newer, ta) and call('bind_st', newer, ta)
        assert not lookup(a, ta) and not lookup(off, ta)
        check_payload(peer, lookup(newer, ta), looks[1])
        cc1(None, ta, looks[1])
        matrix(None, ta, looks[1], [1024,2048,1536], 7)
        grid_source(None, ta, lookup(newer, ta) + ap.m1.BankPayload.photo_grid.offset)
        grid_source(a, ta)
        grid_source(newer, ta, lookup(newer, ta) + ap.m1.BankPayload.photo_grid.offset)
        assert call('return', newer)
        # Last allowed serial may be used once. Even a pool relocation cannot
        # make any prior ticket valid through arithmetic wraparound.
        peer.mu.mem_write(book + 8, struct.pack('<I', (0x7fffff-1) << 8))
        last = call('take', ta)
        assert last and call('created', last, ta) and call('bind_st', last, ta) and call('return', last)
        assert call('configure', base+STRIDE, 2) and not call('take', base+STRIDE)
        assert not lookup(last, base+STRIDE)
    print('[PASS] ACROS / Velvia / Off: interleaved owners retain matrix and grid, write their own '
          '24 CC1 values and supply 28 native direct Gamma results; stale/unclassified owners use no look')
    print('[PASS] Four A9 factory Copy3DLUT runs: 405 words each match the A7 table and raw JSON, '
          'including negative values, both guards, and explicit bound grid disablement')


if __name__ == '__main__':
    main()
