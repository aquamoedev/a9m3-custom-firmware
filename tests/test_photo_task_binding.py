"""Interleave two real A7M4 looks on independent simulated capture-pool owners.

The harness supplies the snapshot's immutable look identity (no production
provider exists), pool and Image events, input IDs, ordinary ST qualification
and the explicit PQD ticket. Factory Thumb slices produce the comparison
operands and frame words. The full allocator, constructor, worker and ISP are
not run.
"""
import argparse
import ctypes
from dataclasses import dataclass, replace
import hashlib
import json
import struct
import tempfile
import uuid
from pathlib import Path

from factory_grid_work import FactoryGridWork
from factory_ordinary_creation import SNAPSHOT_ID, TASK_ID, capture_comparison
from test_factory_gamma_work import FactoryWork
from test_photo_look_apply import APWithCP, ap, cp

ROOT = Path(__file__).resolve().parents[1]
STRIDE, DESC = 0x6900, 0x343c
POOL = 0x013bf54c
CP_CAPTURE_ST = 0x43505332
FILES = {
    'acros': 'ffd83376abc31fcbe1d67241064db69af0f36e631ea81e4b0dd3ea6c5eda3dff',
    'velvia': '1622a5110557acfd83de60d9069f23c1b412e4173491622af7ab7be56b272baa',
}


@dataclass(frozen=True)
class SnapshotLook:
    generation: int
    sequence: int
    snapshot_kind: int
    bank: int
    strength: int
    sha: bytes
    slot: int
    revision: int
    uuid: bytes

    def encode(self):
        return struct.pack('<Q4I32sII16s', self.generation, self.sequence,
                           self.snapshot_kind, self.bank, self.strength, self.sha,
                           self.slot, self.revision, self.uuid)

    def selection(self):
        return struct.pack('<QII32sII16s', self.generation, self.bank, self.strength,
                           self.sha, self.slot, self.revision, self.uuid)


class CapturePoolReplay:
    """Replay the native words and event order at the adapter boundaries."""

    FRAME = 0x04500800

    def __init__(self, peer, book, base, *, work=None):
        self.peer, self.mu, self.book = peer, peer.mu, book
        self.work = book if work is None else work  # scratch is not part of the task book
        self.scope, self.site, self.identity = self.work + 0x1800, self.work + 0x1900, self.work + 0x1940
        self.image_cursor = peer.SCRATCH + 0x2000
        self.acquired_images = {}  # test observation, never used to choose a recipe
        self.mu.mem_map(base, (490 * STRIDE + 0xfff) & ~0xfff)
        self.mu.mem_map(SNAPSHOT_ID & ~0xfff, 0x1000)

    def call(self, name, *args):
        return self.peer.call(self.peer.syms['a9photo_' + name], self.book, *args)

    def word(self, address):
        return struct.unpack('<I', self.mu.mem_read(address, 4))[0]

    def put(self, address, value):
        self.mu.mem_write(address, struct.pack('<I', value))

    def activate(self, base, count, first=()):
        slots = [base + i * STRIDE for i in range(count)]
        assert len(set(first)) == len(first) and set(first) <= set(slots)
        slots = list(first) + [p for p in slots if p not in first]
        for slot, nxt in zip(slots, slots[1:] + [0], strict=True):
            self.put(slot, nxt)
            self.put(slot + 4, 0)
        self.mu.mem_write(POOL, struct.pack('<6I', slots[0], count, count, 0,
                                            base, count * STRIDE))

    def take_native(self):
        task = self.word(POOL)
        if not task:
            return 0
        self.put(POOL, self.word(task))
        self.put(POOL + 8, self.word(POOL + 8) - 1)
        self.put(task + 4, 1)
        return task

    def image(self, task):
        image = self.image_cursor
        self.image_cursor += 0x48
        self.put(image, task)
        return image

    def creation_event(self, name, *args, scope=None):
        return self.peer.call(self.peer.syms['a9photo_ordinary_' + name],
                              self.scope if scope is None else scope, *args)

    def begin(self, take, *, scope=None):
        return self.creation_event('creation_begin', *take, scope=scope)

    def observe(self, site, look=None, *, scope=None, refresh=0):
        self.mu.mem_write(self.site, struct.pack('<8I', *site))
        if look is not None:
            self.mu.mem_write(self.identity, look.encode())
        matched = self.creation_event('snapshot_observed', self.site,
                                      self.identity if look is not None else 0, scope=scope)
        if matched:
            _, _, decision = capture_comparison(site[0] + 0xa0, site[2], *site[6:], refresh=refresh)
            assert self.creation_event('source_observed', *decision, scope=scope)
        return matched

    def acquired(self, task, image, *, frame=FRAME, scope=None, image_task=None):
        if image_task is None:
            image_task = self.word(image) if image else 0
        ticket = self.peer.call(self.peer.syms['a9photo_ordinary_image_acquired'],
                                self.book, self.scope if scope is None else scope,
                                frame, task, stack_words=(image, image_task))
        if ticket: self.acquired_images[task,ticket] = image
        return ticket

    def register(self, task, image, look):
        sequence = look.sequence if look is not None else 17
        take, site = capture_comparison(self.FRAME, task, sequence, sequence)
        assert self.begin(take) and self.observe(site, look)
        return self.acquired(task, image)

    def release_native(self, task, *, registered):
        refs = self.word(task + 4)
        assert refs
        self.put(task + 4, refs - 1)
        before = bytes(self.mu.mem_read(POOL, 0x18))
        next_word = self.word(task)
        # The real integration calls the adapter only on the final branch.
        # Also try it on a nonfinal release here to exercise its guard.
        assert bool(self.call('before_final_return', task)) == (refs == 1 and registered)
        assert bytes(self.mu.mem_read(POOL, 0x18)) == before
        assert self.word(task) == next_word and self.word(task + 4) == refs - 1
        if refs == 1:
            self.put(task, self.word(POOL))
            self.put(POOL, task)
            self.put(POOL + 8, self.word(POOL + 8) + 1)


def check_creation_evidence(pool, task, image, look, *, before_image):
    outer, other = pool.FRAME, pool.FRAME - 0x200
    take, site = capture_comparison(outer, task, 0xAA, 0xAA)
    inner_take, inner_site = capture_comparison(other, task, 0xAA, 0xAA)
    inner_scope = pool.scope + 0x80
    acquire = pool.acquired
    def observe(site, **kwargs):
        return pool.observe(site, look, **kwargs)

    assert not acquire(task, image)  # No observed creation.
    for field in (1, 2, 3, 4, 5):  # live LR, saved task and three saved LRs
        wrong = list(site)
        wrong[field] ^= 4
        assert pool.begin(take) and not observe(wrong)
        assert not acquire(task, image)

    assert pool.begin(take) and pool.begin(inner_take, scope=inner_scope)
    assert not observe(inner_site)
    assert observe(inner_site, scope=inner_scope)
    assert not acquire(task, image, frame=other)  # Inner frame cannot use outer scope.
    assert not acquire(task, image, scope=inner_scope)
    assert not acquire(task, 0, frame=other, scope=inner_scope)
    assert not acquire(task, image, frame=other, scope=inner_scope)
    assert not acquire(task, image)  # Outer never got a comparison.

    # A new take clears even unconsumed evidence at the same frame/task address.
    assert pool.begin(take) and observe(site)
    assert pool.begin(take) and not acquire(task, image)
    assert pool.begin(take) and observe(site)
    assert not pool.begin((take[0], take[1], 0)) and not acquire(task, image)
    assert pool.begin(take) and observe(site)
    assert not pool.begin((take[0], take[1] ^ 4, task)) and not acquire(task, image)

    assert pool.begin(take) and observe(site)
    assert not acquire(task + STRIDE, image) and not acquire(task, image)
    assert pool.begin(take) and observe(site)
    assert not acquire(task, 0xFFFF0000, image_task=0)  # Never dereference an Image address argument.
    assert not acquire(task, image)

    # A captured mismatch remains a mismatch after the live words become equal.
    _, mismatch = capture_comparison(outer, task, 0xAA, 0xBB)
    assert pool.begin(take) and not observe(mismatch)
    pool.put(task + TASK_ID, 0xAA)
    pool.put(SNAPSHOT_ID, 0xAA)
    assert not observe(site) and not acquire(task, image)
    assert not acquire(task, image)

    # Conversely, consume the proven match even after those words diverge.
    assert pool.begin(take) and observe(site)
    before_image()
    pool.put(task + TASK_ID, 0xCC)
    pool.put(SNAPSHOT_ID, 0xDD)
    ticket = acquire(task, image)
    assert ticket and not acquire(task, image)
    return ticket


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


def check_tone_handoff(pool, look, base, host):
    """Same known recipe for both tasks; actual native copy operands select the tone source."""
    from unicorn import arm_const as reg
    from factory_still_task_handoff import TaskHandoff, PAYLOAD_BYTES, make_settings
    from still_send_scope import OrdinarySend
    stock = TaskHandoff()
    sender = OrdinarySend(host)
    pool.activate(base, 6, (base+4*STRIDE, base+5*STRIDE))
    dummy = bytes(PAYLOAD_BYTES)
    stock.stage(dummy)
    stock.publish(look.sequence)
    def take(values, *, refresh=0, observe_tone=True, packet_settings=None):
        task = pool.take_native()
        hi, sh, fade = values
        data = (packet_settings if packet_settings is not None else
                make_settings(dummy, (0, 0, hi & 255, sh & 255, fade, 0, 4, 3, 1), 17))
        stock.stage(data)
        stock.mode_copy(0, 0)
        def observe(stock):
            sp, dest, src = [stock.vm.reg_read(r) for r in
                             (reg.UC_ARM_REG_SP, reg.UC_ARM_REG_R0, reg.UC_ARM_REG_R1)]
            outer = sp + 0x88
            alloc, site = capture_comparison(outer, dest-0x20, look.sequence, look.sequence)
            assert pool.begin(alloc) and pool.observe(site, look, refresh=refresh)
            frames.append(outer)
            if not observe_tone:
                return
            # The two VMs exchange the bytes actually present at the BL.
            # No tone values or destination slot are passed to the observer.
            pool.mu.mem_write(src+0xaf0, stock._read(src+0xaf0, 4))
            event = lambda s, d, p: pool.creation_event('tone_observed', s, d, p)
            assert not event(sp+8,dest,src) and not event(sp,dest+STRIDE,src)
            assert not event(sp,dest,src+4)
            expected = -9 <= hi <= 9 and -9 <= sh <= 9 and fade <= 9 and not refresh
            assert bool(event(sp,dest,src)) == expected
            pool.put(src+0xaf0, 0)
            assert not event(sp,dest,src)  # cannot re-sample even rejected native values
        frames = []
        stock.copy_colors(look.sequence, refresh, task, before_copy=observe)
        pool.mu.mem_write(task+0x20, stock._read(task+0x20, 0x200))
        ticket = pool.acquired(task, pool.image(task), frame=frames[0])
        return ticket, task
    def read(owner, expected):
        ticket, task = owner
        out = pool.book + 0x1010
        guard = bytes(range(9))
        pool.mu.mem_write(out-3, guard)
        got = pool.call('read_tone', ticket, task, out)
        assert bool(got) == (expected is not None)
        middle = guard[3:6] if expected is None else struct.pack('<bbB', *expected)
        assert bytes(pool.mu.mem_read(out-3,9)) == guard[:3]+middle+guard[6:]
    def send_adjustments(values):
        # Use the real Velvia defaults in slot 0. The simulated GUI changes
        # only adjustments; the CP color-table publication must not change.
        defaults = (0,0,0,0,0,4,3,1)
        delta = [v-d for v,d in zip(values,defaults,strict=True)]
        settings = host.scratch + 0x2100
        host.mu.mem_write(settings,struct.pack('<8hHH',*delta,100,0))
        assert host.request(ap.REQ_PREVIEW,look.slot,0,settings) == 0
        at = pool.book+0x1a00
        assert pool.peer.call(pool.peer.syms['a9clut_cp_read_selection'],at)
        assert bytes(pool.mu.mem_read(at,72)) == look.selection()
        packet = sender.run(values,sequence=look.sequence,receive=False)
        received = sender.native.receive(packet)
        assert len(received.writes) == 9
        return received.settings_payload
    va, vb = (1,-9,7,1,-4,6,4,3), (-3,4,-6,9,5,3,2,1)
    a, b = va[1:4], vb[1:4]
    first = take(a,packet_settings=send_adjustments(va))
    second = take(b,packet_settings=send_adjustments(vb))
    read(first,None)
    assert host.request(ap.REQ_OFF) == 0
    stock.stage(dummy)
    stock.mode_copy(0,0)
    for owner, values in ((second,b),(first,a)):
        assert pool.call('bind_st', *owner)
        read(owner,values)
        # Actual task parameter bytes from the full original initializer.
        five = tuple(struct.unpack('<b',pool.mu.mem_read(owner[1]+off,1))[0]
                     for off in (0x13c,0x13d,0x1fd,0x1fe,0x1ff))
        expected = vb if owner == second else va
        assert (five[0], *values, *five[1:]) == expected
    read((first[0],second[1]),None)
    for owner in (first,second):
        pool.release_native(owner[1], registered=True)
        read(owner,None)
    for invalid in ((10,0,0),(0,-10,0),(0,0,10)):
        owner = take(invalid)
        assert pool.call('bind_st', *owner)
        read(owner,None)
        pool.release_native(owner[1],registered=True)
    empty = take((0,0,0))
    assert pool.call('bind_st', *empty)
    read(empty,(0,0,0))
    pool.release_native(empty[1], registered=True)
    skipped = take(a, observe_tone=False)
    assert pool.call('bind_st', *skipped)
    read(skipped,None)
    pool.release_native(skipped[1], registered=True)
    no_ticket, task = take(a, refresh=1)
    assert not no_ticket
    pool.release_native(task,registered=False)
    print('[PASS] Two preview requests for the same Velvia publication: CP batch receipts, full factory '
          'task initialization and tone observer retain both sets of eight values in reverse after Off')


def main(cp_elf=None):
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
    docs.append(json.loads(originals['z-disabled.json']))
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        research_elf = cp_elf or cp.build_cp_elf(tmp, photo_tasks=True)
        peer = cp.CpUnicornHarness(*cp.inspect_elf(research_elf),
                                   synthetic_gamma=True)
        host = APWithCP(*ap.parse_ap_elf(ap.build_ap_m3_elf(tmp)), 0x10000000, originals)
        host.peer = peer
        # Raw research links have not gone through the release pair stamper.
        # Supply a matching identifier while exercising the actual RPC probe.
        id_at = peer.syms['a9clut_cp_build_id']
        build_id = bytes(peer.mu.mem_read(id_at,16))
        if not any(build_id):
            build_id = hashlib.sha256(research_elf.read_bytes()).digest()[:16]
            peer.mu.mem_write(id_at,build_id)
        host.mu.mem_write(host.bias + host.syms['a9clut_expected_cp_id'],build_id)
        peer.call(peer.syms['a9clut_cp_boot_init'])
        assert host.request(ap.REQ_SCAN) == 0
        for i in range(3):
            assert host.request(ap.REQ_IMPORT, i, i) == 0
        book, base = peer.SCRATCH + 0x10000, 0x12345000
        pool = CapturePoolReplay(peer, book, base)
        call = pool.call
        ta, tb, tc, td_disable = base, base+489*STRIDE, base+STRIDE, base+2*STRIDE
        pool.activate(base, 490, (ta, tb, tc, td_disable))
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
        def cc1(ticket, task, look, *, choice=None, no_table=False):
            ctx, out = book+0x1000, book+0x1100
            peer.mu.mem_write(ctx, struct.pack('<III', 0, task+DESC, 0))
            table = book+0x1040
            pool.put(table+8, task+DESC+0x24 if choice is None else choice)
            sentinel = bytes(range(50))
            peer.mu.mem_write(out-2, sentinel + b'ZZ')
            table_arg = 0 if no_table else table
            ok = (call('develop_cc1', ctx, table_arg, out) if ticket is None else
                  peer.call(peer.syms['a9photo_write_cc1'], book, ticket, ctx, table_arg,
                            stack_words=(out,)))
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
        def snapshot_look(slot, sequence=0xAA, *, doc=None, strength=100):
            # Fixture only: capture the publication when constructing this
            # snapshot, never when the Image is delivered.
            status, bank, marker, generation = peer.send_rpc(cp.OP_STATUS, 0x8100 + slot)
            assert status == 0 and marker == 0xC0 + bank and generation
            doc = docs[slot] if doc is None else doc
            look = SnapshotLook(generation, sequence, CP_CAPTURE_ST, bank, strength,
                                bytes.fromhex(doc['payload_sha256']),slot,doc['revision'],
                                uuid.UUID(doc['id']).bytes)
            at = book+0x1a00
            assert peer.call(peer.syms['a9clut_cp_read_selection'],at)
            assert bytes(peer.mu.mem_read(at,72)) == look.selection()
            return look

        def task_selection(ticket, task, expected):
            at = book+0x1a00
            guard = bytes([0xa5])*80
            peer.mu.mem_write(at-4,guard)
            assert call('read_selection',ticket,task,at) == (expected is not None)
            assert bytes(peer.mu.mem_read(at-4,80)) == (
                guard if expected is None else guard[:4]+expected.selection()+guard[-4:])
        def bank_refs(look):
            # cp_engine.h: initialized, active_marker, active_lease, cache.
            cache = peer.syms['g_a9clut_cp'] + 8 + ctypes.sizeof(ap.m1.P6cLease)
            state = cache + look.bank * ctypes.sizeof(ap.m1.P6cBank) + ap.m1.P6cBank.state.offset
            return pool.word(state) >> 1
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
        look_a = snapshot_look(0)
        assert pool.take_native() == ta
        ia = pool.image(ta)
        for invalid in (base-4, base+490*STRIDE):
            assert not pool.register(invalid, pool.image(invalid), look_a)
        assert not pool.begin((pool.FRAME - 0x38, 0x4c2c63, base+2))
        for bad_base, bad_count in ((0xffff0000, 3), (base, 491), (base, 0)):
            pool.put(POOL + 0x10, bad_base)
            pool.put(POOL + 4, bad_count)
            assert not pool.register(ta, ia, look_a)
        pool.put(POOL + 0x10, base)
        pool.put(POOL + 4, 490)
        def switch_to_b():
            select(1)
            peer.mu.mem_write(pool.identity, snapshot_look(1).encode())
        a = check_creation_evidence(pool, ta, ia, look_a, before_image=switch_to_b)
        assert not pool.register(ta, ia, look_a) and not lookup(a, ta)
        look_b = snapshot_look(1)
        assert look_b.sequence == look_a.sequence and look_b.bank != look_a.bank
        assert pool.take_native() == tb
        ib = pool.image(tb)
        assert not pool.register(tb, ia, look_b)
        # The last slot is in range even though the free count has decreased.
        take, site = capture_comparison(pool.FRAME, tb, look_b.sequence, look_b.sequence)
        assert pool.begin(take) and pool.observe(site, look_b)
        assert host.request(ap.REQ_OFF) == 0
        b = pool.acquired(tb, ib)
        assert b and b != a and not call('bind_st', a, tb)
        # Off has dropped the active reference: only publication + task remain.
        assert (bank_refs(look_a), bank_refs(look_b)) == (2, 2)
        assert not lookup(a, ta) and not lookup(b, tb)
        grid_source(a, ta)
        grid_source(b, tb)
        assert not lookup(a, tb) and not lookup(b, ta)
        assert not call('lookup', a, ta+0x341c)
        # Both ordinary objects are classified only now, after Off. Neither
        # late ST decision can consult the current menu choice.
        assert call('bind_st', b, tb) and call('bind_st', a, ta)
        assert (bank_refs(look_a), bank_refs(look_b)) == (2, 2)
        # A second task sharing A is cancelled before its ST classification.
        cancel = pool.take_native()
        assert pool.register(cancel, pool.image(cancel), look_a)
        assert bank_refs(look_a) == 3
        pool.release_native(cancel, registered=True)
        assert not call('before_final_return', cancel) and bank_refs(look_a) == 2
        # Even a supplied qualifying event cannot override the task's own
        # native mode and color space. Changing those bytes later is not a
        # second qualification for the same occupation.
        for mode, space in ((0x14,0), (0xff,0), (0,3), (0,2), (0x100,1)):
            temp = pool.take_native()
            ticket = pool.register(temp, pool.image(temp), look_a)
            assert ticket
            pool.put(temp + 0x138, mode)
            pool.put(temp + 0x144, space)
            assert not call('bind_st', ticket, temp), (mode, space)
            pool.put(temp + 0x138, 0)
            pool.put(temp + 0x144, 1)
            assert not call('bind_st', ticket, temp) and not lookup(ticket, temp)
            assert bank_refs(look_a) == 3
            pool.release_native(temp, registered=True)
            assert bank_refs(look_a) == 2
        temp = pool.take_native()
        ticket = pool.register(temp, pool.image(temp), look_a)
        assert ticket and call('bind_st', ticket, temp) and lookup(ticket, temp)
        pool.release_native(temp, registered=True)
        print('[PASS] Task-local FL3, special/unknown modes and nonordinary color spaces veto binding; '
              'each veto survives byte changes and releases its pin on final return')
        # Both tasks are still live. B[2] names the other task's real choice
        # record while A[1] and the ticket continue naming the first task.
        for ticket in (a, None):
            cc1(ticket, ta, None, choice=tb+DESC+0x24)
            cc1(ticket, ta, None, choice=0)
            cc1(ticket, ta, None, no_table=True)
        assert not call('bind_st', a, ta)
        # A copied task can use the same pool, with refcount 1 and matching
        # bytes. Its creation does not reach the ordinary continuation.
        assert pool.take_native() == tc
        pool.image(tc)
        pool.put(tc + 0x138, pool.word(ta + 0x138))
        assert not call('bind_st', a, tc)
        cc1(None, tc, None)
        grid_source(None, tc)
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
        grid_source(a, tb)
        grid_source(a, ta, null_ctx=True)
        grid_source(a, ta, null_out=True)
        grid_source(0, ta)
        pool.put(ta + 4, 2)  # replay a native additional reference
        pool.release_native(ta, registered=True)
        assert pool.word(ta + 4) == 1 and lookup(a, ta)
        assert bank_refs(look_a) == 2
        cc1(None, ta, looks[0])
        pool.release_native(ta, registered=True)
        assert not lookup(a, ta) and not call('before_final_return', ta)
        assert (bank_refs(look_a), bank_refs(look_b)) == (1, 2)
        cc1(None, ta, None)
        grid_source(None, ta)
        matrix(None, ta, None, [1536]*3, 0)
        for invalid in (ta+4, base-STRIDE, base+490*STRIDE, -DESC):
            grid_source(None, invalid)
        # Reuse the exact address first for a derived Image: no adapter call,
        # no inherited recipe even with the previous task's data still there.
        assert pool.take_native() == ta
        pool.image(ta)
        cc1(None, ta, None)
        pqd(a, ta+0x20, False)
        pool.release_native(ta, registered=False)
        # A successful Image with a refreshed-looking field but failed source
        # comparison may not create a record either, even with a look active.
        select(0)
        assert pool.take_native() == ta
        mismatch = pool.image(ta)
        pool.put(ta + 0x138, 0)
        take, site = capture_comparison(pool.FRAME, ta, 17, 18)
        assert pool.begin(take) and not pool.observe(site, replace(look_a, sequence=18))
        assert not pool.acquired(ta, mismatch)
        cc1(None, ta, None)
        assert not call('bind_st', a, ta)
        pool.release_native(ta, registered=False)
        assert host.request(ap.REQ_OFF) == 0
        assert pool.take_native() == ta
        off_image = pool.image(ta)
        take, site = capture_comparison(pool.FRAME, ta, look_b.sequence, look_b.sequence)
        assert pool.begin(take) and pool.observe(site)
        select(1)
        assert not pool.observe(site, look_b) and not pool.acquired(ta, off_image)
        assert not pool.acquired(ta, off_image)
        for wrong in (
            None,
            replace(look_b, snapshot_kind=0),
            replace(look_b, snapshot_kind=1),  # the AP source kind is not a CP capture
            replace(look_b, snapshot_kind=2),
            replace(look_b, snapshot_kind=0x43505354),  # legacy 56-byte snapshot
            replace(look_b, sequence=look_b.sequence + 1),
            replace(look_b, bank=63),
            replace(look_b, generation=0),
            replace(look_b, generation=look_b.generation + 1),
            replace(look_b, sha=look_a.sha),
            replace(look_b, sha=look_b.sha[:-1] + bytes([look_b.sha[-1] ^ 1])),
            replace(look_b, strength=look_b.strength - 1),
            replace(look_b, slot=16),
            replace(look_b, revision=0),
            replace(look_b, revision=look_b.revision+1),
            replace(look_b, uuid=look_a.uuid),
        ):
            assert pool.begin(take) and pool.observe(site, wrong)
            assert not pool.observe(site, look_b)
            ticket = pool.acquired(ta, off_image)
            assert not ticket
            cc1(None, ta, None)
            grid_source(None, ta)
            matrix(None, ta, None, [1536]*3, 0)
            pqd(ticket, ta+0x20, False)
        assert not call('bind_st', a, ta) and not call('before_final_return', ta)
        check_payload(peer, lookup(b, tb), looks[1])
        pool.release_native(ta, registered=False)
        # Capture A before the switch, then start a fresh native task while
        # B is active. A and B deliberately use the same sequence value.
        select(0)
        delayed_look = snapshot_look(0, look_b.sequence)
        select(1)
        assert pool.take_native() == ta
        delayed = pool.register(ta, pool.image(ta), delayed_look)
        assert delayed and call('bind_st', delayed, ta)
        check_payload(peer, lookup(delayed, ta), looks[0])
        select(2)
        assert pool.take_native() == td_disable
        disabled = pool.register(td_disable, pool.image(td_disable), snapshot_look(2))
        assert disabled
        grid_source(disabled, td_disable)
        select(0)
        assert call('bind_st', disabled, td_disable) and lookup(disabled, td_disable)
        grid_source(disabled, td_disable, 0)
        grid_source(None, td_disable, 0)
        grid_source(disabled, tb)
        for task, registered in ((ta, True), (tc, False), (tb, True), (td_disable, True)):
            pool.release_native(task, registered=registered)
        assert pool.word(POOL + 8) == 490 and not lookup(b, tb)
        pool.activate(base, 2)
        assert pool.take_native() == ta
        select(1)  # original A address is now a new native owner of Velvia
        grid_source(None, ta)
        newer = pool.register(ta, pool.image(ta), snapshot_look(1))
        assert newer not in (0, a) and call('bind_st', newer, ta)
        assert not lookup(a, ta)
        check_payload(peer, lookup(newer, ta), looks[1])
        cc1(None, ta, looks[1])
        matrix(None, ta, looks[1], [1024,2048,1536], 7)
        grid_source(None, ta, lookup(newer, ta) + ap.m1.BankPayload.photo_grid.offset)
        grid_source(a, ta)
        grid_source(newer, ta, lookup(newer, ta) + ap.m1.BankPayload.photo_grid.offset)
        pool.release_native(ta, registered=True)
        # Last allowed serial may be used once. Even a pool relocation cannot
        # make any prior ticket valid through arithmetic wraparound.
        peer.mu.mem_write(book + 8, struct.pack('<I', (0x7fffff-1) << 8))
        assert pool.take_native() == ta
        last = pool.register(ta, pool.image(ta), look_b)
        assert last and call('bind_st', last, ta)
        pool.release_native(ta, registered=True)
        pool.activate(base+STRIDE, 2)
        assert pool.take_native() == tc
        assert not pool.register(tc, pool.image(tc), look_b)
        assert not lookup(last, base+STRIDE)
        # Image pool exhaustion returns NULL without proven task cleanup.
        # Use the other slot, whose serial is not exhausted, and leave its
        # allocation outstanding instead of fabricating a release.
        assert pool.take_native() == td_disable
        assert not pool.register(td_disable, 0, look_b)
        assert not pool.acquired(td_disable, pool.image(td_disable))
        assert pool.word(td_disable + 4) == 1
        assert not call('before_final_return', td_disable)
        assert not lookup(disabled, td_disable)
        cc1(None, td_disable, None)
        assert pool.take_native() == 0 and pool.word(POOL + 8) == 0
        pool.release_native(tc, registered=False)
        # Both fixture snapshots refer to one immutable publication. Move
        # its JSON to slot 15, replace slot 0 with another recipe, then ask
        # the two still-held owners for their selections after global Off.
        first, second = base+4*STRIDE, base+5*STRIDE
        pool.activate(base,6,(first,second))
        select(0)
        early = snapshot_look(0)
        assert pool.take_native() == first
        one = pool.register(first,pool.image(first),early)
        assert one
        task_selection(one,first,None)
        select(1)
        assert host.request(ap.REQ_DELETE,0,1) == 0
        assert host.request(ap.REQ_SCAN) == 0
        assert host.request(ap.REQ_IMPORT,15,0) == 0
        select(15)
        later = snapshot_look(15,doc=docs[0])
        assert later == replace(early,slot=15)
        assert not pool.register(first,pool.image(first),later)
        assert pool.take_native() == second
        two = pool.register(second,pool.image(second),later)
        assert two and two != one
        assert host.request(ap.REQ_DELETE,0,1<<1) == 0
        assert host.request(ap.REQ_SCAN) == 0
        assert host.request(ap.REQ_IMPORT,0,1) == 0
        select(0)
        assert snapshot_look(0,doc=docs[1]).uuid != early.uuid
        assert host.request(ap.REQ_OFF) == 0
        assert call('bind_st',two,second) and call('bind_st',one,first)
        task_selection(two,second,later)
        task_selection(one,first,early)
        task_selection(one,second,None)
        assert bank_refs(early) == 3
        pool.release_native(first,registered=True)
        task_selection(one,first,None)
        task_selection(two,second,later)
        assert bank_refs(early) == 2
        select(0)
        replacement = snapshot_look(0,doc=docs[1])
        assert pool.take_native() == first
        three = pool.register(first,pool.image(first),replacement)
        assert three and three != one and call('bind_st',three,first)
        task_selection(one,first,None)
        task_selection(three,first,replacement)
        task_selection(two,second,later)
        pool.release_native(first,registered=True)
        assert host.request(ap.REQ_OFF) == 0
        pool.release_native(second,registered=True)
        task_selection(two,second,None)
        assert bank_refs(early) == 1
        # Slot 0 now holds Velvia. Freeze all ten strengths and develop in
        # reverse after Off. No per-reader look/ticket is supplied to CC1.
        # Lower indices were deliberately retired or exhausted above.
        pool.activate(base,14,tuple(base+i*STRIDE for i in range(4,14)))
        held = []
        for strength in range(10,101,10):
            settings = host.scratch+0x2100
            host.mu.mem_write(settings,struct.pack('<8hHH',*([0]*8),strength,0))
            assert host.request(ap.REQ_PREVIEW,0,settings=settings) == 0
            choice = snapshot_look(0,doc=docs[1],strength=strength)
            task = pool.take_native()
            ref = pool.register(task,pool.image(task),choice)
            assert ref and call('bind_st',ref,task)
            held.append((choice,task,ref))
        assert host.request(ap.REQ_OFF) == 0
        observation, matrix_observations = stock_color_observations()
        for choice,task,ref in reversed(held):
            task_selection(ref,task,choice)
            check_observed_cc1(peer,book,task,looks[1]['photo'][:48],choice.strength,observation)
            for matrix_observation in matrix_observations:
                check_observed_matrix(peer,book,task,looks[1]['photo'][48:624],choice.strength,matrix_observation)
            if choice.strength not in (30,80):
                pool.release_native(task,registered=True)
                continue
            assert not lookup(ref,task)
            pqd(ref,task+0x20,False)
            cc1(None,task,None)
            matrix(None,task,None,[1536]*3,0)
            ep = peer.call(peer.syms['a9clut_cp_bank_endpoint'],choice.bank)
            assert ep
            grid = grid_source(None,task,ep + ap.m1.BankPayload.photo_grid.offset)
            raw = struct.unpack('1215b',looks[1]['grids']['photo'])
            scaled = bytes((((abs(x)*choice.strength+50)//100)*(1 if x>=0 else -1)) & 255 for x in raw)
            assert bytes(peer.mu.mem_read(grid,len(scaled))) == scaled
            check_direct_photo_gamma(peer,book,task,ref,docs[1],choice.strength)
            pool.release_native(task,registered=True)
            task_selection(ref,task,None)
            grid_source(None,task)
        select(0)
        check_tone_handoff(pool, snapshot_look(0,doc=docs[1]), base, host)
    print('[PASS] Same-bank ACROS owners read slots 15 and 0 in reverse after replacement and Off; '
          'wrong, pending and retired owners have no readback')
    print('[PASS] ACROS / Velvia / Off: interleaved owners retain matrix and grid, write their own '
          '24 CC1 values and supply 28 native direct Gamma results; stale/unclassified owners use no look')
    print('[PASS] Four A9 factory Copy3DLUT runs: 405 words each match the A7 table and raw JSON, '
          'including negative values, both guards, and explicit bound grid disablement')
    print('[PASS] Native layout: final release clears before reuse; copied tasks, failed Image '
          'creation and failed snapshot comparison do not acquire a recipe')
    print('[PASS] Factory CMP inputs and saved frame provenance: reject wrong frames, consume '
          'once and keep the historical result after native memory changes')
    print('[PASS] Snapshot look: A survives selection of B before creation or Image; B survives Off; '
          'Off, missing, non-ST and mismatched identities never use the active look')


def stock_color_observations():
    import factory_still_color_base as factory
    template = factory.TEMPLATE.read_bytes()
    assert hashlib.sha256(template).hexdigest() == factory.CN2_SHA256
    stock = factory.Replay(template, factory.read_cp_ranges(factory.STOCK_CP))
    stock.build()
    stock.dispatch_case0()
    assert stock.select(0) == stock.cc1_entry() == 0
    addr = stock.reg('r0')
    stock.regs(lr=factory.STOP | 1)
    stock.reads.clear()
    stock.run(0x7AB8B4, factory.STOP)
    row = factory.CC1_BANK + 0x1250
    assert all((row+2*i,2) in stock.reads for i in range(24))
    raw = bytes(stock.vm.mem_read(row,48))
    expanded = bytes(stock.vm.mem_read(addr,48))
    diagonal=(1024,1536,2048)
    stock.write(stock.word(stock.a+4)+0x1a0,struct.pack('<3H',*diagonal))
    return (raw,expanded),[observe_matrix(stock,factory,diagonal,mode) for mode in (0,0x23)]


def observe_matrix(stock, factory, diagonal, mode):
    matrices=[]
    for group in range(16):
        stock.matrix_entry(group)
        addr=stock.reg('r0')
        stock.regs(lr=factory.STOP|1,r3=mode)
        stock.run(0x7ab662,0x7ab6cc)
        actual,resolved,*d=struct.unpack('<5I',stock.vm.mem_read(stock.reg('sp'),20))
        assert actual==group and tuple(d)==diagonal
        stock.reads.clear()
        stock.run(0x7ab6cc,factory.STOP)
        reads={a for a,n in stock.reads if n==2}
        if group==0:
            family=min(reads)
            family_id=resolved
            assert (resolved,family)=={0:(0,0x01832a30),0x23:(0x23,0x01838ac0)}[mode]
        assert family_id==resolved
        groups=16 if resolved<32 else 1
        assert reads=={family+2*((e*groups+group%groups)*6+i) for e in range(3) for i in range(6)}
        matrices.append(bytes(stock.vm.mem_read(addr,54)))
    return bytes(stock.vm.mem_read(family,groups*36)),matrices,diagonal,family_id


def check_observed_matrix(peer, book, task, authored, strength, observation, *, work=None):
    family, observed, diagonal, family_id = observation
    terms=len(family)//2
    src=struct.unpack(f'<{terms}h',family)
    if terms==18:
        src=tuple(v for k in range(3) for group in range(16) for v in src[k*6:k*6+6])
    authored = struct.unpack('<288h',authored)
    nums = [p*(100-strength)+q*strength for p,q in zip(src,authored,strict=True)]
    mixed = [(1 if n>=0 else -1)*((abs(n)+50)//100) for n in nums]
    a,e,arg,out=((book if work is None else work)+n for n in (0x5400,0x5700,0x5750,0x5780))
    m=peer.mu
    f=peer.SCRATCH+0x20000-len(family)  # an overread would cross the mapped region
    m.mem_write(a,struct.pack('<II',0,task+DESC))
    m.mem_write(task+DESC+0x1a0,struct.pack('<3H',*diagonal))
    m.mem_write(f,family)
    m.mem_write(arg,struct.pack('<4I',f,e,family_id,terms))
    def apply(group):
        return peer.call(peer.syms['a9photo_develop_observed_matrix'],book,a,group,arg,stack_words=(out,))
    guard=b'\xa5'*58
    for group in range(16):
        m.mem_write(e,observed[group])
        m.mem_write(out-2,guard)
        assert apply(group)
        rows=[mixed[(16*k+group)*6:(16*k+group+1)*6] for k in range(3)]
        wanted=sum((list(ap.m1.native_codec.expand_matrix(row,diagonal)) for row in rows),[])
        assert bytes(m.mem_read(out-2,58))==guard[:2]+struct.pack('<27h',*wanted)+guard[-2:]
    m.mem_write(out-2,guard)
    m.mem_write(e+52,bytes([observed[-1][52]^1]))
    assert not apply(15) and bytes(m.mem_read(out-2,58))==guard
    m.mem_write(e,observed[-1])
    m.mem_write(arg+12,struct.pack('<I',18 if terms==288 else 288))
    assert not apply(15) and bytes(m.mem_read(out-2,58))==guard
    print(f'[PASS] Held photo {strength}%: native family {family_id} ({terms} terms), 432 matrix values match')


def check_observed_cc1(peer, book, task, author, strength, observation, *, work=None):
    raw,expanded = observation
    src = struct.unpack('<24h',raw)
    target = struct.unpack('<24h',author)
    # This ordinary stock case has zero dynamic correction.
    assert struct.unpack('<24h',expanded) == tuple(src[i%8]+(src[i] if i>=8 else 0) for i in range(24))
    a,b,r,d,e,arg,out = ((book if work is None else work)+n for n in (0x5000,0x5020,0x5080,0x5100,0x5140,0x5180,0x5200))
    m = peer.mu
    m.mem_write(a,struct.pack('<II',0,task+DESC))
    m.mem_write(b,struct.pack('<III',0,0,task+DESC+0x24))
    m.mem_write(r,raw)
    m.mem_write(d,bytes(16))
    m.mem_write(e,expanded)
    m.mem_write(arg,struct.pack('<III',r,d,e))
    def apply():
        return peer.call(peer.syms['a9photo_develop_observed_cc1'],book,a,b,arg,stack_words=(out,))
    fill = b'\xa5'*52
    m.mem_write(out-2,fill)
    assert apply()
    nums = [v*(100-strength)+w*strength for v,w in zip(src,target,strict=True)]
    mixed = [(1 if n>=0 else -1)*((abs(n)+50)//100) for n in nums]
    expected = [mixed[i%8]+(mixed[i] if i>=8 else 0) for i in range(24)]
    assert bytes(m.mem_read(out-2,52)) == fill[:2]+struct.pack('<24h',*expected)+fill[-2:]
    m.mem_write(out-2,fill)
    m.mem_write(e+46,bytes([expanded[46]^1]))
    assert not apply() and bytes(m.mem_read(out-2,52)) == fill
    print(f'[PASS] Held photo {strength}%: stock main CC1 observation -> 24 mixed halfwords; stale output rejected')


def check_direct_photo_gamma(peer, book, task, ticket, doc, strength, *, work=None):
    from test_calibrated_strength import expected_gamma
    # One explicitly supplied native weak endpoint. Photo column is the
    # request, not the column from which stock eventually found a record.
    from factory_still_task_handoff import STOCK, BASE
    row = json.loads((ROOT/'docs/cn2-mode0-color-candidates.json').read_text())['gamma'][0]
    with STOCK.open('rb') as f:
        va = row['record_va']
        f.seek((int(va,0) if isinstance(va,str) else va)-BASE)
        stock = f.read(576)
    assert hashlib.sha256(stock[:572]).hexdigest() == row['sha256_first_572']
    record, y, seg, inp, out = ((book if work is None else work)+n for n in (0x4000,0x4300,0x4600,0x4640,0x4800))
    mem = peer.mu
    mem.mem_write(record, stock)
    mem.mem_write(y, stock[:516])
    divisions = struct.pack('<12I', *stock[516:528])
    mem.mem_write(seg, divisions)
    def invoke(column, owner=task):
        mem.mem_write(inp,struct.pack('<4I',record,y,seg,column))
        return peer.call(peer.syms['a9photo_direct_gamma'],book,ticket,owner,inp,stack_words=(out,))
    curves = doc['parameters']['photo']['gamma']['records']
    for i,curve in enumerate(curves):
        assert invoke(i)
        mixed = expected_gamma(curve,row['y'],row['divisions'],strength)
        assert bytes(mem.mem_read(out,516)) == struct.pack('<129I',*mixed)
        assert bytes(mem.mem_read(out+576,48)) == struct.pack('<12I',*curve[516:528])
    before = bytes(mem.mem_read(out,624))
    assert not invoke(0,task+STRIDE) and not invoke(7)
    mem.mem_write(seg,struct.pack('<I',256+stock[516]))
    assert not invoke(0)
    mem.mem_write(seg,divisions)
    mem.mem_write(y+4,bytes(b^1 for b in stock[4:8]))
    assert not invoke(0)
    assert bytes(mem.mem_read(out,624)) == before


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cp-elf', type=Path, help='replay an existing photo-task research link')
    main(parser.parse_args().cp_elf)
