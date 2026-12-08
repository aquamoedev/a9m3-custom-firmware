"""Offline checks for the AP-only storage profile; no camera access."""
import ctypes
import json
import tempfile
import struct
import sys
from pathlib import Path
import test_a9clut_ap_unicorn as base
from unicorn import arm64_const as reg

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build_a9m3_combined as b

class Harness(base.ApUnicornHarness):
    seconds = 100
    fail_alloc = False
    def _on_svc(self, mu, num, data):
        if mu.reg_read(reg.UC_ARM64_REG_X8) == 113:
            mu.mem_write(mu.reg_read(reg.UC_ARM64_REG_X1), struct.pack('<qq', self.seconds, 0))
            mu.reg_write(reg.UC_ARM64_REG_X0, 0)
        elif (mu.reg_read(reg.UC_ARM64_REG_X8) == 56 and mu.reg_read(reg.UC_ARM64_REG_X2) & 3
              and self._read_cstr(mu.reg_read(reg.UC_ARM64_REG_X1)).endswith(('IDX0.BIN', 'IDX1.BIN'))):
            self.index_writes = getattr(self, 'index_writes', 0) + 1
            if getattr(self, 'reject_index', False) or self.index_writes == getattr(self, 'reject_write_number', 0):
                mu.reg_write(reg.UC_ARM64_REG_X0, (-5) & 0xffffffffffffffff)
            else: super()._on_svc(mu, num, data)
        else: super()._on_svc(mu, num, data)

    def _on_code(self, mu, addr, size, data):
        name = self.stubs.get(addr)
        if name == 'exec_infra_cmd': raise AssertionError('unexpected private CP command')
        if name == 'malloc' and self.fail_alloc:
            mu.reg_write(reg.UC_ARM64_REG_X0, 0)
            return
        super()._on_code(mu, addr, size, data)

    def submit(self, kind, slot=0, arg=0):
        return self.call('a9clut_worker_submit', kind, slot, arg, 0, 0)

    def poll(self, ticket):
        p = self.scratch + 32
        waiting = self.call('a9clut_library_poll', ticket, p)
        if waiting: return 'waiting'
        return struct.unpack('<i', self.mu.mem_read(p, 4))[0]

    def callback(self, obj, index):
        vt, = struct.unpack('<Q', self.mu.mem_read(obj, 8))
        ptr, = struct.unpack('<Q', self.mu.mem_read(vt + 8 * index, 8))
        self.syms['__job_method'] = ptr - self.bias
        self.call('__job_method', obj)


def test_image(out):
    raw = (out/'lib/appFw.so').read_bytes()
    sound = (ROOT/'output/a9m3-custom-sounds/lib/appFw.so').read_bytes()
    info = json.loads((out/'build-manifest.json').read_text())
    assert info['cp_image'] is None and not info['live_lut']
    scalar = info.get('native_still_controls',False)
    if scalar:
        from test_a9clut_uxc import records
        banks=list((out/'share/app').glob('*.uxc'))
        assert len(banks)==68
        for bank in banks:
            fields=records(bank.read_bytes())
            assert fields[0x1e00ab50] == bytes((36,123,118,49,125)), bank.name  # placeholder v1
            assert any(token in fields[0x1e00ab61].decode() for token in ('不应用','not applied','no LUT'))
            if info.get('native_scalar_strength'):
                assert 'ST' in fields[0x1e00ab61].decode()
                assert fields[0x1e00ab66].decode().strip('\0') in ('Adjustment strength','微调强度')
    # Compare final bytes with the pre-LUT AP, including the dynamic relocation addends.
    for va in (0x32C9994, 0x32C79D4, *(() if scalar else (0x31C9590,0x1903C84,0x1F60FBC,0x1F61A4C,0x1F61B94,0x1EC4598,0x1EC4F34))):
        assert raw[va:va+4] == sound[va:va+4], hex(va)
    slots = (0x5494AA8, 0x5459268, 0x5435C60, 0x5435CC8)
    def values(img):
        n, = struct.unpack_from('<Q', img, next(i+8 for i in range(b.STOCK_DYNAMIC_OFF, b.STOCK_DYNAMIC_OFF+b.STOCK_DYNAMIC_SZ,16) if struct.unpack_from('<q',img,i)[0] == b.DT_RELASZ))
        return {addr: (add,struct.unpack_from('<Q',img,b.va_to_file_off(addr))[0]) for addr,typ,add in struct.iter_unpack('<QQq',memoryview(img)[b.STOCK_RELA_OFF:b.STOCK_RELA_OFF+n]) if addr in slots}
    actual, baseline = values(raw), values(sound)
    assert len(actual)==len(baseline)==4
    if scalar:
        assert actual[slots[0]]==baseline[slots[0]] and actual[slots[1]]==baseline[slots[1]]
        for addr,key in zip(slots[2:],("clut_c6_dispatch","clut_c7_dispatch")):
            v=int(info['appFw']['symbols'][key],16)
            assert actual[addr]==(v,v)
        sym=int(info['appFw']['symbols']['clut_enter_still'],16)
        assert raw[0x31C9590:0x31C9594]==b.encode_arm64_b(0x31C9590,sym,True)
    else:
        assert actual==baseline
    sub = b.CLUT_RW_OFF + int(info['appFw']['symbols']['clut_manage_subpage'],16) - b.CLUT_RW_VA
    assert struct.unpack_from('<I',raw,sub+0x5c)[0] == (3 if scalar else 2)
    assert tuple(struct.unpack_from('<Q',raw,sub+o)[0] for o in (0x68,0x78,0x88)) == ((0x5a4,0x5a5,0x5a6) if scalar else (0x5a5,0x5a6,0))


def run(bias):
    secs, syms, relocs = base.parse_ap_elf(b.CLUT_DIR/'ap/a9clut_library.elf')
    sample = base.m1.look_v2.encode(base.m1.make_valid_look(with_grid=True, name='Local'))
    h = Harness(secs, syms, relocs, bias, {'01.json':sample})
    h.mock_manager = 0
    h.call('a9clut_hook_power_resume')
    assert not h.registered_jobs and not h.internal_fs
    # Rejecting or canceling a job before it runs must leave a cold library unopened.
    assert h.poll(h.submit(base.REQ_SCAN)) == -1403  # no manager
    h.mock_manager = h.scratch + 8192
    h.fail_alloc = True
    assert h.poll(h.submit(base.REQ_SCAN)) == -1403
    h.fail_alloc = False
    for cancel_cb in (3,4):
        t = h.submit(base.REQ_SCAN); job = h.registered_jobs[-1][1]; h.callback(job,cancel_cb)
        assert h.poll(t) == -1410
        h.callback(job,1)
    late = h.submit(base.REQ_SCAN); old_job = h.registered_jobs[-1][1]; h.seconds += 16
    assert h.poll(late) == -1410
    state = h.call('a9clut_ap_get_state')
    assert bytes(h.mu.mem_read(state,4)) == bytes(4)
    for kind,arg in ((base.REQ_SCAN,0),(base.REQ_IMPORT,0),(base.REQ_DELETE,0xffff)):
        t = h.submit(kind,0,arg); job = h.registered_jobs[-1][1]
        assert h.poll(t) == 'waiting' and h.submit(base.REQ_DELETE,0,1) == 0
        if kind == base.REQ_SCAN:
            h.callback(old_job,2); h.callback(old_job,1); assert h.poll(t) == 'waiting'
        h.callback(job,2); assert h.poll(t) == 0; h.callback(job,1)
        path = '/setting/clut/looks/L00.JSON'
        if kind == base.REQ_IMPORT: assert h.internal_fs[path] == sample
        if kind == base.REQ_DELETE: assert path not in h.internal_fs
    assert h.request(base.REQ_SCAN) == h.request(base.REQ_IMPORT, 0) == 0
    # The progress page may disappear before it polls. A delayed scheduler
    # callback must not execute a stale clear-all against saved originals.
    cold = Harness(secs, syms, relocs, bias, {'01.json':sample})
    cold.internal_fs = dict(h.internal_fs)
    old = cold.submit(base.REQ_DELETE, 0, 0xffff)
    assert old and len(cold.registered_jobs) == 1
    cold.seconds += 16
    cold.callback(cold.registered_jobs[0][1], 2)
    assert cold.poll(old) == -1410 and cold.internal_fs == h.internal_fs, 'expired clear-all changed the library'
    assert bytes(cold.mu.mem_read(cold.call('a9clut_ap_get_state'),4)) == bytes(4)
    h.reject_index = True
    assert h.request(base.REQ_DELETE, 0, 1) == -1412
    h.reject_index = False
    assert h.request(base.REQ_SCAN) == 0 and h.internal_fs[path] == sample
    assert h.request(base.REQ_DELETE, 0, 1) == 0 and path not in h.internal_fs
    assert h.submit(base.REQ_BOOT_RESTORE) == h.submit(base.REQ_PREVIEW) == h.submit(base.REQ_COMMIT) == 0
    assert not h.rpc_log

def check_saved_selection_delete(full, local, bias):
    sample = base.m1.look_v2.encode(base.m1.make_valid_look(name='Saved'))
    seed = base.ApUnicornHarness(*full, bias, {'01.json':sample})
    assert seed.request(base.REQ_SCAN) == seed.request(base.REQ_IMPORT, 0) == seed.request(base.REQ_COMMIT, 0) == 0
    def reopen(files):
        h = Harness(*local, bias, {})
        h.internal_fs = dict(files)
        assert h.call('a9clut_ap_backend_init') == 0
        return h
    def snapshot(h):
        assert h.call('a9clut_ap_get_snapshot', h.scratch) == 0
        typ = base.m1.P4lSnapshot
        return typ.from_buffer_copy(h.mu.mem_read(h.scratch, ctypes.sizeof(typ)))
    saved = dict(seed.internal_fs)
    for fail, result in ((1, -1412), (2, 0)):
        h = reopen(saved)
        before = snapshot(h)
        assert (before.mask, before.committed_slot, before.pin_mask) == (1, 0, 1)
        h.index_writes = 0
        h.reject_write_number = fail
        assert h.request(base.REQ_DELETE, 0, 0xffff) == result
        assert h.index_writes == 1 and not h.rpc_log
        checked = reopen(h.internal_fs)
        after = snapshot(checked)
        if fail == 1:
            assert bytes(after) == bytes(before)
            assert checked.internal_fs['/setting/clut/looks/L00.JSON'] == sample
        else:
            assert (after.mask, after.committed_slot, after.pin_mask) == (0, 16, 0)
            assert after.generation == before.generation + 1
            assert '/setting/clut/looks/L00.JSON' not in checked.internal_fs

if __name__ == '__main__':
    test_image(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT/'output/a9m3-ap-library')
    with tempfile.TemporaryDirectory() as tmp:
        full = base.parse_ap_elf(base.build_ap_m3_elf(Path(tmp)))
        local = base.parse_ap_elf(b.CLUT_DIR/'ap/a9clut_library.elf')
        for base_addr in (0x10000000,0x40000000):
            run(base_addr)
            check_saved_selection_delete(full, local, base_addr)
    print('PASS: final AP hooks and relocation addends; two-base storage replay, CP isolation, cancellation, late callbacks and scheduling failures')
