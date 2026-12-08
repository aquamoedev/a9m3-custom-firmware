"""Offline AP -> CP color payload integration. No firmware image or camera I/O.

Only delivery of private messages is simulated. Exercise production selection,
configuration storage, request/reply, bank publication and CP color functions.
This does not simulate the two native Creative Look packet builders or the ISP.
"""
from pathlib import Path
import ctypes
import hashlib
import _ctypes
from contextlib import ExitStack
import struct
import tempfile

import test_a9clut_ap_unicorn as ap
import test_a9clut_cp_unicorn as cp


class APWithCP(ap.ApUnicornHarness):
    def _on_svc(self, mu, intno, data):
        rd = mu.reg_read
        if getattr(self, 'fail_index', False) and rd(ap.A64.UC_ARM64_REG_X8) == 56:
            path = self._read_cstr(rd(ap.A64.UC_ARM64_REG_X1))
            if (rd(ap.A64.UC_ARM64_REG_X2) & 3) and path.rsplit('/', 1)[-1] in ('IDX0.BIN', 'IDX1.BIN'):
                mu.reg_write(ap.A64.UC_ARM64_REG_X0, (-5) & 0xffffffffffffffff)
                return
        if getattr(self, 'fail_dirsync', False) and rd(ap.A64.UC_ARM64_REG_X8) == 82:
            if self.fds[rd(ap.A64.UC_ARM64_REG_X0)]['dir']:
                mu.reg_write(ap.A64.UC_ARM64_REG_X0, (-5) & 0xffffffffffffffff)
                return
        return super()._on_svc(mu, intno, data)

    def _on_code(self, mu, addr, size, data):
        if self.stubs.get(addr) != 'exec_infra_cmd':
            return super()._on_code(mu, addr, size, data)
        regs = ap.A64
        rd = mu.reg_read
        if getattr(self,'observe_native_still_send',False):
            assert rd(regs.UC_ARM64_REG_X3)==0 and rd(regs.UC_ARM64_REG_X2)==0xa50
            mu.emu_stop()
            return
        assert rd(regs.UC_ARM64_REG_X0) == 0x90030001
        assert rd(regs.UC_ARM64_REG_X3) == (0 if self.async_reply else cp.A9CLUT_IPC_API_ID)
        raw = bytes(mu.mem_read(rd(regs.UC_ARM64_REG_X1), rd(regs.UC_ARM64_REG_X2)))
        family = ap.operation_family(raw[1])
        self.rpc_log.append(family)
        if raw[1] == cp.OP_OFF and getattr(self, 'drop_off', False):
            return  # No delivery and no ACK; leave the actual peer running.
        peer = self.peer
        peer.receive_ipc(raw)
        if self.async_reply and getattr(peer, 'reply_fault', None) in ('alloc', 'send'):
            # Production CP consumed the request but could not return a frame.
            # Do not manufacture an AP mailbox receipt for the simulated transport.
            assert not peer.replies and not peer.reply_owned and not self.have_ack
            assert rd(regs.UC_ARM64_REG_X4) == rd(regs.UC_ARM64_REG_X5) == 0
            return
        assert len(peer.replies) == 1
        dst, reply = peer.replies[0]
        assert dst == 0x80020002 and len(reply) == 32
        if self.async_reply:
            assert rd(regs.UC_ARM64_REG_X4) == rd(regs.UC_ARM64_REG_X5) == 0
        else:
            assert len(reply) == rd(regs.UC_ARM64_REG_X5)
        if family == getattr(self, 'lose_reply_op', None):
            return  # the peer processed the request; the AP did not see the reply
        if family == getattr(self, 'bad_identity_op', None):
            reply = bytearray(reply)
            struct.pack_into('<I', reply, 20, 0xff)  # valid ACK framing; wrong look
            reply = bytes(reply)
        mu.mem_write(self.reply_buf if self.async_reply else rd(regs.UC_ARM64_REG_X4), reply)
        self.have_ack = self.async_reply
        if family == getattr(self, 'pause_after_op', None):
            self.pause_after_op = None
            mu.emu_stop()  # reply in AP memory; transport has not returned yet


def set_still_source_carriers(host, *, source_gate=0, outer=None, carrier=None):
    """Default X21 to mapped scratch, and X20 to X21+0xF000.

    source_gate initializes the default object's +0xF54C only. A caller
    supplying outer owns its mapping and contents. Zero is an explicit override.
    """
    if outer is None:
        outer = host.scratch + 0x20000
        host.mu.mem_write(outer + 0xf54c, struct.pack('<I', source_gate))
    if carrier is None:
        carrier = (outer + 0xf000) & ((1 << 64) - 1)
    host.mu.reg_write(ap.A64.UC_ARM64_REG_X21, outer)
    host.mu.reg_write(ap.A64.UC_ARM64_REG_X20, carrier)
    return outer, carrier


def exercise_still_entry(host, effective):
    """Exercise the matching combined or legacy AP-only production route."""
    if 'a9clut_still_batch_send' in host.syms:
        from still_send_scope import check_scope
        return check_scope(host,effective)
    pos = host.bias + 0x32c79ac
    host.mu.mem_map(pos & ~0xfff,0x1000)
    host.mu.mem_write(pos,bytes.fromhex('c0035fd6'))
    addr, status = host.scratch+0x18000, host.scratch+0x19000
    state = host.call('a9clut_ap_get_state')
    # Sol/IDA identified the complete direct/table paths in this original
    # 0x200-byte slice. Execute the actual STRB instructions in a second VM.
    stock = ap.ROOT.parent/'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so'
    entry,end,assertion = 0x3327078,0x33270ec,0x3327278
    with stock.open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()=='81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d'
        f.seek(entry); code=f.read(0x200)
    vm=ap.uc.Uc(ap.uc.UC_ARCH_ARM64,ap.uc.UC_MODE_ARM)
    vm.mem_map(entry & ~0xfff,0x1000);vm.mem_write(entry,code)
    src, packet=0x100000,0x104100
    vm.mem_map(src,0x6000)
    blank=bytes([0x56])*0xa50
    offsets=(0x1d4,0x6e4,0x6f0,0x6fc,0x1e0,0x1ec,0x708,0x714)
    vm.hook_add(ap.uc.UC_HOOK_CODE,lambda m,*_:m.emu_stop(),begin=assertion,end=assertion)
    seen=[]
    def original(mu, pc, size, data):
        assert (mu.reg_read(ap.A64.UC_ARM64_REG_X0),mu.reg_read(ap.A64.UC_ARM64_REG_X1)) == (addr,status)
        borrowed=bytes(mu.mem_read(addr,0xd88))
        vm.mem_write(src,borrowed);vm.mem_write(packet,blank)
        vm.reg_write(ap.A64.UC_ARM64_REG_X19,src)
        vm.reg_write(ap.A64.UC_ARM64_REG_X29,packet-0xb0)
        vm.reg_write(ap.A64.UC_ARM64_REG_SP,packet-0x170)
        vm.emu_start(entry,end,count=64)
        seen.append((borrowed,vm.reg_read(ap.A64.UC_ARM64_REG_PC),bytes(vm.mem_read(packet,len(blank)))))
        mu.mem_write(status,struct.pack('<I',0x87654321))
    host.mu.hook_add(ap.uc.UC_HOOK_CODE,original,begin=pos,end=pos)
    def run(first=0,style=0,mode=0,flag=0,idx=0,checks='all',invalid=False,locked=False,
            *, source_gate=0,outer=None,carrier=None):
        settings=bytearray([0xa7])*0xd88
        struct.pack_into('<II',settings,0xf0,first,style)
        struct.pack_into('<I',settings,0x728,mode)
        settings[0x82c]=flag
        struct.pack_into('<I',settings,0x830,idx)
        settings[0x6a4:0x6ac]=struct.pack('<8b',-3,1,0,2,-1,3,0 if invalid else 2,1)
        settings[0x95c:0x968:2] = bytes([13,14,15,16,17,18])  # distinguish direct and table values
        expected=settings.copy()
        if checks != 'none':
            start=int(checks=='table')
            expected[0x6a4+start:0x6ac]=struct.pack('<8b',*effective)[start:]
        host.mu.mem_write(addr,bytes(settings));host.mu.mem_write(status,bytes(4))
        count=(len(host.rpc_log),len(host.registered_jobs),dict(host.internal_fs))
        if locked: host.mu.mem_write(state+4,struct.pack('<I',1))
        set_still_source_carriers(host,source_gate=source_gate,outer=outer,carrier=carrier)
        try: host.call('a9clut_enter_still_settings',addr,status)
        finally:
            if locked: host.mu.mem_write(state+4,bytes(4))
        wanted=bytearray(blank)
        destination=end
        if mode==1 and flag&1 and idx>21:
            destination=assertion  # the input is native-invalid; stop before the factory assertion
        else:
            for i,offset in enumerate(offsets):
                wanted[offset]=expected[0x6a4+i]
            if mode==1 and flag&1 and idx<6: wanted[offsets[0]]=settings[0x95c+2*idx]
        assert seen == [(expected,destination,wanted)] and host.mu.mem_read(addr,len(settings)) == settings
        seen.clear()
        assert bytes(host.mu.mem_read(status,4)) == struct.pack('<I',0x87654321)
        assert (len(host.rpc_log),len(host.registered_jobs),host.internal_fs)==count
        return bytes(expected)
    run()
    for idx in (0,5): run(mode=1,flag=3,idx=idx,checks='table')
    for idx in (6,21): run(mode=1,flag=1,idx=idx)
    run(mode=1,flag=1,idx=22,checks='none')
    run(mode=1,flag=2,idx=0xffffffff)
    run(first=16,checks='none');run(style=4,checks='none')
    # A native custom slot can have the same ST base as a direct selection.
    # These are batch input pairs; the stock formatter below checks the bytes.
    for selector in (*range(0x0a, 0x10), 0xffffffff):
        run(first=selector, style=0, checks='none')
    run(first=0x0a, style=0, mode=1, flag=1, idx=0, checks='none')
    run(invalid=True,checks='none');run(locked=True,checks='none')
    run(source_gate=1,checks='none');run(source_gate=2)
    run(source_gate=1,carrier=0,checks='none')
    print('[PASS] ordinary still-mode wrapper: whole object restored; actual stock packing instructions, table/direct/fallback/assert boundaries; no extra transport')
    return run

def exercise_peer_restart(ap_elf, cp_elf):
    docs = [ap.m1.make_valid_look(uid=f'12345678-1234-4234-8234-{i:012x}',
                                  name=f'Curve {i}', curve_power=0.7+i*0.6) for i in range(3)]
    host = APWithCP(*ap_elf, 0x10000000, {f'{i}.json': ap.m1.look_v2.encode(d) for i,d in enumerate(docs)})
    peer = host.peer = cp.CpUnicornHarness(*cp_elf, synthetic_gamma=True)
    boot = peer.syms['a9clut_cp_boot_init']
    peer.call(boot)
    assert host.request(ap.REQ_SCAN) == 0
    for i in range(3):
        assert host.request(ap.REQ_IMPORT,i,i) == 0
    def check_color(i):
        ok,bank,marker,gen = peer.send_rpc(cp.OP_STATUS,900)
        assert ok == 0 and marker == 0xc0+bank and gen
        for n,row in enumerate((52+2*bank,53+2*bank)):
            branch = ('photo','live')[n]
            for c in range(7):
                ptr, = struct.unpack('<I',peer.mu.mem_read(peer.syms['a9clut_gamma_table']+(row*7+c)*4,4))
                want = bytes(docs[i]['parameters'][branch]['gamma']['records'][0 if n else c])
                assert bytes(peer.mu.mem_read(ptr,576)) == want+struct.pack('<I',2), ('wrong active curve',i,branch,c)
        return bank, gen
    assert host.request(ap.REQ_PREVIEW,0) == 0 and check_color(0) == (0,1)
    peer.call(boot)  # CP alone restarted; AP saw no standby event
    host.lose_reply_op = cp.OP_COMMIT
    assert host.request(ap.REQ_PREVIEW,1) < 0 and check_color(1) == (0,1)
    del host.lose_reply_op
    assert host.request(ap.REQ_PREVIEW,2) == 0 and check_color(2) == (1,1)
    # The AP still remembers A at (0,1); the new CP has B there. A third
    # selection restored communication without overwriting the AP's old entry.
    peer.fail_alloc = True
    assert host.request(ap.REQ_PREVIEW,0) < 0
    assert not host.call('a9clut_ap_frame_look', host.scratch+0x6200)
    check_color(2)  # refused SELECT and failed COMMIT did not activate B
    peer.fail_alloc = False
    host.rpc_log.clear()
    assert host.request(ap.REQ_PREVIEW,0) == 0
    check_color(0)
    assert cp.OP_COMMIT in host.rpc_log
    host.rpc_log.clear()
    assert host.request(ap.REQ_PREVIEW,0) == 0 and host.rpc_log == [cp.OP_SELECT]
    peer.call(boot)  # an empty bank must also be repaired by the next preview
    host.rpc_log.clear()
    assert host.request(ap.REQ_PREVIEW,0) == 0 and cp.OP_COMMIT in host.rpc_log
    check_color(0)
    print('[PASS] After CP-only restart, both reused and empty bank identities recover the requested photo/live curves')


def exercise_all_slots(ap_elf, cp_elf):
    docs = [ap.m1.make_valid_look(uid=f'12345678-1234-4234-8234-{i:012x}',
                                  name=f'Look {i:02d}', curve_power=0.8 + i/16)
            for i in range(16)]
    files = {f'{i:02d}.json': ap.m1.look_v2.encode(doc) for i, doc in enumerate(docs)}
    host = APWithCP(*ap_elf, 0x10000000, files)
    peer = host.peer = cp.CpUnicornHarness(*cp_elf, synthetic_gamma=True)
    peer.call(peer.syms['a9clut_cp_boot_init'])
    assert host.request(ap.REQ_SCAN, 0, 0, 0) == 0
    for i in range(16):
        assert host.request(ap.REQ_IMPORT, i, i, 0) == 0
        assert host.internal_fs[f'/setting/clut/looks/L{i:02d}.JSON'] == files[f'{i:02d}.json']
    assert not host.rpc_log
    settings = host.scratch + 0x2100
    def select(slot, contrast=0, highlights=0):
        host.mu.mem_write(settings, struct.pack('<8hHH', contrast, highlights, *([0]*6), 100, 0))
        host.rpc_log.clear()
        assert host.request(ap.REQ_PREVIEW, slot, 0, settings) == 0
        status, bank, marker, gen = peer.send_rpc(cp.OP_STATUS, 512)
        assert status == 0 and marker == 0xc0 + bank and gen
        return bank, gen
    identities = []
    for slot, doc in enumerate(docs):
        bank, gen = select(slot)
        assert cp.OP_COMMIT in host.rpc_log
        row = 52 + 2*bank
        ptr, = struct.unpack('<I', peer.mu.mem_read(peer.syms['a9clut_gamma_table']+row*28, 4))
        assert bytes(peer.mu.mem_read(ptr, 572)) == bytes(doc['parameters']['photo']['gamma']['records'][0])
        identities.append((bank, gen))
    assert len(set(identities)) == 16
    for _ in range(4):
        for slot in range(16):
            identity = select(slot)
            assert host.rpc_log == [cp.OP_SELECT], f'slot {slot} reuploaded: {host.rpc_log}'
            assert identity == identities[slot]
    # Fix one table and retain a frame snapshot in AP memory while 72 distinct
    # pairs of native adjustments are applied. No ISP or native camera task
    # is simulated; the frame API must copy all eight values by value.
    assert select(0) == identities[0]
    old_frame = host.scratch + 0x6200
    next_frame = old_frame + 72
    assert host.call('a9clut_ap_frame_selection', old_frame, 0)
    bank, gen = identities[0]
    header = (gen, bank, 0xc0 + bank)
    defaults = (2,-3,4,1,-2,5,3,2)
    original = struct.pack('<QII8h32sII', *header, *defaults,
                           bytes.fromhex(docs[0]['payload_sha256']), 100, 0)
    assert bytes(host.mu.mem_read(old_frame,72)) == original
    for i in range(72):
        contrast, highlights = i % 9 - 6, i // 9 - 3
        assert select(0, contrast, highlights) == identities[0], 'native edits consumed a new color bank'
        assert host.rpc_log == [cp.OP_SELECT], 'native edits uploaded a duplicate color table'
        assert host.call('a9clut_ap_frame_selection', next_frame, 0)
        expected = (2+contrast, -3+highlights, *defaults[2:])
        assert struct.unpack('<QII8h', host.mu.mem_read(next_frame,32)) == (*header,*expected)
    assert bytes(host.mu.mem_read(old_frame,72)) == original
    assert select(0) == identities[0]
    print('[PASS] 16 imported curves, 64 repeat selections, 72 distinct edits without allocating a bank or changing an earlier frame snapshot')
    # A queued menu edit can outlive its power session. Exercise the real
    # standby event while the selector is open and the CP has an active look.
    assert host.request(ap.REQ_COMMIT, 0, 0, settings) == 0
    assert host.call('a9clut_ui_open_selector') == 0
    ticket = host.call('a9clut_worker_submit', ap.REQ_PREVIEW, 1, 0, 0, settings)
    assert ticket and host.poll(ticket) == 'waiting'
    saved_files = dict(host.internal_fs)
    count = len(host.registered_jobs)
    host.rpc_log.clear()
    orig_pcm = host.bias + host.syms['clut_orig_pcm_process_evt']
    host.mu.mem_map(orig_pcm & ~4095, 4096)
    host.mu.mem_write(orig_pcm, bytes.fromhex('c0035fd6'))
    event = host.scratch + 0x8200
    host.mu.mem_write(event, struct.pack('<I', 0x03000002))
    host.call('a9clut_hook_pcm_process_event', 0, event)
    assert not host.call('a9clut_ui_cl_is_active')
    assert len(host.registered_jobs) == count
    host.callback(host.registered_jobs[-1][1], 2)
    assert not host.rpc_log, f'stale preview/restore transmitted after standby: {host.rpc_log}'
    assert host.poll(ticket) == -1410 and host.internal_fs == saved_files
    host.call('a9clut_hook_power_resume')
    assert not host.rpc_log and len(host.registered_jobs) == count
    assert select(1) == identities[1]
    assert host.rpc_log == [11,cp.OP_SELECT]
    print('[PASS] Standby closes selector without transmissions from a delayed preview or restore')

    # Interrupt a transfer after BEGIN has reached the CP (and separately
    # after COMMIT). A power event cannot undo a command already delivered.
    for pause_op in (cp.OP_BEGIN, cp.OP_COMMIT):
        # Force a real upload: AP standby by itself may now leave a valid
        # table on the CP, in which case the transport would only SELECT.
        peer.call(peer.syms['a9clut_cp_boot_init'])
        host.rpc_log.clear()
        ticket = host.call('a9clut_worker_submit', ap.REQ_COMMIT, 3, 0, 0, settings)
        obj = host.registered_jobs[-1][1]
        vt, = struct.unpack('<Q', host.mu.mem_read(obj, 8))
        execute, = struct.unpack('<Q', host.mu.mem_read(vt+16, 8))
        mu = host.mu
        mu.reg_write(ap.A64.UC_ARM64_REG_SP, host.stack_top - 0x400)
        mu.reg_write(ap.A64.UC_ARM64_REG_X0, obj)
        mu.reg_write(ap.A64.UC_ARM64_REG_X30, host.ret_sentinel)
        host.pause_after_op = pause_op
        mu.emu_start(execute, host.ret_sentinel, timeout=60_000_000)
        assert host.pause_after_op is None and host.rpc_log[-1] == pause_op
        delivered = list(host.rpc_log)
        # The explicit choice may have been persisted before contacting CP.
        # Verify standby and the old callback never write it a second time.
        saved_files = dict(host.internal_fs)
        ctx = mu.context_save(); host.stack_top -= 0x20000
        host.call('a9clut_hook_pcm_process_event', 0, event)
        host.stack_top += 0x20000; mu.context_restore(ctx)
        # The hook stopped immediately before the test transport's RET.
        mu.emu_start(mu.reg_read(ap.A64.UC_ARM64_REG_X30), host.ret_sentinel, timeout=60_000_000)
        assert mu.reg_read(ap.A64.UC_ARM64_REG_PC) == host.ret_sentinel
        assert host.poll(ticket) == -1412 and host.rpc_log == delivered
        assert host.internal_fs == saved_files and not host.call('a9clut_ap_frame_selection', host.scratch+0x6000,0)
        host.call('a9clut_hook_power_resume')
    select(3)
    assert cp.OP_COMMIT in host.rpc_log
    print('[PASS] Interrupted BEGIN and COMMIT: no later chunks, no stale snapshot or saved selection')


def main():
    doc = ap.m1.make_valid_look(with_grid=True, name='Photo vs live')
    raw = ap.m1.variable_gamma_look(doc, [131071, 120003, 262143, 10500, 4096, 131071, 130946], 124000)
    with tempfile.TemporaryDirectory() as td, ExitStack() as cleanup:
        root = Path(td)
        cp_elf = cp.inspect_elf(cp.build_cp_elf(root))
        ap_elf = ap.parse_ap_elf(ap.build_ap_m3_elf(root))
        peer = cp.CpUnicornHarness(*cp_elf, synthetic_gamma=True)
        peer.call(peer.syms['a9clut_cp_boot_init'])
        host = APWithCP(*ap_elf, 0x10000000,
                        {'01.json': raw})
        host.peer = peer
        assert host.call('a9clut_ap_backend_init') == 0

        def request(kind, slot, strength=100, arg=0, delta=(0,)*8):
            settings = host.scratch + 0x2100
            host.mu.mem_write(settings, struct.pack('<8hHH', *delta, strength, 0))
            return host.request(kind, slot, arg, settings)

        assert request(ap.REQ_SCAN, 0) == request(ap.REQ_IMPORT, 0xffffffff) == 0
        assert not host.rpc_log, 'SD import should not send color data'
        edit = (0, -6, 5, -1, 0, 4, -2, -2)
        assert request(ap.REQ_COMMIT, 0, delta=edit) == 0
        assert cp.OP_WRITE in host.rpc_log and cp.OP_COMMIT in host.rpc_log
        status, bank, marker, gen = peer.send_rpc(cp.OP_STATUS, 500)
        assert (status, bank, marker, gen) == (0, 0, 0xc0, 1)

        # Compile the isolated packet adapter only into the host fixture. No
        # native Sony builder or on-device transport is simulated here.
        wrapper = root/'packet.c'
        wrapper.write_text('#include "photo_look_packet.h"\n'
                           '__declspec(dllexport) int project(uint8_t *p, size_t n, unsigned l, '
                           'const a9clut_frame_look *s, unsigned c, uint32_t sel, uint32_t base)'
                           '{return a9clut_project_look(p,n,l,s,c,sel,base);}',
                           encoding='ascii')
        dll = root/'packet.dll'
        ap.m1.zig_cc(['-shared', '-O2', '-Wall', '-Werror', '-I'+str(ap.AP_DIR),
                      '-I'+str(ap.COMMON), str(wrapper), '-o', str(dll)])
        lib = ctypes.CDLL(str(dll))
        cleanup.callback(_ctypes.FreeLibrary, lib._handle)
        project = lib.project
        project.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
                            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
        project.restype = ctypes.c_int
        def read_look():
            dest = host.scratch + 0x6000
            if not host.call('a9clut_ap_frame_look', dest):
                return None
            return bytes(host.mu.mem_read(dest, 72))
        look = read_look()
        expected_adj = (2,-9,9,0,-2,9,1,0)
        assert struct.unpack_from('<QII8h', look) == (gen, bank, marker, *expected_adj)
        verify_still = exercise_still_entry(host,expected_adj)
        cmds = (0x402f,0x4030,0x40f3,0x40f4,0x40f5,0x4031,0x4032,0x40f6,0x40f7)
        def packet(style, live):
            n = 108 if live else 0xa50
            offs = tuple(range(0,108,12)) if live else (0x1c0,0x1cc,0x6dc,0x6e8,0x6f4,0x1d8,0x1e4,0x700,0x70c)
            buf = bytearray([0x69])*n
            for off, cmd, val in zip(offs, cmds, (style,250,0,0,1,0,5,3,2)):
                buf[off:off+12] = struct.pack('<BBHII', 5, 0, cmd, 0x938517ca if live else off, val)
            return buf, offs
        def apply(buf, layout, n=None, s=look, policy=1, selector=0, base=0):
            return project((ctypes.c_ubyte*len(buf)).from_buffer(buf), len(buf) if n is None else n,
                           layout,s,policy,selector,base)
        for is_live, key in [(0, 'photo'), (1, 'live')]:
            for native in [1,2,3,5,13,15,16,17,18,19,20,255]:
                buf, _ = packet(native, is_live)
                old = bytes(buf)
                assert apply(buf, is_live) == 0 and bytes(buf) == old
            buf, offs = packet(0, is_live)
            off = offs[0]
            for pos in (o+p for o in offs for p in (0,2,3,9,10,11)):
                bad = buf.copy()
                bad[pos] ^= 1
                old = bytes(bad)
                assert apply(bad, is_live) == 0 and bytes(bad) == old
            if is_live:
                for at in offs:
                    for j in range(4, 8):
                        mixed = buf.copy()
                        mixed[at+j] ^= 0x80
                        before = bytes(mixed)
                        assert not apply(mixed, 1) and mixed == before
            old = bytes(buf)
            for selector in (*range(0x0a,0x10),0x100,0xffffffff):
                assert not apply(buf,is_live,selector=selector) and buf==old
            for base in (1,11,0x100,0xffffffff):
                assert not apply(buf,is_live,base=base) and buf==old
            wrong = list(expected_adj); wrong[6] = 0
            for args in [dict(s=bytes(72)),dict(s=struct.pack('<QII8h40x',gen,bank+1,marker,*expected_adj)),
                         dict(s=struct.pack('<QII8h40x',gen,bank,marker,*wrong)),dict(n=len(buf)-1),dict(policy=0)]:
                assert apply(buf, is_live, **args) == 0 and bytes(buf) == old
            for policy in (2,1):
                buf[:] = old
                assert apply(buf, is_live, policy=policy) == 1
                expected = bytearray(old)
                for i,(at,v) in enumerate(zip(offs,(0,*expected_adj))):
                    if i != 1 or policy == 1: expected[at+8] = v & 255
                assert buf == expected
            out = peer.SCRATCH + 0x2500
            # This is a 48-byte mathematical endpoint fixture for each authored
            # branch, not the 32-byte stock auxiliary routine or proof of live view.
            assert buf[off:off+12]==old[off:off+12]
            assert peer.call(peer.syms['a9clut_cp_cc1_gate'], out, buf[off+8], 0, is_live) == 0
            assert peer.call(peer.syms['a9clut_cp_cc1_gate'], out, marker, 0, is_live) == 1
            b, d1, d2 = doc['parameters'][key]['coefficients']['values']
            expected = b + [x+y for x,y in zip(b,d1)] + [x+y for x,y in zip(b,d2)]
            assert struct.unpack('<24h', peer.mu.mem_read(out, 48)) == tuple(expected)
        # The old and new copied snapshots can be consumed in reverse order
        # after a slider edit, even with identical bank/marker/generation.
        updated_delta = (-3,4,-5,3,4,-3,2,5)
        updated_values = (-1,1,-1,4,2,2,5,7)
        host.rpc_log.clear()
        assert request(ap.REQ_PREVIEW, 0, delta=updated_delta) == 0
        assert host.rpc_log == [cp.OP_SELECT]
        updated = read_look()
        assert struct.unpack_from('<QII8h', updated) == (gen,bank,marker,*updated_values)
        for s, values in ((updated,updated_values), (look,expected_adj)):
            for layout in (0,1):
                records, offsets = packet(0,layout)
                assert apply(records, layout, s=s) == 1
                assert [records[k+8] for k in offsets] == [0, *(v & 255 for v in values)]
        assert request(ap.REQ_PREVIEW, 0, delta=edit) == 0 and read_look() == look
        files = {k: bytes(v) for k,v in host.internal_fs.items()}
        assert request(ap.REQ_COMMIT, 0, strength=50) < 0
        assert peer.send_rpc(cp.OP_STATUS, 501) == (status, bank, marker, gen)
        assert host.internal_fs == files, 'rejected settings persisted'
        assert read_look() == look, 'an explicit rejection must keep prior frame settings'
        host.drop_off = True
        for kind, slot, arg in [(ap.REQ_DELETE, 0, 0xffff), (ap.REQ_OFF, 16, 0),
                                (ap.REQ_PREVIEW, 16, 0), (ap.REQ_COMMIT, 16, 0)]:
            assert request(kind, slot, arg=arg) < 0, 'missing OFF ACK reported as success'
            assert host.internal_fs == files, 'failed OFF changed the saved library'
            assert peer.send_rpc(cp.OP_STATUS, 502)[2] == marker
            # Public a9clut_ap_state prefix: active_marker and active_slot.
            state = host.call('a9clut_ap_get_state')
            assert struct.unpack('<II', host.mu.mem_read(state + 12, 8)) == (marker, 0)
            assert read_look() is None
        host.drop_off = False
        assert request(ap.REQ_OFF, 0) == 0
        assert peer.send_rpc(cp.OP_STATUS, 503)[2] == 0
        assert read_look() is None
        assert request(ap.REQ_PREVIEW, 0, delta=edit) == 0  # no persisted selection
        assert peer.send_rpc(cp.OP_STATUS, 504)[2] != 0
        assert request(ap.REQ_DELETE, 0, arg=0xffff) == 0
        assert peer.send_rpc(cp.OP_STATUS, 505)[2] == 0, 'deleted preview still active on CP'
        assert '/setting/clut/looks/L00.JSON' not in host.internal_fs
        # Delete the saved slot while a different slot is being previewed.
        other = ap.m1.make_valid_look(uid='23456789-1234-4234-8234-123456789abc',
                                     name='Other look', with_grid=False, curve_power=1.6)
        host.sd_files['02.json'] = ap.m1.look_v2.encode(other)
        assert request(ap.REQ_SCAN, 0) == request(ap.REQ_IMPORT, 0) == 0
        assert request(ap.REQ_IMPORT, 1, arg=1) == request(ap.REQ_COMMIT, 0) == 0
        # A detail edit that was rejected by CP, or activated but not saved,
        # must never become the target when MENU restores the saved look.
        assert request(ap.REQ_COMMIT, 0, delta=edit) == 0
        saved = dict(host.internal_fs)
        saved_identity = peer.send_rpc(cp.OP_STATUS, 512)[1:]
        assert host.call('a9clut_ui_open_selector') == 0
        ui = host.call('a9clut_ui_get_state')
        for cause in ('strength', 'index'):
            host.call('a9clut_menu_select_setter', 2)  # second slot
            assert host.call('a9clut_ui_enter_detail') == 0
            # 90% is explicitly rejected by the synthetic CP; in the other
            # case CP accepts 100% and the storage backend rejects the write.
            if cause == 'strength':
                host.mu.mem_write(ui + 20 + 16, struct.pack('<H', 90))
            host.fail_index = cause == 'index'
            assert host.call('a9clut_hook_c7_dispatch', 0, 0, 0x0201000c) == 1
            host.callback(host.registered_jobs[-1][1], 2)
            host.fail_index = False
            assert host.internal_fs == saved
            host.rpc_log.clear()
            host.call('a9clut_ui_close_selector', 0)  # same close operation as MENU
            host.callback(host.registered_jobs[-1][1], 2)
            assert peer.send_rpc(cp.OP_STATUS, 513)[1:] == saved_identity, cause
            assert host.internal_fs == saved, 'cancel rewrote the saved index after '+cause
            assert host.call('a9clut_ui_open_selector') == 0
            assert struct.unpack('<I',host.mu.mem_read(ui+16,4)) == (0,)
            assert struct.unpack('<8h',host.mu.mem_read(ui+40,16)) == edit
        # MENU can arrive while the detail save is still in the native queue.
        # The CP may accept the new appearance before the index write fails.
        host.call('a9clut_menu_select_setter', 2)
        assert host.call('a9clut_ui_enter_detail') == 0
        assert host.call('a9clut_hook_c7_dispatch', 0, 0, 0x0201000c) == 1
        job = host.registered_jobs[-1][1]
        host.call('a9clut_ui_close_selector', 0)
        host.fail_index = True
        host.callback(job, 2)
        host.fail_index = False
        assert peer.send_rpc(cp.OP_STATUS, 517)[1:] == saved_identity, 'MENU before save callback'
        assert host.internal_fs == saved
        assert host.call('a9clut_ui_open_selector') == 0
        print('[PASS] MENU restored the saved selection after CP rejection and index failure without writing the index')
        # Both cases leave a complete newer index readable. In the second
        # case directory fsync fails, so success cannot be reported to the UI.
        for late_error in (True, False):
            host.call('a9clut_ui_close_selector', 0)
            host.callback(host.registered_jobs[-1][1], 2)
            assert request(ap.REQ_OFF, 16) == 0
            assert host.call('a9clut_ui_open_selector') == 0  # last saved: Off
            host.fail_dirsync = late_error
            rc = request(ap.REQ_COMMIT, 1)
            host.fail_dirsync = False
            assert rc == (-1412 if late_error else 0), ('directory fsync', rc)
            new_identity = peer.send_rpc(cp.OP_STATUS, 514)[1:]
            written = dict(host.internal_fs)
            if not late_error:
                host.call('a9clut_menu_select_setter', 0)  # preview Off in this session
                host.callback(host.registered_jobs[-1][1], 2)
                assert peer.send_rpc(cp.OP_STATUS, 515)[2] == 0
            host.call('a9clut_ui_close_selector', 0)
            host.callback(host.registered_jobs[-1][1], 2)
            assert peer.send_rpc(cp.OP_STATUS, 516)[1:] == new_identity, ('restore B', late_error)
            assert host.internal_fs == written
            assert host.call('a9clut_menu_select_getter') == 2
            assert host.call('a9clut_ui_open_selector') == 0
        host.call('a9clut_ui_close_selector', 0)
        host.callback(host.registered_jobs[-1][1], 2)
        assert request(ap.REQ_COMMIT, 0, delta=edit) == 0
        print('[PASS] MENU restored B after a successful save or uncertain directory sync with readable index')
        assert request(ap.REQ_PREVIEW, 1) == 0
        active = peer.send_rpc(cp.OP_STATUS, 506)
        assert active[2] != marker and active[2] != 0
        host.rpc_log.clear()
        assert request(ap.REQ_DELETE, 0, arg=1) == 0
        assert not host.rpc_log and peer.send_rpc(cp.OP_STATUS, 507) == active
        assert host.call('a9clut_ap_get_snapshot', host.scratch) == 0
        snap_type = ap.m1.P4lSnapshot
        snap = snap_type.from_buffer_copy(host.mu.mem_read(host.scratch, ctypes.sizeof(snap_type)))
        assert (snap.committed_slot, snap.mask, snap.pin_mask) == (16, 2, 2)
        # Reuse a real bank number/generation for a DIFFERENT look after a CP
        # reset. Waking with an old cache must not map the second JSON to it.
        host.call('a9clut_hook_power_quiesce')
        peer.call(peer.syms['a9clut_cp_boot_init'])
        host.call('a9clut_hook_power_resume')
        assert read_look() is None
        # Slot 1 takes bank zero / generation one in the new session. Slot 0
        # used to have that identity, and must now re-upload its own tables.
        assert request(ap.REQ_PREVIEW, 1) == 0
        assert peer.send_rpc(cp.OP_STATUS, 509)[1:] == (0, 0xc0, 1)
        host.rpc_log.clear()
        assert request(ap.REQ_IMPORT, 0, arg=0) == 0
        assert request(ap.REQ_PREVIEW, 0) == 0
        assert cp.OP_COMMIT in host.rpc_log, 'stale pre-standby bank accepted for a different JSON'
        assert peer.send_rpc(cp.OP_STATUS, 510)[1:] == (1, 0xc1, 1)
        # Check what a delayed consumer would actually read, not only its ID.
        gamma_base = peer.syms['a9clut_gamma_table']
        for bnum, source in [(0,other),(1,doc)]:
            for key, row in [('photo', 52+2*bnum), ('live', 53+2*bnum)]:
                for col in range(7):
                    ptr, = struct.unpack('<I', peer.mu.mem_read(gamma_base+(row*7+col)*4,4))
                    expected_record = bytes(source['parameters'][key]['gamma']['records'][col if key == 'photo' else 0])
                    assert bytes(peer.mu.mem_read(ptr,576)) == expected_record + struct.pack('<I',2)
        host.bad_identity_op = cp.OP_SELECT
        host.rpc_log.clear()
        assert request(ap.REQ_PREVIEW, 1) < 0, 'wrong marker accepted as active'
        assert host.rpc_log == [cp.OP_SELECT], 'uncertain SELECT retried as an upload'
        assert read_look() is None
        verify_still(checks='none')  # unconfirmed peer cannot supply settings
        del host.bad_identity_op
        # A peer activation can succeed even if saving the new selection fails.
        assert request(ap.REQ_OFF, 16) == 0
        files = dict(host.internal_fs)
        host.fail_index = True
        assert request(ap.REQ_COMMIT, 1) < 0 and host.internal_fs == files
        active = peer.send_rpc(cp.OP_STATUS, 511)
        assert active[2] != 0
        assert struct.unpack('<II', host.mu.mem_read(state + 12, 8)) == (active[2], 1)
        print('[PASS] Confirmed look and eight edits, stock-shaped still/live records, session rollover with distinct Gamma bytes, uncertain ACKs, and deletion')
        exercise_peer_restart(ap_elf, cp_elf)
        exercise_all_slots(ap_elf, cp_elf)


if __name__ == '__main__':
    main()
