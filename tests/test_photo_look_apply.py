"""Offline AP -> CP color payload integration. No firmware image or camera I/O.

Only delivery of private messages is simulated. Exercise production selection,
configuration storage, request/reply, bank publication and CP color functions.
This does not simulate the two native Creative Look packet builders or the ISP.
"""
from pathlib import Path
import ctypes
import struct
import tempfile

import test_a9clut_ap_unicorn as ap
import test_a9clut_cp_unicorn as cp


class APWithCP(ap.ApUnicornHarness):
    def _on_code(self, mu, addr, size, data):
        if self.stubs.get(addr) != 'exec_infra_cmd':
            return super()._on_code(mu, addr, size, data)
        regs = ap.A64
        rd = mu.reg_read
        assert rd(regs.UC_ARM64_REG_X0) == 0x90030001
        assert rd(regs.UC_ARM64_REG_X3) == cp.A9CLUT_IPC_API_ID
        raw = bytes(mu.mem_read(rd(regs.UC_ARM64_REG_X1), rd(regs.UC_ARM64_REG_X2)))
        self.rpc_log.append(raw[1])
        peer = self.peer
        msg = peer.SCRATCH + 0x100
        peer.mu.mem_write(msg, raw)
        peer.replies.clear()
        peer.call(peer.syms['a9clut_gate_ipc'], msg, 0x80020002)
        assert len(peer.replies) == 1
        dst, reply = peer.replies[0]
        assert dst == 0x80020002 and len(reply) == rd(regs.UC_ARM64_REG_X5)
        mu.mem_write(rd(regs.UC_ARM64_REG_X4), reply)


def main():
    doc = ap.m1.make_valid_look(with_grid=True, name='Photo vs live')
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        peer = cp.CpUnicornHarness(*cp.inspect_elf(cp.build_cp_elf(root)), synthetic_gamma=True)
        peer.call(peer.syms['a9clut_cp_boot_init'])
        host = APWithCP(*ap.parse_ap_elf(ap.build_ap_m3_elf(root)), 0x10000000,
                        {'01.json': ap.m1.look_v2.encode(doc)})
        host.peer = peer
        assert host.call('a9clut_ap_backend_init') == 0

        def request(kind, slot, strength=100):
            settings = host.scratch + 0x2100
            host.mu.mem_write(settings, struct.pack('<8hHH', *([0]*8), strength, 0))
            host.call('a9clut_worker_submit', kind, slot, 0, 0, settings)
            rc = host.call('a9clut_worker_step_once') & 0xffffffff
            return rc if rc < 2**31 else rc - 2**32

        assert request(ap.REQ_SCAN, 0) == request(ap.REQ_IMPORT, 0xffffffff) == 0
        assert not host.rpc_log, 'SD import should not send color data'
        assert request(ap.REQ_COMMIT, 0) == 0
        assert cp.OP_WRITE in host.rpc_log and cp.OP_COMMIT in host.rpc_log
        status, bank, marker, gen = peer.send_rpc(cp.OP_STATUS, 500)
        assert (status, bank, marker, gen) == (0, 0, 0xc0, 1)

        # Compile the isolated packet adapter only into the host fixture. No
        # native Sony builder or on-device transport is simulated here.
        wrapper = root/'packet.c'
        wrapper.write_text('#include "photo_look_packet.h"\n'
                           '__declspec(dllexport) int project(uint8_t *p, size_t n, uint32_t b, '
                           'uint64_t g, uint32_t m){return a9clut_project_st_packet(p,n,b,g,m);}',
                           encoding='ascii')
        dll = root/'packet.dll'
        ap.m1.zig_cc(['-shared', '-O2', '-Wall', '-Werror', '-I'+str(ap.AP_DIR),
                      '-I'+str(ap.COMMON), str(wrapper), '-o', str(dll)])
        lib = ctypes.CDLL(str(dll))
        project = lib.project
        project.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
                            ctypes.c_uint64, ctypes.c_uint32]
        project.restype = ctypes.c_int
        def packet(style, live):
            n, off = (12, 0) if live else (0xa50, 0x1c0)
            buf = bytearray([0x69])*n
            buf[off:off+12] = struct.pack('<BBHII', 5, 0, 0x402f, 0, style)
            return buf, off
        def apply(buf, n=None, b=bank, g=gen, m=marker):
            return project((ctypes.c_ubyte*len(buf)).from_buffer(buf), len(buf) if n is None else n,b,g,m)
        for is_live, key in [(0, 'photo'), (1, 'live')]:
            for native in [1,2,3,5,13,15,16,17,18,19,20,255]:
                buf, _ = packet(native, is_live)
                old = bytes(buf)
                assert apply(buf) == 0 and bytes(buf) == old
            buf, off = packet(0, is_live)
            for pos in [0,2,3,9,10,11]:
                bad = buf.copy()
                bad[off+pos] ^= 1
                old = bytes(bad)
                assert apply(bad) == 0 and bytes(bad) == old
            old = bytes(buf)
            for args in [dict(g=0), dict(b=bank+1), dict(m=0), dict(n=len(buf)-1)]:
                assert apply(buf, **args) == 0 and bytes(buf) == old
            assert apply(buf) == 1
            assert bytes(buf) == old[:off+8] + bytes([marker]) + old[off+9:]
            out = peer.SCRATCH + 0x2500
            assert peer.call(peer.syms['a9clut_cp_cc1_gate'], out, buf[off+8], 0, is_live) == 1
            b, d1, d2 = doc['parameters'][key]['coefficients']['values']
            expected = b + [x+y for x,y in zip(b,d1)] + [x+y for x,y in zip(b,d2)]
            assert struct.unpack('<24h', peer.mu.mem_read(out, 48)) == tuple(expected)
        files = {k: bytes(v) for k,v in host.internal_fs.items()}
        assert request(ap.REQ_COMMIT, 0, strength=50) < 0
        assert peer.send_rpc(cp.OP_STATUS, 501) == (status, bank, marker, gen)
        assert host.internal_fs == files, 'rejected settings persisted'
        assert request(ap.REQ_OFF, 0) == 0
        assert peer.send_rpc(cp.OP_STATUS, 502)[2] == 0
        # Windows keeps loaded libraries locked until explicitly released.
        import _ctypes
        _ctypes.FreeLibrary(lib._handle)
        print('[PASS] JSON import -> AP/CP commit -> both ST packet layouts -> separate photo/live CC1; rejected edit and OFF')


if __name__ == '__main__':
    main()
