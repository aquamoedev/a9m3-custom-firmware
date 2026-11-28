"""Offline AP -> CP color payload integration. No firmware image or camera I/O.

Only delivery of private messages is simulated. Exercise production selection,
configuration storage, request/reply, bank publication and CP color functions.
This does not simulate the two native Creative Look packet builders or the ISP.
"""
from pathlib import Path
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

        # Use the acknowledged marker directly. The actual camera must get it
        # through both native stock packet builders; this fixture does not.
        for is_live, key in [(0, 'photo'), (1, 'live')]:
            out = peer.SCRATCH + 0x2500
            assert peer.call(peer.syms['a9clut_cp_cc1_gate'], out, marker, 0, is_live) == 1
            b, d1, d2 = doc['parameters'][key]['coefficients']['values']
            expected = b + [x+y for x,y in zip(b,d1)] + [x+y for x,y in zip(b,d2)]
            assert struct.unpack('<24h', peer.mu.mem_read(out, 48)) == tuple(expected)
        files = {k: bytes(v) for k,v in host.internal_fs.items()}
        assert request(ap.REQ_COMMIT, 0, strength=50) < 0
        assert peer.send_rpc(cp.OP_STATUS, 501) == (status, bank, marker, gen)
        assert host.internal_fs == files, 'rejected settings persisted'
        assert request(ap.REQ_OFF, 0) == 0
        assert peer.send_rpc(cp.OP_STATUS, 502)[2] == 0
        print('[PASS] JSON import -> production AP/CP commit -> separate photo/live coefficients; rejected edit and OFF')


if __name__ == '__main__':
    main()
