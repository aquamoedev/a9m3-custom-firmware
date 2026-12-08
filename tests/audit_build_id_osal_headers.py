"""Probe the packaged AP/CP using the factory AP OSAL header readers, not constant return stubs.

The queue receive and transport are still simulated. This checks the ELF bindings,
field reads and acceptance of supplied headers, not which headers appeared on a camera.
"""
import argparse
import hashlib
import json
import struct
from ctypes import c_int32
from pathlib import Path

from elftools.elf.elffile import ELFFile
from test_evf_selected_gamma import component_modules, APWithCP, ap, cp

LIB = ap.ROOT.parent/'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libosal_uipc.so'
LIB_SHA = '09ebf5980237fc473077dc844763dcb00cba423f431646e3be7c0ca49ea70ff3'
BIAS = 0x10000000
OSAL = 0x50000000
SRC = 0x90030001


def file_bytes(stream, elf, address, n):
    off, = elf.address_offsets(address, n)
    stream.seek(off)
    data = stream.read(n)
    assert len(data) == n
    return data


class HeaderLink(APWithCP):
    def _on_code(self, mu, addr, size, data):
        if self.stubs.get(addr) == 'usleep' and self.have_ack:
            # The supplied header is external input, not derived from reader return values.
            mu.mem_write(self.reply_buf-12, struct.pack('<II', self.source, self.length))
        super()._on_code(mu,addr,size,data)


def install_readers(h, path):
    with path.open('rb') as f, LIB.open('rb') as g:
        assert hashlib.file_digest(g,'sha256').hexdigest() == LIB_SHA
        g.seek(0)
        image, lib = ELFFile(f), ELFFile(g)
        plt, rel = image.get_section_by_name('.plt'), image.get_section_by_name('.rela.plt')
        syms = image.get_section(rel['sh_link'])
        targets = {}
        for i, row in enumerate(rel.iter_relocations()):
            name = syms.get_symbol(row['r_info_sym']).name
            if name in ('osal_get_msg_src','osal_msg_size','osal_rcv_msg_tmo'):
                targets[name] = (plt['sh_addr'] + 32 + i*16, row['r_offset'])
        assert targets['osal_rcv_msg_tmo'][0] == h.syms['clut_recv_imaging']
        site = 0x3320e58
        assert file_bytes(f,image,site,4) == struct.pack('<I',0x94000000|(((h.syms['a9clut_recv_imaging']-site)//4)&0x3ffffff))
        def map_page(addr):
            if not any(lo<=addr<=hi for lo,hi,_ in h.mu.mem_regions()): h.mu.mem_map(addr&~4095,4096)
        for bridge,name in (('clut_received_source','osal_get_msg_src'),('clut_received_size','osal_msg_size')):
            entry,got = targets[name]
            assert entry == h.syms[bridge]
            assert h.stubs.pop(BIAS+entry) == bridge
            # Existing hooks return immediately when this address is absent from stubs.
            h.mu.mem_write(BIAS+entry, file_bytes(f,image,entry,16))
            sym, = lib.get_section_by_name('.dynsym').get_symbol_by_name(name)
            code, n = sym['st_value'], sym['st_size']
            assert n and sym['st_shndx'] != 'SHN_UNDEF'
            map_page(OSAL+code); map_page(BIAS+got)
            h.mu.mem_write(OSAL+code,file_bytes(g,lib,code,n))
            h.mu.mem_write(BIAS+got,struct.pack('<Q',OSAL+code))


def run(folder):
    c,a=component_modules(folder)
    meta=json.loads((folder/'build-manifest.json').read_text(encoding='utf-8'))
    expected=bytes.fromhex(meta['cpapp']['build_id'])
    h=HeaderLink(*a,BIAS,{})
    h.peer=cp.CpUnicornHarness(*c,synthetic_gamma=True)
    h.peer.call(h.peer.syms['a9clut_cp_boot_init'])
    install_readers(h,folder/'lib/appFw.so')
    reads=[]
    def record(mu,access,addr,n,value,user):
        reads.append((addr-h.reply_buf,n))
    h.mu.hook_add(ap.uc.UC_HOOK_MEM_READ,record,begin=h.reply_buf-12,end=h.reply_buf-5)
    out=h.scratch+0x6000
    for source,length,ok in ((SRC,32,True),(SRC ^ 1,32,False),(SRC,31,False),(SRC,64,False),(SRC,32,True)):
        h.source,h.length=source,length
        h.mu.mem_write(out,b'\xa5'*16); reads.clear()
        status=c_int32(h.call('a9clut_ap_read_cp_build_id',out)).value
        assert status==(0 if ok else -900),(source,length,status)
        assert bytes(h.mu.mem_read(out,16))==(expected if ok else b'\xa5'*16)
        assert reads==([(-12,4),(-8,4)] if source==SRC else [(-12,4)]),reads
        print(f'src={source:#x} bytes={length} reads={reads} status={status}',expected.hex() if ok else 'ID withheld')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('components',type=Path)
    run(p.parse_args().components)
