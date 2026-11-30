"""Replay an uninstalled EVF matrix builder. The fixture owns the slot and
invocation lifetime; it never supplies the selected bank to the builder."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from tempfile import TemporaryDirectory
import sys

from factory_evf_matrix_codec import ROOT, expand_matrix, look_v2
from factory_live_origin_receive import LiveOriginReceiver, native_style
from factory_still_color_base import CN2_SHA256, MATRIX_BANK, TEMPLATE
from test_evf_selected_gamma import component_modules, APWithCP, ap, cp
from test_packaged_live_adjustments import attach_live


def map_range(mu, address, size):
    for page in range(address & ~4095, address + size, 4096):
        if not any(lo <= page <= hi for lo, hi, _ in mu.mem_regions()):
            mu.mem_map(page, 4096)


def attach_probe(peer, tmp):
    code = 0x04300000
    refs = ('a9clut_cp_bank_endpoint', 'a9clut_cp_live_ticket', 'a9clut_cp_read_applied_look')
    layout = tmp/'family.ld'
    layout.write_text('ENTRY(a9evf_matrix_prepare)\n' +
        '\n'.join(f'{name} = {peer.syms[name]:#x};' for name in refs) +
        f'\nSECTIONS {{ .text {code:#x} : {{ KEEP(*(.text.a9evf_matrix_prepare)) KEEP(*(.text.a9evf_matrix_take)) '
        '*(.text*) *(.rodata*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }', encoding='ascii')
    objects = []
    for src in (cp.CP_DIR/'evf_matrix_family.c', cp.COMMON/'p6_blend.c'):
        obj = tmp/(src.stem+'.o')
        cp.run_zig(['cc','-target','thumb-freestanding-eabi','-mcpu=cortex_r5',
            '-DA9CLUT_EVF_MATRIX_FAMILY','-O2','-ffreestanding','-fno-builtin',
            '-fno-stack-protector','-ffunction-sections','-fdata-sections','-Wall','-Werror',
            '-I'+str(cp.COMMON),'-c',str(src),'-o',str(obj)])
        objects.append(str(obj))
    elf = tmp/'family.elf'
    cp.run_zig(['cc','-target','arm-freestanding-eabi','-mcpu=cortex_r5','-nostdlib',
        '-Wl,--gc-sections','-Wl,-T,'+str(layout),*objects,'-o',str(elf)])
    sections, syms = cp.inspect_elf(elf)
    addr, size, raw = sections['.text']
    assert addr == code and 0 < size == len(raw) <= 65536
    assert not any(lo < addr+size and hi >= addr for lo,hi,_ in peer.mu.mem_regions())
    map_range(peer.mu,addr,size)
    peer.mu.mem_write(addr,raw)
    return syms


def main(folder):
    cc, aa = component_modules(folder)
    files = {str(i)+'.json': (ROOT/'build/a7m4-public-looks'/f'filters_fuji_{n}.json').read_bytes()
             for i,n in enumerate(('reala-ace','velvia'))}
    recipes = [look_v2.parse(raw)['parameters']['live']['matrices']['values'] for raw in files.values()]
    peer = cp.CpUnicornHarness(*cc,synthetic_gamma=False)
    host = APWithCP(*aa,0x10000000,files)
    host.peer = peer
    mu = peer.mu
    peer.call(peer.syms['a9clut_cp_boot_init'])
    assert host.request(ap.REQ_SCAN)==0
    for slot in range(len(files)):
        assert host.request(ap.REQ_IMPORT,slot,slot)==0
    rx = LiveOriginReceiver(peer,(folder/'cp/cpapp-b.bin').read_bytes())
    template = TEMPLATE.read_bytes()
    assert sha256(template).hexdigest()==CN2_SHA256
    bank = template[0x1d24c4:0x1d24c4+0x7000]
    map_range(mu,MATRIX_BANK,len(bank))
    mu.mem_write(MATRIX_BANK,bank)
    index, block = 0x1b7fc77, 0x2128228+0x1a24+0x650
    frame, other = 0x4310000, 0x4311000
    for addr,size in ((index,1),(block,0x200),(frame,0x2000)):
        map_range(mu,addr,size)
    diag = (1024,1536,2048)
    mu.mem_write(index,b'\0')
    mu.mem_write(block+0x25,b'\0')
    mu.mem_write(block+0x1a0,pack('<3H',*diag))
    family_map = 0x18329e6
    assert bank[family_map-MATRIX_BANK]==0

    def expected(slot, strength, family=0):
        full = family<32
        start = (0x1832a30+0x300*family if full else 0x1838a30+0x30*(family-32))-MATRIX_BANK
        def blend(native, author):
            v = native*(100-strength)+author*strength
            return ((abs(v)+50)//100)*(1 if v>=0 else -1)
        out = bytearray()
        for g in range(16):
            for e in range(3):
                offset = 12*(16*e+g if full else e)
                terms = unpack_from('<6h',bank,start+offset)
                mixed = [blend(x,y) for x,y in zip(terms,recipes[slot][e][g],strict=True)]
                out.extend(pack('<9h',*expand_matrix(mixed,diag)))
        return bytes(out)

    with TemporaryDirectory() as directory, attach_live(host,folder) as tx:
        syms = attach_probe(peer,Path(directory))
        def select(slot,strength):
            settings = host.scratch+0x2100
            host.mu.mem_write(settings,pack('<8hHH',*([0]*8),strength,0))
            assert host.request(ap.REQ_PREVIEW,slot,settings=settings)==0,(slot,strength)
            assert rx.receive(tx.send_style())
        def prepare(f):
            return peer.call(syms['a9evf_matrix_prepare'],f,block)
        def take(f):
            return peer.call(syms['a9evf_matrix_take'],f,block)
        for strength in range(10,101,10):
            select(0,strength)
            assert prepare(frame)
            p = take(frame)
            assert frame <= p and p+864 <= frame+4096 and not take(frame)
            assert mu.mem_read(p,864)==expected(0,strength),strength
        first = expected(0,100)
        assert mu.mem_read(p,432)==first[:432]
        assert prepare(other)
        select(1,30)
        assert not take(other) and prepare(other)
        q = take(other)
        assert other <= q and q+864 <= other+4096
        second = expected(1,30)
        assert second!=first and mu.mem_read(q,432)==second[:432]
        assert mu.mem_read(p+432,432)==first[432:]
        assert host.request(ap.REQ_OFF)==0 and not rx.receive(tx.send_style())
        assert not prepare(frame) and mu.mem_read(q+432,432)==second[432:]
        select(0,40)
        for addr,new in ((index,b'\1'),(block+0x25,b'\x14'),(block+0x1a0,b'\x01'),(family_map,b'#')):
            assert prepare(frame)
            old = bytes(mu.mem_read(addr,len(new)))
            mu.mem_write(addr,new)
            assert not take(frame)
            mu.mem_write(addr,old)
        mu.mem_write(family_map,b'#')  # synthetic mode-to-compact-family mapping
        assert prepare(frame)
        assert mu.mem_read(take(frame),864)==expected(0,40,0x23)
        # Drive the negative input at the CP receiver, not via a simulated AP model.
        assert not rx.receive(native_style(tx.sequence,0x14)) and not prepare(frame)
    print('EVF research builder: ten strengths x 16 groups; interleaved selections, Off, changed inputs, compact family and FL3 matched')


if __name__=='__main__':
    main(Path(sys.argv[1]))
