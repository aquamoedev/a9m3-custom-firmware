"""Which endpoints does the packaged ordinary mode-zero matrix reader use?

The active bank is established by the paired AP/CP. The mode-zero EVF
descriptor and CN2 table are fixture inputs, not a live screen capture.
"""
import hashlib
import struct
import sys
from pathlib import Path
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import arm_const as arm
from audit_evf_matrix_family import map_range
from factory_evf_matrix_codec import ROOT, STOCK, Matrix, expand_matrix, look_v2
from factory_live_origin_receive import BASE, LiveOriginReceiver
from factory_still_color_base import CN2_SHA256, MATRIX_BANK, TEMPLATE
from test_evf_selected_gamma import APWithCP, ap, cp, component_modules
from test_packaged_live_adjustments import attach_live


def run(folder, require_authored=False):
    c,a = component_modules(folder)
    raw = {n+'.json':(ROOT/'build/a7m4-public-looks'/('filters_fuji_'+n+'.json')).read_bytes()
           for n in ('acros','velvia')}
    h = APWithCP(*a,0x10000000,raw)
    p = h.peer = cp.CpUnicornHarness(*c,synthetic_gamma=False)
    mu = p.mu
    p.call(p.syms['a9clut_cp_boot_init'])
    assert h.request(ap.REQ_SCAN)==0
    for i in range(2): assert h.request(ap.REQ_IMPORT,i,i)==0
    image = (folder/'cp/cpapp-b.bin').read_bytes()
    rx = LiveOriginReceiver(p,image)
    # Execute the packaged call site, entry and original table reader in
    # the same VM as the selected look. Remove its unit-test return stub.
    del p.stubs[0x7ab66a]
    for lo,hi in ((0x7aa8c4,0x7aa934),(0x7ab662,0x7ab788)):
        mu.mem_write(lo,image[lo-BASE:hi-BASE])
    template=TEMPLATE.read_bytes()
    assert hashlib.sha256(template).hexdigest()==CN2_SHA256
    table=template[0x1d24c4:0x1d24c4+0x7000]
    map_range(mu,MATRIX_BANK,len(table))
    mu.mem_write(MATRIX_BANK,table)
    reads=set()
    def read_table(vm,access,addr,size,value,data):
        reads.update(range(addr,addr+size))
    mu.hook_add(UC_HOOK_MEM_READ,read_table,begin=MATRIX_BANK,end=MATRIX_BANK+len(table)-1)
    block=0x2128228+0x1a24+0x650
    map_range(mu,block,0x200)
    diag=(1024,1024,1024)
    mu.mem_write(block+0x25,b'\0')
    mu.mem_write(block+0x1a0,struct.pack('<3H',*diag))
    desc=p.SCRATCH+0x5000
    mu.mem_write(desc,struct.pack('<II',desc+0x80,block))
    sp=p.STACK_TOP-0x1800
    stop=None
    def at(vm,pc,size,data):
        if pc==stop: vm.emu_stop()
    for pc in (0x7ab662,0x7aa934):
        mu.hook_add(UC_HOOK_CODE,at,begin=pc,end=pc)
    # Existing native replay identifies r0 as the output pointer at entry.
    def groups():
        nonlocal stop
        out=[]
        for g in range(16):
            for reg,val in ((arm.UC_ARM_REG_SP,sp),(arm.UC_ARM_REG_R6,desc),(arm.UC_ARM_REG_R5,g)):
                mu.reg_write(reg,val)
            stop=0x7ab662
            mu.emu_start(0x7aa8c5,0,count=256)
            assert mu.reg_read(arm.UC_ARM_REG_PC)==0x7ab662, hex(mu.reg_read(arm.UC_ARM_REG_PC))
            assert mu.reg_read(arm.UC_ARM_REG_R3)==0 and mu.reg_read(arm.UC_ARM_REG_R1)==g
            dst=mu.reg_read(arm.UC_ARM_REG_R0)
            mu.mem_write(dst,b'\xa5'*54)
            stop=0x7aa934
            mu.emu_start(0x7ab663,0,count=4096)
            assert mu.reg_read(arm.UC_ARM_REG_PC)==0x7aa934
            out.append(bytes(mu.mem_read(dst,54)))
        return out
    def expand(terms):
        return b''.join(struct.pack('<9h',*expand_matrix(row,diag)) for row in terms)
    expected=[expand([struct.unpack_from('<6h',table,0x1e0+12*(16*e+g))
                      for e in range(3)]) for g in range(16)]
    codec=Matrix(STOCK)
    identity=(1024,0,0,0,1024,0,0,0,1024)
    assert codec.row_correction(identity,False)==identity
    assert codec.row_correction(identity,True)==(732,292,0,0,1024,0,0,42,982)
    misses=[]
    with attach_live(h,folder) as tx:
        for i in (None,0,1,None):
            assert (h.request(ap.REQ_OFF) if i is None else h.request(ap.REQ_PREVIEW,i))==0
            assert rx.receive(tx.send_style())==(i is not None)
            reads.clear()
            got=groups()
            cn2_read=len(set(range(MATRIX_BANK+0x1e0,MATRIX_BANK+0x1e0+576)) & reads)
            if i is None:
                assert got==expected and cn2_read==576
            else:
                sel=p.SCRATCH+0x4100
                assert p.call(p.syms['a9clut_cp_read_applied_look'],sel)
                assert struct.unpack('<I',mu.mem_read(sel+48,4))==(i,)
                family=look_v2.parse(list(raw.values())[i])['parameters']['live']['matrices']['values']
                authored=[expand([family[e][g] for e in range(3)]) for g in range(16)]
                n=sum(x!=y for x,y in zip(authored,got,strict=True))
                def corrected(encoded):
                    vals=struct.unpack('<27h',encoded)
                    m=codec.mix([vals[j:j+9] for j in (0,9,18)],(103,64,75,117,154))
                    assert codec.row_correction(m,False)==m
                    return codec.row_correction(m,True)
                d=sum(corrected(x)!=corrected(y) for x,y in zip(authored,got,strict=True))
                stock_count=sum(x==y for x,y in zip(got,expected,strict=True))
                print(f'{list(raw)[i]}: read {cn2_read}/576 factory bytes; {stock_count}/16 factory groups; {n}/16 differ from recipe '
                      f'before mixing, {d}/16 after the native row correction.')
                misses.append(n)
    if require_authored and any(misses):
        raise SystemExit('Selected live matrices did not reach the packaged mode-zero reader.')


if __name__=='__main__':
    run(Path(sys.argv[1]),'--require-authored' in sys.argv[2:])
