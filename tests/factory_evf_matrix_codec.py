"""Compare A7M4 live matrix terms with two original A9M3 ordinary EVF stages.

The frame, endpoint inputs and effective weights are fixtures. Native mixing
and final encoding run separately; the intervening color corrections, slot
publication and hardware are not emulated.
"""
import argparse
import sys
from pathlib import Path
from struct import pack, unpack

from factory_still_job_buffers import Replay, STOCK, TASK, STACK

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / 'sony-a7m4-custom-firmware/training/source'))
import look_v2
from native_codec import expand_matrix


class Matrix(Replay):
    ranges = ((0x7AA84C, 0x7AA8C4, None), (0x7AA934,0x7AAA46,None),(0x7ABF10, 0x7ABF36, None),
              (0x7B83EC, 0x7B84C4, None), (0x7AAA94,0x7AAD00,None),
              (0x7AF568,0x7AF572,None))

    def row_correction(self, m, enabled):
        """One native correction after endpoint mixing, before final overrides."""
        sp,e,h,b=STACK-0x400,TASK+0x800,TASK+0x900,TASK+0xa00
        self.put(e,h,b)
        self.vm.mem_write(h+0x34,bytes([int(enabled)]))
        self.vm.mem_write(b+3,b'\1')
        self.vm.mem_write(sp+0x248,pack('<9h',*m))
        self.run(0x7AAA94,0x7AAD00,sp=sp,r6=e,r9=0xffff8000,count=4096)
        return unpack('<9h',self.vm.mem_read(sp+0x248,18))

    def mix(self, ends, weights):
        sp = STACK - 0x400
        a,b,c,d,e = weights
        for offset, coeffs in zip((0x28c,0x29e,0x2b0), ends, strict=True):
            self.vm.mem_write(sp+offset, pack('<9h',*coeffs))
        for offset,v in ((0x0,sp+0x2b0),(0xc,sp+0x29e),(0x3c,a),(4,b),(8,c),(0x38,d)):
            self.put(sp+offset, v)
        self.run(0x7AA934,0x7AAA46,sp=sp,r10=e,r8=256-e,r9=0xffff8000,count=3000)
        return unpack('<9h',self.vm.mem_read(sp+0x248,18))

    def encode(self, m, group):
        # Native input has six halfwords per row, of which three are matrix
        # values. Poison auxiliary entries and neighbouring output groups.
        src,out=TASK+0x200,TASK+0x400
        padded=b''.join(pack('<3h',*m[i:i+3])+bytes.fromhex('5634cba98765') for i in (0,3,6))
        self.vm.mem_write(src,padded)
        guard=b'\xa5'*(16*12+4)
        self.vm.mem_write(out-2,guard)
        self.run(0x7B83EC,TASK+0x800,sp=STACK,lr=(TASK+0x800)|1,r0=out,r1=src,r2=group,count=160)
        assert self.vm.mem_read(src,len(padded))==padded and self.reg('sp')==STACK
        actual=bytes(self.vm.mem_read(out-2,len(guard)))
        pos=2+group*12
        assert actual[:pos]==guard[:pos] and actual[pos+12:]==guard[pos+12:]
        return unpack('<6h',actual[pos:pos+12])


def oracle(ends,w):
    def rnd(v): return (v+128)//256 if v>=0 else -((-v+128)//256)
    def sat(v): return max(-32768,min(32767,v))
    a,b,c,d,e=w
    result=[]
    for v0,v1,v2 in zip(*ends,strict=True):
        x=sat(v0+rnd((v1-v0)*a))
        y=(v0 if b==256 else v1 if d==256 else v2 if c==256 else
           sat(v0+rnd((v1-v0)*d+(v2-v0)*c)))
        result.append(sat(rnd(x*(256-e)+y*e)))
    return tuple(result)


def packaged(folder,vm,files,looks,diag):
    """Read the endpoints from the live selection accepted by the paired CP.

    The transfer to the stock mix frame is supplied here, not installed.
    """
    from test_evf_selected_gamma import component_modules, APWithCP, ap, cp
    from test_packaged_live_adjustments import attach_live
    from factory_live_origin_receive import LiveOriginReceiver

    c,a=component_modules(folder)
    peer=cp.CpUnicornHarness(*c,synthetic_gamma=False)
    host=APWithCP(*a,0x10000000,{f'{i}.json':raw for i,raw in enumerate(files.values())})
    host.peer=peer
    def call(name,*args,**kwargs): return peer.call(peer.syms[name],*args,**kwargs)
    call('a9clut_cp_boot_init')
    assert host.request(ap.REQ_SCAN)==0
    for i in range(len(files)): assert host.request(ap.REQ_IMPORT,i,i)==0
    rx=LiveOriginReceiver(peer,(folder/'cp/cpapp-b.bin').read_bytes())
    selection=peer.SCRATCH+0x4100
    diagonal,output=selection+0x100,selection+0x140
    peer.mu.mem_write(diagonal,pack('<3H',*diag))
    with attach_live(host,folder) as tx:
        for slot,(name,family) in enumerate(looks.items()):
            assert host.request(ap.REQ_PREVIEW,slot)==0
            assert rx.receive(tx.send_style())
            assert call('a9clut_cp_read_applied_look',selection)
            bank,strength=unpack('<II',peer.mu.mem_read(selection+8,8))
            assert strength==100 and unpack('<I',peer.mu.mem_read(selection+48,4))[0]==slot
            record=call('a9clut_cp_bank_endpoint',bank)
            assert record
            for g in range(16):
                assert call('a9clut_expand_matrix',record,1,g,diagonal,stack_words=(output,))==1
                actual=unpack('<27h',peer.mu.mem_read(output,54))
                ends=[actual[k:k+9] for k in (0,9,18)]
                assert ends==[tuple(expand_matrix(family[e][g],diag)) for e in range(3)]
                assert vm.encode(vm.mix(ends,(103,64,75,117,154)),g)==tuple(family[0][g])
        assert host.request(ap.REQ_OFF)==0
        assert not rx.receive(tx.send_style()) and not call('a9clut_cp_read_applied_look',selection)
    print('Paired AP/CP: three selected 100% live endpoint tables matched the stock mix/encode replay; Off cleared eligibility')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--components',type=Path)
    args=parser.parse_args()
    vm=Matrix(STOCK)
    looks,files={},{}
    for name in ('reala-ace','acros','velvia'):
        p=ROOT/'build/a7m4-public-looks'/('filters_fuji_'+name+'.json')
        files[name]=p.read_bytes()
        looks[name]=look_v2.parse(files[name])['parameters']['live']['matrices']['values']
    diag=(1024,1536,2048)
    def check(ends,w,g):
        expected=oracle(ends,w)
        mixed=vm.mix(ends,w)
        assert mixed==expected,(g,w,mixed,expected)
        encoded=vm.encode(mixed,g)
        assert encoded==tuple(-max(-8191,min(8191,mixed[i])) for i in (1,2,3,5,6,7))
        return encoded
    for name,family in looks.items():
        for g in range(16):
            ends=[expand_matrix(family[e][g],diag) for e in range(3)]
            assert check(ends,(103,64,75,117,154),g)==tuple(family[0][g])
    # Unmodified public recipes have identical endpoints. Distinguish the
    # three direct branches and the weighted path using a diagnostic mix of
    # their matrices, explicitly separate from the real-recipe results.
    ends=[expand_matrix(f[0][7],diag) for f in looks.values()]
    for w in ((256,256,0,0,256),(0,0,0,256,256),(0,0,256,0,256),(83,38,51,167,141)):
        check(ends,w,7)
    assert vm.encode((1,8192,-8192,-32768,2,32767,-8191,8191,3),15)==(-8191,8191,8191,-8191,8191,-8191)
    print('3 original live recipes x 16 groups matched; distinct diagnostic endpoints and signed encoder limits matched')
    if args.components: packaged(args.components,vm,files,looks,diag)


if __name__=='__main__':
    main()
