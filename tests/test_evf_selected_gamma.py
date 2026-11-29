"""Drive one ordinary EVF refresh with the SD/AP/CP look and real native Gamma.

The harness connects source lookup, rebuild/reuse, ready and publish boundaries.
It supplies ordinary-mode eligibility. The cache tests hold native inputs
fixed; row-switch tests use the two replayed native producer snapshots.
No camera, display-frame timing, or other ISP blocks are emulated.
"""
import argparse
import hashlib
import json
import struct
import tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

from factory_evf_rebuild import FactoryEvfRebuild, RECORD_SIZE, STOCK_RECORDS, TABLE, WORK
from factory_evf_st_row import produced_params
from factory_evf_mode2 import FactoryEvfMode2
import test_evf_gamma_reuse as native
from test_photo_look_apply import APWithCP, ap, cp


def component_modules(directory):
    """Load the exact linked instructions present in an already built pair."""
    manifest=json.loads((directory/'build-manifest.json').read_text(encoding='utf-8'))
    assert manifest['target']=='ILCE-9M3 4.00' and manifest['device_image'] is None
    symbols=directory/'replay-symbols'
    root=native.ROOT/'native/a9clut'
    c=cp.inspect_elf((symbols if symbols.is_dir() else root/'cp')/'a9clut_cp.elf')
    a=ap.parse_ap_elf((symbols if symbols.is_dir() else root/'ap')/'a9clut_ap.elf')
    for relative,key,sections,names in (
            ('cp/cpapp-b.bin','cpapp',c[0],('.slack','.text')),
            ('lib/appFw.so','appFw',a[0],('.text','.rodata'))):
        with (directory/relative).open('rb') as f:
            assert hashlib.file_digest(f,'sha256').hexdigest()==manifest[key]['sha256_out']
            f.seek(0)
            elf=ELFFile(f) if key=='appFw' else None
            for name in names:
                if name=='.rodata' and name not in sections: continue
                va,n,data=sections[name]
                if elf is None: off=va-native.BASE
                else: off,=elf.address_offsets(va,n)
                f.seek(off)
                assert n and f.read(n)==data, (relative,name)
    return c,a


def scenario_modules(tmp, directory=None):
    if directory is not None:
        return component_modules(directory)
    return cp.inspect_elf(cp.build_cp_elf(tmp)), ap.parse_ap_elf(ap.build_ap_m3_elf(tmp))


class Scenario:
    def __init__(self, c, a):
        files = {}
        for name, digest in native.LOOKS:
            raw = (native.ROOT/'build/a7m4-public-looks'/f'filters_fuji_{name}.json').read_bytes()
            assert hashlib.sha256(raw).hexdigest() == digest
            files[name+'.json'] = raw
        self.records = [bytes(json.loads(r)['parameters']['live']['gamma']['records'][0]) +
                        struct.pack('<I', 2) for r in files.values()]
        self.cp = cp.CpUnicornHarness(*c,synthetic_gamma=False)
        self.ap = APWithCP(*a,0x10000000,files)
        self.ap.peer = self.cp
        self.cp.call(self.cp.syms['a9clut_cp_boot_init'])
        assert self.ap.request(ap.REQ_SCAN)==0
        for i in range(2):
            assert self.ap.request(ap.REQ_IMPORT,i,i)==0
        self.factory = FactoryEvfRebuild()
        self.consumer = FactoryEvfMode2()
        self.vm = native.Replay(self.factory.stock)
        self.cp.mu.mem_map(native.SLOTS[0]&~0xfff, 3*0x1000)
        self.vm.seed(0,[r[:native.Y_SIZE] for r in self.records])
        # Start from a published factory rebuild, not from fabricated pointers.
        initial, meta = self.factory.rebuild(active_bank=1)
        self.vm.mu.mem_write(native.SLOTS[0]+native.GAMMA, initial.raw)
        self.vm.mu.mem_write(native.SLOTS[0]+native.META, meta.raw)
        self.job = self.cp.SCRATCH+0xb000
        self.stock_rows = {}
        for (row, column), ptr in STOCK_RECORDS.items():
            assert column==6
            assert struct.unpack('<I',self.cp.mu.mem_read(TABLE+4*(7*row+column),4))==(ptr,)
            self.stock_rows[row]=self.factory.stock[ptr-native.BASE:ptr-native.BASE+RECORD_SIZE]
            assert self.cp.mu.mem_read(ptr,RECORD_SIZE)==self.stock_rows[row]
        self.stock=self.stock_rows[0]

    def call(self, name, *args, **kwargs):
        return self.cp.call(self.cp.syms['a9evf_'+name],*args,**kwargs)

    def select(self, look):
        assert (self.ap.request(ap.REQ_OFF) if look is None else self.ap.request(ap.REQ_PREVIEW,look)) == 0

    def mirror(self):
        for bank, contents in zip(native.SLOTS,self.vm.banks(),strict=True):
            self.cp.mu.mem_write(bank,contents)
        for addr in (native.ACTIVE,native.PARAMS):
            self.cp.mu.mem_write(addr,self.vm.read(addr,1))

    def active(self):
        return self.vm.read(native.ACTIVE,1)[0]

    def addressed_curve(self, slot):
        y, div = struct.unpack('<II',self.vm.read(slot+native.GAMMA+12,8))
        assert y in {w+native.Y for w in native.SLOTS} and div in {w+WORK+0x22c for w in native.SLOTS}
        return self.vm.read(y,native.Y_SIZE), self.vm.read(div,12*4)

    def check_mode2(self, record):
        index=self.active()
        result=self.consumer.consume(*self.vm.banks(),index)
        slot=native.SLOTS[index]
        assert result is not None and result.active_index==index
        assert (result.y_source,result.divisions_source)==(slot+native.Y,slot+WORK+0x22c)
        assert result.output.y==struct.unpack_from('<129I',record)
        assert result.output.divisions==tuple(record[native.Y_SIZE:native.Y_SIZE+12])

    def independent_output(self, slot):
        block, meta=self.vm.outputs(slot)
        # Preserve all bytes, canonicalizing only the two verified internal
        # pointers, and only after checking the actual, dereferenced result.
        assert struct.unpack_from('<II',block,12)==(slot+native.Y,slot+WORK+0x22c)
        assert self.addressed_curve(slot)==(self.vm.read(slot+native.Y,native.Y_SIZE),
                                           self.vm.read(slot+WORK+0x22c,12*4))
        return block[:12]+struct.pack('<II',native.Y,WORK+0x22c)+block[20:],meta

    def refresh(self, look, action, *, eligible=True, dirty=False, during=None,
                late=None, corrupt=None, publish=True, qualify=True, accept_rebuild=True,
                damage_at_return=None, params_snapshot=None, row=0):
        vm=self.vm
        active=self.active()
        src,dst=native.SLOTS[active],native.SLOTS[active^1]
        presented=self.addressed_curve(src)
        vm.mu.mem_write(native.DIRTY,bytes([dirty]))
        if params_snapshot is None:
            assert row==0
            assert vm.run(0xB6E7EC,native.RETURN,native.PACKET)==native.RETURN
        else:
            # Transfer the unmodified producer result between the emulators;
            # do not run the neutral dummy packet over its cfg or dirty byte.
            assert action==2 and not dirty and params_snapshot[0]==1
            vm.mu.mem_write(native.PARAMS,params_snapshot)
        native_dirty=vm.read(native.PARAMS,1)[0]
        assert native_dirty==int(dirty or params_snapshot is not None)
        self.mirror()
        assert self.call('begin',int(eligible),self.job)==action
        if during is not None: during()
        guards=vm.guards()
        if action==2:
            events=[]
            def observe(event,work,first,second):
                assert work==dst+WORK
                # Another callback's veto must not be attributed to this job.
                self.call('observe',self.job,src+WORK,5,0,stack_words=(0,))
                self.call('observe',self.job,work,event,first,stack_words=(second,))
                events.append((event, first, second))
            work,meta=self.factory.rebuild(active_bank=active,late_override=late,
                                            observer=observe,params_snapshot=params_snapshot)
            ptr=STOCK_RECORDS[row,6]
            stock=self.stock_rows[row]
            positive=[(1,ptr,0),(2,ptr,ptr),(3,ptr,0),(4,ptr,0)]
            assert [e for e in events if e[0]!=5]==positive
            assert any(e[0]==5 for e in events)==(late is not None)
            assert work.primary_record==ptr and all(read.original_address==ptr for read in work.record_reads)
            assert work.direct_y==struct.unpack_from('<129I',stock)
            assert work.y==struct.unpack_from('<129I',late if late is not None else stock)
            assert (meta.main_row,meta.column,meta.reference_row)==(row,6,row)
            vm.mu.mem_write(dst+native.GAMMA,work.raw)
            vm.mu.mem_write(dst+native.META,meta.raw)
            original=vm.banks()
            self.mirror()
            if damage_at_return is not None:
                assert not accept_rebuild
                altered=bytearray(original[active^1])
                changes=((damage_at_return,1),) if isinstance(damage_at_return,int) else damage_at_return
                for offset,mask in changes:
                    altered[offset]^=mask
                    self.cp.mu.mem_write(dst+offset,bytes([altered[offset]]))
                assert not self.call('after_rebuild',self.job)
                assert bytes(self.cp.mu.mem_read(dst,native.STRIDE))==altered
                assert bytes(self.cp.mu.mem_read(src,native.STRIDE))==original[active]
                # Repairing the snapshot after its callback ended cannot
                # make this already rejected invocation eligible again.
                self.cp.mu.mem_write(dst,original[active^1])
            assert bool(self.call('after_rebuild',self.job))==accept_rebuild
            assert not self.call('after_rebuild',self.job)
            expected=list(original)
            if accept_rebuild and look is not None:
                # Independent oracle: rebuild from the recipe with unmodified
                # factory instructions; compare every byte of both banks.
                derived,companion=self.factory.rebuild(self.records[look],active_bank=active,
                                                       params_snapshot=params_snapshot)
                bank=bytearray(expected[active^1])
                bank[native.GAMMA:native.GAMMA+len(derived.raw)]=derived.raw
                bank[native.META:native.META+len(companion.raw)]=companion.raw
                expected[active^1]=bytes(bank)
            for va,wanted in zip(native.SLOTS,expected,strict=True):
                actual=bytes(self.cp.mu.mem_read(va,native.STRIDE))
                assert actual==wanted
                if va==dst: vm.mu.mem_write(va,actual)
        else:
            assert action in (1,3) and not native_dirty
            ahead=vm.outputs(src)
            assert vm.run(0xB6E902,native.READY_STORE)==native.READY_STORE
            assert vm.outputs(dst)==ahead
            original=vm.banks()
            self.mirror()
            # A stale callback must not write pointer words to the new active slot.
            self.cp.mu.mem_write(native.ACTIVE,bytes([active^1]))
            assert not self.call('after_copy',self.job)
            assert all(bytes(self.cp.mu.mem_read(va,native.STRIDE))==old
                       for va,old in zip(native.SLOTS,original))
            self.cp.mu.mem_write(native.ACTIVE,bytes([active]))
            assert self.call('after_copy',self.job)==1
            for i, va in enumerate(native.SLOTS):
                expected=bytearray(original[i])
                if va==dst:
                    struct.pack_into('<II',expected,native.GAMMA+12,va+native.Y,va+WORK+0x22c)
                got=bytes(self.cp.mu.mem_read(va,native.STRIDE))
                assert got==expected
                if va==dst: vm.mu.mem_write(va+native.GAMMA+12,got[native.GAMMA+12:native.GAMMA+20])
            assert not self.call('after_copy',self.job)
        # The callback/reuse step has completed, but the active slot has not
        # changed. Check its pointer targets before ready and before publish.
        assert self.addressed_curve(src)==presented
        vm.mu.reg_write(native.arm.UC_ARM_REG_R4,dst)
        assert vm.run(native.READY_STORE,native.AFTER_READY,1)==native.AFTER_READY
        assert self.active()==active and vm.guards()==guards and vm.read(dst+native.READY,1)==b'\1'
        if corrupt is not None:
            vm.mu.mem_write(dst+corrupt,bytes([vm.read(dst+corrupt,1)[0]^1]))
        self.mirror()
        assert bool(self.call('finish',self.job,1))==qualify
        assert not self.call('finish',self.job,1)
        assert vm.read(native.DIRTY,1)==bytes([dirty])
        assert self.addressed_curve(src)==presented
        if publish:
            vm.mu.mem_write(native.RAM+0x240,b'\1')
            assert vm.run(0xB6E9F0,native.AFTER_PUBLISH,native.RAM+0x240)==native.AFTER_PUBLISH
            assert self.active()==active^1
        return self.independent_output(dst)


def exercise_rows(s):
    params={row:produced_params(s.factory.stock,mode,1) for mode,row in ((1,0),(0,10))}
    for row,look in ((10,None),(10,0),(0,1),(0,None),(10,1),(10,None)):
        s.select(look)
        _,meta=s.refresh(look,2,params_snapshot=params[row],row=row)
        assert struct.unpack_from('<III',meta)==(row,6,row)
        s.check_mode2(s.stock_rows[row] if look is None else s.records[look])
    # Neither a single bad selector nor mutually consistent metadata for the
    # other row may authorize a rewrite of the actual row-10 source.
    s.select(0)
    for damage in (WORK+0x10,WORK+0x14,WORK+0x18,native.META,native.META+4,native.META+8,
                   tuple((off,10) for off in (WORK+0x10,WORK+0x14,native.META,native.META+8))):
        s.refresh(0,2,params_snapshot=params[10],row=10,damage_at_return=damage,
                  accept_rebuild=False,qualify=False)
        s.check_mode2(s.stock_rows[10])
    print('[PASS] Both native cm=0 EVF rows: select, switch and Off; seven mismatched selections preserve stock')


def main(directory=None):
    with tempfile.TemporaryDirectory() as td:
        modules=scenario_modules(Path(td),directory)
        exercise_rows(Scenario(*modules))
        s=Scenario(*modules)
        s.refresh(None,2)
        s.select(0)
        a=s.refresh(0,2)
        assert s.refresh(0,1)==a
        s.select(1)
        # B is active after the copy. A has the new look before it is
        # published. Reading THROUGH B's pointers must still return ACROS.
        prior=native.SLOTS[s.active()]
        b=s.refresh(1,2,publish=False)
        assert s.addressed_curve(prior)[0]==s.records[0][:native.Y_SIZE]
        assert s.addressed_curve(native.SLOTS[s.active()^1])[0]==s.records[1][:native.Y_SIZE]
        s.check_mode2(s.records[0])
        # Off after the refresh took its snapshot must not turn the
        # in-progress B callback back into the stock record.
        assert s.refresh(1,2,during=lambda:s.select(None))==b
        s.check_mode2(s.records[1])
        stock=s.refresh(None,2)
        s.check_mode2(s.stock)
        assert s.refresh(None,1)==stock
        assert len({p[0] for p in (a,b,stock)})==3
        s.select(0)
        s.refresh(0,2,publish=False)  # ready alone does not make A active
        assert s.refresh(0,2)==a
        assert s.refresh(0,1)==a
        # A changed companion byte must invalidate a cache hit even if the
        # active slot index, complete Y array and look bank all still match.
        src=native.SLOTS[s.active()]
        s.vm.mu.mem_write(src+native.META+0x15,b'\xfd')
        assert s.refresh(0,2)==a
        s.refresh(0,2,dirty=True)
        s.select(1)
        # Even a late write of byte-identical factory or requested Y values
        # vetoes custom delivery. Comparing just Y values cannot detect it.
        for late in (s.records[0],s.records[1],s.stock):
            s.refresh(1,2,dirty=True,late=late,qualify=False,accept_rebuild=False)
            assert s.refresh(1,2)==b
        assert s.refresh(None,2,eligible=False)==stock
        assert s.refresh(None,1,eligible=False)==stock
        assert s.refresh(1,2)==b
        # Do not label a claimed rebuild if its final Y agrees but its X or
        # divisions are different when the producer reaches ready.
        for offset in (WORK+0x28+4,WORK+0x22c,native.META+0x15):
            s.refresh(1,2,dirty=True,corrupt=offset,qualify=False)
            s.refresh(1,2)
        s.refresh(1,2,dirty=True,damage_at_return=native.META+0x10,
                  accept_rebuild=False,qualify=False)
        assert s.refresh(1,2)==b
        # Enter with a stock copy that still points back to the other
        # slot. Only a byte-identical priming copy can preserve its live data.
        assert s.refresh(1,1)==b
        src,dst=native.SLOTS[s.active()],native.SLOTS[s.active()^1]
        s.vm.mu.mem_write(src+native.GAMMA+12,struct.pack('<II',dst+native.Y,dst+WORK+0x22c))
        s.select(0)
        s.mirror()
        s.cp.mu.mem_write(native.PARAMS,b'\1')
        assert s.call('begin',1,s.job)==0  # native dirty wins
        div_byte=dst+WORK+0x22c
        before=s.vm.read(div_byte,1)
        s.vm.mu.mem_write(div_byte,bytes([before[0]^1]))
        s.mirror()
        assert s.call('begin',1,s.job)==0  # active resolves to different data
        assert not s.call('after_copy',s.job) and not s.call('finish',s.job,1)
        s.vm.mu.mem_write(div_byte,before)
        assert s.refresh(None,3,qualify=False)==b  # still B, not requested A
        assert s.refresh(0,2)==a
        s.select(1)
        assert s.refresh(1,2)==b
        # A missing completion/overlap must not bless a slot based on
        # the earlier job; disable cache reuse without blocking the caller.
        s.mirror()
        s.cp.mu.mem_write(native.PARAMS,b'\1')
        assert s.call('begin',1,s.job)==2
        s.cp.mu.mem_write(native.PARAMS,b'\0')
        assert s.call('begin',1,s.job+0x80)==2
        assert not s.call('finish',s.job,0) and not s.call('finish',s.job+0x80,0)
        s.refresh(1,2,qualify=False,accept_rebuild=False)
        s.refresh(1,2,qualify=False,accept_rebuild=False)
    print('[PASS] Ordinary EVF: menu A/B/Off, native Gamma rebuild, slot-local Y/division pointers '
          'through copy, pre-publication reads, native-alias priming, late override and overlap')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--components',type=Path,help='verify/replay linked code from this research component build')
    main(parser.parse_args().components)
