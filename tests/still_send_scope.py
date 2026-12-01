"""Ordinary AP entry -> verified settings formatter -> actual batch send gate.

The real mode wrapper stays live on the emulated stack. The fixture hands
settings and the formatted batch across the native boundaries, stops at the
original transport entry, and passes those exact bytes to the stock CP replay.
It does not simulate OSAL delivery, other setting handlers, an exposure or an ISP.
"""
import struct

import test_a9clut_ap_unicorn as ap
from factory_still_batch_receive import FactoryStillBatchReceive
from factory_still_batch_send import build_batch, verify_reference
from factory_still_color_space import encode_record, RECORD_OFFSET
from test_photo_look_apply import set_still_source_carriers


OFFSETS=(0x1d4,0x6e4,0x6f0,0x6fc,0x1e0,0x1ec,0x708,0x714)
NAMES=('contrast','highlights','shadows','fade','saturation','sharpness','sharpness_range','clarity')
X=[getattr(ap.A64,f'UC_ARM64_REG_X{i}') for i in range(31)]
SP=ap.A64.UC_ARM64_REG_SP
PC=ap.A64.UC_ARM64_REG_PC
SEND=0x33276d8


class OrdinarySend:
    def __init__(self,h,site_word=None,entry_word=None):
        self.h=h
        verify_reference()
        self.encode=lambda settings:build_batch(settings,bytes(0xa50))
        self.native=FactoryStillBatchReceive()
        self.inner=h.bias+h.syms['clut_orig_still_batch_entry']
        page=self.inner&~0xfff
        if not any(lo<=self.inner<=hi for lo,hi,_ in h.mu.mem_regions()):
            h.mu.mem_map(page,0x1000)
        self.outer=h.bias+h.syms['a9clut_enter_still_settings']
        self.start=h.bias+0x31c9590
        if not any(lo<=self.start<=hi for lo,hi,_ in h.mu.mem_regions()):
            h.mu.mem_map(self.start&~0xfff,0x1000)
        entry=struct.pack('<I',0x94000000|(((self.outer-self.start)//4)&0x3ffffff))
        if entry_word is not None: assert entry_word==entry
        h.mu.mem_write(self.start,entry_word or entry)
        self.gate=h.bias+h.syms['a9clut_still_batch_send']
        self.original=h.bias+h.syms['clut_exec_infra_cmd']
        # Source-built test ELF has no factory text. In component mode this
        # word comes directly from the paired appFw.so and is checked here.
        branch=struct.pack('<I',0x94000000|(((self.gate-(h.bias+SEND))//4)&0x3ffffff))
        if site_word is not None: assert site_word==branch
        h.mu.mem_write(h.bias+SEND,site_word or branch)

    def run(self,effective,*,selector=0,base=0,mode=0,flag=0,idx=0,invalid=False,
            apply=True,ordinary=True,other_object=False,damage=None,during=None,locked=False,
            receive=True,sequence=0x57210395,source_gate=0,outer=None,carrier=None,space=0,hlg=1,
            native_values=None, capture_applied=False, job_projector=None, inline_epoch=None):
        h,mu=self.h,self.h.mu
        source,status,batch=h.scratch+0x18000,h.scratch+0x19000,h.scratch+0x1a000
        settings=bytearray(0xd88)
        struct.pack_into('<I',settings,0,sequence)
        struct.pack_into('<II',settings,0xf0,selector,base)
        struct.pack_into('<II',settings,0x678,space,hlg)
        struct.pack_into('<I',settings,0x728,mode)
        settings[0x82c]=flag
        struct.pack_into('<I',settings,0x830,idx)
        values=(-3,1,0,2,-1,3,0 if invalid else 2,1) if native_values is None else native_values
        settings[0x6a4:0x6ac]=struct.pack('<8b',*values)
        settings[0x95c:0x968:2]=bytes([13,14,15,16,17,18])
        mu.mem_write(source,bytes(settings)); mu.mem_write(status,bytes(4))
        state=h.call('a9clut_ap_get_state')
        count=(len(h.rpc_log),len(h.registered_jobs),dict(h.internal_fs))
        if locked: mu.mem_write(state+4,struct.pack('<I',1))
        if ordinary:
            set_still_source_carriers(h,source_gate=source_gate,outer=outer,carrier=carrier)
            mu.reg_write(SP,h.stack_top-0x400)
            mu.reg_write(X[0],source); mu.reg_write(X[1],status); mu.reg_write(X[30],h.ret_sentinel)
            hook=mu.hook_add(ap.uc.UC_HOOK_CODE,lambda m,*_:m.emu_stop(),
                             begin=self.inner,end=self.inner)
            try: mu.emu_start(self.start,self.start+4,count=5000)
            finally: mu.hook_del(hook)
            assert mu.reg_read(PC)==self.inner and (mu.reg_read(X[0]),mu.reg_read(X[1]))==(source,status)
            assert bytes(mu.mem_read(source,len(settings)))==settings
            suspended=mu.context_save()
        if locked: mu.mem_write(state+4,bytes(4))
        if during:
            # The other emulated callback must not share the parked frame's stack.
            h.stack_top-=0x8000
            try: during()
            finally: h.stack_top+=0x8000
        packet=bytearray(self.encode(bytes(settings)))
        packet[RECORD_OFFSET:RECORD_OFFSET+12]=encode_record(settings)
        assert len(packet)==0xa50
        if damage: damage(packet)
        before=bytes(packet)
        mu.mem_write(batch,before)
        body_source=source
        if other_object:
            body_source=h.scratch+0x1c000
            mu.mem_write(body_source,bytes(settings))  # identical content and sequence
        args=(0x90030001,batch,0xa50,0,0,0,0xaa66,0xbb77)
        for r,v in zip(X,args): mu.reg_write(r,v)
        mu.reg_write(X[19],body_source); mu.reg_write(X[20],batch)
        caller_sp=h.stack_top-0x2800
        mu.reg_write(SP,caller_sp)
        output=h.scratch+0x6400
        guard=b'\xa5'*88
        if job_projector:
            assert not capture_applied
            wrapper,job_addr,job_size=job_projector
            mu.mem_write(job_addr-4,b'\xa5'*(job_size+8))
            if inline_epoch is not None:
                assert job_size==4+len(before)
                mu.mem_write(job_addr,struct.pack('<I',inline_epoch))
            used=[]
            def enter_wrapper(m,*_):
                if used: return  # the wrapper invokes the original projector once
                used.append(True)
                assert m.reg_read(X[7])==0 and m.reg_read(X[6])==body_source
                m.reg_write(X[7],job_addr)
                m.reg_write(PC,wrapper)
            project=h.bias+h.syms['a9clut_apply_still_send']
            capture=mu.hook_add(ap.uc.UC_HOOK_CODE,enter_wrapper,begin=project,end=project)
        if capture_applied:
            mu.mem_write(output-4,guard)
            project=h.bias+h.syms['a9clut_apply_still_send']
            def borrow_output(m,*_):
                # Only this observation run supplies optional AP output storage.
                # The shipped gate explicitly passes NULL and restores all args.
                assert m.reg_read(X[7])==0 and m.reg_read(X[6])==body_source
                m.reg_write(X[7],output)
            capture=mu.hook_add(ap.uc.UC_HOOK_CODE,borrow_output,begin=project,end=project)
        h.observe_native_still_send=True
        try: mu.emu_start(h.bias+SEND,h.bias+SEND+4,count=400000 if job_projector else 6000)
        finally:
            h.observe_native_still_send=False
            if capture_applied or job_projector: mu.hook_del(capture)
        if job_projector:
            buf=bytes(mu.mem_read(job_addr-4,job_size+8))
            assert used and buf[:4]==buf[-4:]==b'\xa5'*4
            self.job=buf[4:-4]
        if capture_applied:
            buf=bytes(mu.mem_read(output-4,len(guard)))
            assert buf[:4]==guard[:4] and buf[-4:]==guard[-4:]
            self.applied=None if buf==guard else buf[4:-4]
        assert mu.reg_read(PC)==self.original and mu.reg_read(X[30])==h.bias+SEND+4
        assert tuple(mu.reg_read(r) for r in X[:8])==args and mu.reg_read(SP)==caller_sp
        assert (mu.reg_read(X[19]),mu.reg_read(X[20]))==(body_source,batch)
        got=bytes(mu.mem_read(batch,len(before)))
        expected=bytearray(before)
        if apply:
            for i,(off,val) in enumerate(zip(OFFSETS,effective)):
                expected[off]=val&255 # explicit private Contrast also replaces native table output
        # Production batch origin tag is independently derived from the AP
        # session/serial, never copied from the packet under test.
        if apply and not job_projector and 'a9clut_ap_live_serial' in h.syms:
            serial_session=h.scratch+0x6300
            # Another call must not destroy the suspended native register frame.
            saved_regs=mu.context_save()
            h.stack_top-=0x8000
            try:serial=h.call('a9clut_ap_live_serial',serial_session)
            finally:h.stack_top+=0x8000;mu.context_restore(saved_regs)
            if serial and expected[0x1c8:0x1cc]==bytes(4):
                value=0x800000|serial
                expected[0x1c9:0x1cc]=value.to_bytes(3,'big')
        if job_projector:
            assert got==before  # the synchronous native buffer was never edited
            self.native_batch=got
            if inline_epoch is None:
                got=self.job[80:-8]
            else:
                assert self.job[:4]==struct.pack('<I',inline_epoch) and not receive
                self.inline_wire=self.job[4:]
                # Compare all payload bytes to the projected oracle, allowing
                # only the 27 known tag positions on an eligible send. The CP
                # independently validates and strips the tag in the pair test.
                clean=bytearray(self.inline_wire)
                if apply:
                    from factory_still_batch_receive import COLORS
                    for _,_,o,*_ in COLORS: clean[o+9:o+12]=bytes(3)
                got=bytes(clean)
        assert got==expected, [(i,a,b) for i,(a,b) in enumerate(zip(got,expected)) if a!=b][:12]
        assert bytes(mu.mem_read(body_source,len(settings)))==settings
        if receive:
            rx=self.native.receive(got)
            assert rx.outer_sequence==sequence
            recorded={w.name:w.stored for w in rx.writes}
            assert recorded['style']==struct.pack('<I',got[0x1c8])
            assert [recorded[n] for n in NAMES]==[got[off:off+1] for off in OFFSETS]
        if ordinary:
            mu.context_restore(suspended)
            mu.mem_write(status,bytes(4))  # factory caller writes a separate status word
            native_return=0x31c959087654321
            mu.reg_write(X[0],native_return)
            mu.emu_start(mu.reg_read(X[30]),self.start+4,count=1000)
            assert mu.reg_read(PC)==self.start+4 and mu.reg_read(X[0])==native_return
        assert bytes(mu.mem_read(source,len(settings)))==settings
        if not during: assert (len(h.rpc_log),len(h.registered_jobs),h.internal_fs)==count
        return got


def check_scope(host,effective,site_word=None,entry_word=None):
    replay=OrdinarySend(host,site_word,entry_word)
    def run(checks='all',**kw):
        return replay.run(effective,apply=(checks!='none'),**kw)
    run()
    run(space=1)
    run(checks='none',hlg=0)
    run(checks='none',hlg=0,space=1)
    run(mode=1,flag=3,idx=5)
    run(mode=1,flag=1,idx=6)
    for selector,base in ((11,11),(10,0),(15,0),(16,0),(0,4)):
        run(checks='none',selector=selector,base=base)
    run(checks='none',other_object=True)
    run(checks='none',ordinary=False)
    run(checks='none',locked=True)
    run(checks='none',invalid=True)
    run(checks='none',source_gate=1)
    run(source_gate=2)
    run(checks='none',source_gate=1,carrier=0)
    run(checks='none',outer=0xfffffffffffffff8)  # derived carrier wraps at 64 bits
    run(checks='none',outer=host.scratch+0x20001)  # equal displacement, unaligned object
    for offset in (4,0x1c4,0x6de,0x714,0x220,0x222,0x224,0x228):
        # A mismatched sequence, native style header, last command header
        # or packed scalar must leave the entire factory packet untouched.
        run(checks='none',damage=lambda p,i=offset:p.__setitem__(i,p[i]^1),receive=False)
    print('[PASS] Scoped still sender: native source unchanged, both mode BLs, exact native arguments, '
          'same bytes on unrelated sources; nine stock CP setting writes')
    return run
