"""Cross-build the offline codec, then run both halves in separate processor VMs.
Python supplies a directory and epoch, but never writes any transmitted tag or
cleanses the CP output. The reference encoder is only an oracle for comparison.
"""
import argparse
from tempfile import TemporaryDirectory
from pathlib import Path
from elftools.elf.elffile import ELFFile
from audit_still_inline_identity import tag, OFFSETS
from still_send_scope import OrdinarySend, SEND
from test_still_identity import DEFAULTS, SEQ
from test_evf_selected_gamma import Scenario,component_modules,ap,cp


def attach(h,tmp,thumb):
    name='photo_inline_restore' if thumb else 'photo_inline_encode'
    target='thumb-freestanding-eabi' if thumb else 'aarch64-freestanding-none'
    args=['cc','-target',target]+(['-mcpu=cortex_r5'] if thumb else [])
    addr=0x4600000 if thumb else 0x37000000
    layout=tmp/(name+'.ld'); elf=tmp/(name+'.elf')
    layout.write_text(f'EXTERN({name})\nENTRY({name})\nSECTIONS {{ .text {addr:#x} : {{ *(.text*) *(.rodata*) }} /DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) }} }}',encoding='ascii')
    objects=[]
    for src in ('photo_inline_codec','p4_json'):
        obj=tmp/(name+'_'+src+'.o');objects.append(str(obj))
        cp.run_zig(args+['-O2','-ffreestanding','-fno-stack-protector','-fno-builtin','-ffunction-sections','-fdata-sections','-c',str(cp.COMMON/(src+'.c')),'-o',str(obj)])
    cp.run_zig(args+['-nostdlib','-Wl,--gc-sections','-Wl,-T,'+str(layout),*objects,'-o',str(elf)])
    with elf.open('rb') as f:
        e=ELFFile(f);text=e.get_section_by_name('.text'); data=text.data(); assert text['sh_addr']==addr
        assert all(s.name=='.text' or not s['sh_flags']&2 or not s['sh_size'] for s in e.iter_sections())
        entry=e.get_section_by_name('.symtab').get_symbol_by_name(name)[0]['st_value']
        h.mu.mem_map(addr,(len(data)+4095)&~4095);h.mu.mem_write(addr,data)
    work=0x4900000;h.mu.mem_map(work,4096); identity=work+3000
    if not thumb:h.syms[name]=entry-h.bias
    def invoke(packet,epoch,record,n=None):
        sentinel=b'\xa5'*8;buf=work+8
        h.mu.mem_write(work,sentinel+bytes(packet)+sentinel)
        if record is not None:
            assert len(record)==72;h.mu.mem_write(identity,record)
        args=(buf,len(packet) if n is None else n,epoch,0 if record is None else identity)
        rc=h.call(entry if thumb else name,*args)&0xffffffff
        assert bytes(h.mu.mem_read(work,8))==bytes(h.mu.mem_read(buf+len(packet),8))==sentinel
        return (-1 if rc==0xffffffff else rc),bytes(h.mu.mem_read(buf,len(packet)))
    return invoke


def run(folder,tmp):
    s=Scenario(*component_modules(folder));h,p=s.ap,s.cp
    encode=attach(h,tmp,False);restore=attach(p,tmp,True)
    with (folder/'lib/appFw.so').open('rb') as f:
        f.seek(SEND);gate=f.read(4);f.seek(0x31c9590);entry=f.read(4)
    sender=OrdinarySend(h,gate,entry);ids={};epoch=43
    def select(slot):
        assert h.request(ap.REQ_PREVIEW,slot)==0;buf=p.SCRATCH+0x6000
        assert p.call(p.syms['a9clut_cp_read_selection'],buf);ids[slot]=bytes(p.mu.mem_read(buf,72))
    select(0); tagged=[]
    for i in (0,1):
        batch=sender.run(DEFAULTS,sequence=SEQ,native_values=DEFAULTS,capture_applied=True,during=(lambda:select(1)) if not i else None)
        rec=sender.applied[:8]+sender.applied[16:];assert rec==ids[i]
        rc,wire=encode(batch,epoch,rec);assert rc==1 and wire==tag(batch,epoch,rec)
        tagged.append((batch,wire))
    assert tagged[0][0]==tagged[1][0] and tagged[0][1]!=tagged[1][1]
    assert h.request(ap.REQ_OFF)==0
    for i in (1,0):
        b,w=tagged[i]
        assert restore(w,epoch,ids[i])==(1,b)
        for ep,rec,n in ((epoch,ids[1-i],len(b)),(epoch+1,ids[i],len(b)),(epoch,None,len(b)),(epoch,ids[i],len(b)-1)):
            assert restore(w,ep,rec,n)==(-1,w)
        for off in (OFFSETS[-1],4,0xa4f):
            bad=bytearray(w);bad[off]^=1;assert restore(bad,epoch,ids[i])==(-1,bad)
        assert encode(w,epoch,ids[i])==(-1,w)
        assert encode(b,0,ids[i])==(-1,b)
        assert encode(b,epoch,None)==restore(b,epoch,None)==(0,b)
    print('PASS AArch64 encode / Thumb restore: 2 interleaved publications, native Off, reversed delivery, full-batch restoration, unchanged failure buffers.')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('folder',type=Path)
    with TemporaryDirectory() as d:run(parser.parse_args().folder,Path(d))
