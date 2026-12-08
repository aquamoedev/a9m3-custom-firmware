"""Execute one native 16-group EVF construction through its destination stores.

An optional separately prepared endpoint family is supplied at the native
reader return, in emulated data only. No patched code, menu scheduling or
display publication is inferred from this replay.
"""
from struct import pack, unpack
from unicorn import UC_HOOK_CODE
from factory_evf_matrix_codec import Matrix, STOCK, STACK, TASK
from factory_still_color_base import MATRIX_BANK, TEMPLATE, CN2_SHA256
from hashlib import sha256


class Slot(Matrix):
    ranges=Matrix.ranges+((0x7aa8c4,0x7aa934,None),(0x7aaa46,0x7aaa94,None),
           (0x7aad00,0x7aad80,None),(0x7abf36,0x7abf66,None),
           (0x2489c4,0x248a86,None),(0x7ab662,0x7ab788,None))

    def __init__(self):
        super().__init__(STOCK)
        self.d=TASK+0x1800
        self.map(self.d,0x1000)
        self.map(MATRIX_BANK,0x8000)
        self.map(0x182f150)
        self.map(0xd92bd8)
        stock=STOCK.read_bytes()
        self.vm.mem_write(0xd92bd8,stock[0xd92bd8-0x108000:0xd92bd8-0x108000+18])
        template=TEMPLATE.read_bytes()
        assert sha256(template).hexdigest()==CN2_SHA256
        self.vm.mem_write(MATRIX_BANK,template[0x1d24c4:0x1d24c4+0x7000])
        self.vm.hook_add(UC_HOOK_CODE,self.reader_return,begin=0x7aa934,end=0x7aa934)

    def reader_return(self,mu,pc,size,data):
        g=self.reg('r5')
        assert g==len(self.seen)
        self.seen.append(g)
        if self.source is not None:
            group=self.source(g)
            assert len(group)==54
            mu.mem_write(STACK-0x400+0x28c,group)

    def producer_objects(self):
        # Native setup values in this invocation frame, read from two objects.
        sp=STACK-0x400
        e,=self.words(sp+0x24,1)
        f,=self.words(sp+0x10,1)
        return self.words(e+4,1)[0],self.words(f+8,1)[0]

    def build_slot(self,source=None,*,first_override=False,last_override=False,correct=True,slot_base=None):
        self.source,self.seen=source,[]
        sp,e,h,b,f,d=STACK-0x400,TASK+0x800,TASK+0x900,TASK+0xa00,TASK+0xd00,self.d
        if slot_base is not None:
            assert slot_base in (0x2128228,0x2128228+0x1a24)
            self.map(slot_base,0x1a24)
            b=slot_base+0x650
            d=slot_base+0x2ec+0x3e4-0x5c
        self.put(e,h,b); self.put(f+8,d)
        self.vm.mem_write(d,b'\xa5'*0x200)
        self.vm.mem_write(d+10,b'\0')
        self.vm.mem_write(h+0x1a,bytes([int(first_override)]))
        self.vm.mem_write(h+3,b'\1')
        self.vm.mem_write(h+0x34,bytes([int(correct)]))
        self.vm.mem_write(b+3,b'\1')
        self.vm.mem_write(b+0x25,b'\0')
        self.vm.mem_write(b+0x1a0,pack('<3H',1024,1024,1024))
        # In the real slot the first diagonal begins immediately after
        # the 288-byte matrix array. Do not poison it as a test sentinel.
        guard=bytes(self.vm.mem_read(d+0x17c,6))
        self.vm.mem_write(0x183a10b,bytes([int(last_override)]))
        self.vm.mem_write(0x1839856,b'\0')
        self.vm.mem_write(0x182f150,b'\0')
        for offset,v in ((0,sp+0x2b0),(0xc,sp+0x29e),(0x10,f),(0x24,e),(0x20,0),
                         (0x3c,103),(4,64),(8,75),(0x38,117)):
            self.put(sp+offset,v)
        self.run(0x7aa8c4,0x7aad80,sp=sp,r5=0,r6=e,r8=102,r9=0xffff8000,r10=154,r11=f,count=200000)
        assert self.seen==list(range(16))
        assert self.vm.mem_read(d+0x5b,1)==b'\xa5' and self.vm.mem_read(d+0x17c,6)==guard
        assert self.vm.mem_read(d+0x18d,16)==self.vm.mem_read(0x18329a4,16)
        assert self.vm.mem_read(d+0x19e,2)==self.vm.mem_read(0x18329da,2)
        return bytes(self.vm.mem_read(d+0x5c,288))
