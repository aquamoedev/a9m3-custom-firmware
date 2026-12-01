"""Exercise the compiled receipt preparation against the actual CP directory.
The callback returns the same legacy tuple only for the existing flow harness;
C status and zeroed identity are independently checked before that projection.
"""
import struct
from unicorn import UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE

class Prepare:
    def __init__(self,peer):
        self.p=peer;self.src=peer.SCRATCH+0x8000;self.out=peer.SCRATCH+0x9000
        self.fn=peer.syms['a9photo_receive_prepare']
    def invoke(self,wire,source=0x80020002,n=None):
        p=self.p;n=len(wire) if n is None else n
        guard=b'\xa5'*8
        p.mu.mem_write(self.src-8,guard+bytes(wire)+guard)
        # A previous successful receipt is intentionally not reset here.
        p.mu.mem_write(self.out-8,guard);p.mu.mem_write(self.out+2720,guard)
        touches=[]
        hook=p.mu.hook_add(UC_HOOK_MEM_WRITE,lambda m,t,a,n,v,u:touches.append(a),begin=self.src-8,end=self.src+len(wire)+7)
        try:rc=p.call(self.fn,self.src,n,source,self.out)&0xffffffff
        finally:p.mu.hook_del(hook)
        assert not touches and bytes(p.mu.mem_read(self.src-8,len(wire)+16))==guard+bytes(wire)+guard
        assert bytes(p.mu.mem_read(self.out-8,8))==bytes(p.mu.mem_read(self.out+2720,8))==guard
        status,reserved=struct.unpack('<II',p.mu.mem_read(self.out,8));identity=bytes(p.mu.mem_read(self.out+8,72))
        assert status==({0:1,1:2}.get(rc,0)) and reserved==0
        if rc!=1:assert identity==bytes(72)
        return rc,bytes(p.mu.mem_read(self.out+80,len(wire))),identity
    def __call__(self,wire):
        rc,clean,identity=self.invoke(wire)
        # Legacy oracle expects unchanged original packet on rejection; receipt
        # batch data is never forwarded when status=0.
        return rc,clean if rc in (0,1) else bytes(wire),identity if rc==1 else b'\xfe'*72
    def reject_controls(self,wire):
        assert self.invoke(wire)[0]==1
        for source,n in ((0x80020003,len(wire)),(0x80020002,len(wire)-1),(0x80020002,len(wire)+1)):
            reads=[];p=self.p
            hook=p.mu.hook_add(UC_HOOK_MEM_READ,lambda m,t,a,n,v,u:reads.append(a),begin=self.src,end=self.src+len(wire)-1)
            try:assert self.invoke(wire,source,n)[0]==0xffffffff
            finally:p.mu.hook_del(hook)
            assert not reads
        p=self.p;before=bytes(p.mu.mem_read(self.out,2720))
        assert p.call(self.fn,self.out+80,2640,0x80020002,self.out)&0xffffffff==0xffffffff
        assert bytes(p.mu.mem_read(self.out,2720))==before
        print('PASS receive preparation: source/size rejected before input reads; old identity cleared; original input never written; alias rejected without mutation.')
