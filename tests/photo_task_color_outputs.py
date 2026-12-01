"""Check non-Gamma photo data of a task *created from a received settings batch*.
Not a pixel renderer. The native dynamic CC1 delta and matrix diagonals are fixture
inputs. Grid output is written by the stock CP packer against the A7 permutation.
"""
import struct
from factory_grid_work import FactoryGridWork
from test_photo_task_binding import DESC, ap

class PhotoOutputs:
    def __init__(self, pool):
        self.pool=pool;self.grid=FactoryGridWork(pool.peer)
        self.ctx=pool.work+0x1400;self.choice=self.ctx+0x40;self.out=pool.work+0x1500

    def check(self,ticket,task,recipe,look):
        pool=self.pool;p=pool.peer;m=p.mu
        ctx,choice,out=self.ctx,self.choice,self.out
        m.mem_write(ctx,struct.pack('<III',0,task+DESC,0));pool.put(choice+8,task+DESC+0x24)
        def guarded(name,args,size,expected):
            guard=b'\xa5'*4;old=guard+b'\xde'*size+guard;m.mem_write(out-4,old)
            rc=p.call(p.syms['a9photo_'+name],pool.book,ticket,*args,stack_words=(out,))
            got=bytes(m.mem_read(out-4,len(old)));assert rc==int(expected is not None),(name,ticket,hex(task),rc)
            assert got==(guard+expected+guard if expected is not None else old),name
            return got[4:-4]
        cc=mx=None
        if look is not None:
            src=struct.unpack('<24h',look['photo'][:48]);delta=(1,-1,2,-2,3,-3,4,-4)
            base=[i+j for i,j in zip(src[:8],delta,strict=True)]
            cc=struct.pack('<24H',*(n&65535 for n in base+[base[i%8]+v for i,v in enumerate(src[8:])]))
            mx=struct.unpack('<288h',look['photo'][48:624])
        outputs=[guarded('write_cc1',(ctx,choice),48,cc)];groups=[]
        for g in range(16 if mx else 1):
            diag=[1024+g,2048-g,1536];m.mem_write(task+DESC+0x1a0,struct.pack('<3H',*diag))
            expected=None
            if mx:
                vals=[]
                for e in range(3):
                    off=(16*e+g)*6;vals.extend(ap.m1.native_codec.expand_matrix(list(mx[off:off+6]),diag))
                expected=struct.pack('<27h',*vals)
            groups.append(guarded('write_matrix',(ctx,g),54,expected))
        outputs.append(b''.join(groups))
        m.mem_write(out-4,b'\xa5'*12);rc=pool.call('grid_source',ticket,ctx,out)
        if look is None:
            assert not rc and bytes(m.mem_read(out-4,12))==b'\xa5'*12;return
        assert rc and bytes(m.mem_read(out-4,4))==bytes(m.mem_read(out+4,4))==b'\xa5'*4
        outputs.append(self.grid.run(ctx,pool.word(out),recipe['parameters']['grid']['photo']))
        return tuple(outputs)
