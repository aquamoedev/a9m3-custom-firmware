"""Exercise retired-book callbacks with the book page inaccessible.
Other callback arguments are valid fixtures. No race during a running callback
is simulated: lifecycle owner must still stop users before reset/close.
"""
import struct

def check(peer,book):
    p=peer;w=p.SCRATCH+0x10000;task=0x12345000;ticket=512
    p.mu.mem_write(w,bytes(0x1000))
    a,b,c,inp,out=w,w+0x40,w+0x80,w+0x100,w+0x200
    p.mu.mem_write(a,struct.pack('<II',0,task+0x343c))
    p.mu.mem_write(b,struct.pack('<III',0,0,task+0x343c+0x24))
    # A fully eligible creation record must reach the book guard, not return
    # early merely because phase or snapshot evidence is absent.
    raw=bytearray(104)
    struct.pack_into('<5I',raw,0,0x4500800,task,3,23,23)
    struct.pack_into('<Q6I',raw,24,1,23,0x43505332,0,100,0,0)
    p.mu.mem_write(c,bytes(raw))
    p.mu.mem_write(inp,struct.pack('<4I',w+0x500,w+0x500,w+0x600,0))
    cases=(
        ('read_selection',(book,ticket,task,out),()),
        ('lookup',(book,ticket,task+0x343c),()),
        ('bind_st',(book,ticket,task),()),
        ('before_final_return',(book,task),()),
        ('read_tone',(book,ticket,task,out),()),
        ('pqd_sources',(book,ticket,task+0x20,out),()),
        ('write_cc1',(book,ticket,a,b),(out,)),
        ('write_matrix',(book,ticket,a,0),(out,)),
        ('grid_source',(book,ticket,a,out),()),
        ('direct_gamma',(book,ticket,task,inp),(out,)),
        ('develop_cc1',(book,a,b,out),()),
        ('develop_matrix',(book,a,0,out),()),
        ('develop_grid',(book,a,out),()),
        ('develop_observed_cc1',(book,a,b,inp),(out,)),
        ('develop_observed_matrix',(book,a,0,inp),(out,)),
        ('ordinary_image_acquired',(book,c,0x4500800,task),(w+0x700,task)),
    )
    for name,args,stack in cases:
        sentinel=b'\xa5'*624;p.mu.mem_write(out,sentinel)
        assert p.call(p.syms['a9photo_'+name],*args,stack_words=stack)==0,name
        assert bytes(p.mu.mem_read(out,len(sentinel)))==sentinel,name
    print('PASS 16 stale callback entry points: no retired-book read and no output mutation')
