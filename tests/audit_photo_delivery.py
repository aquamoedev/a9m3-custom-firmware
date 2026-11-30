"""Fault schedule for real AP-generated jobs. Only the transport and schedule
are simulated. Each licensed effect runs the existing nine stock color
handlers; there is no storage, shutter or live camera in this test."""
import struct
import zlib


def check(h,p,trace,a,b,off,native):
    epoch=0x31a59e
    h.mu.mem_map(0x48000000,0x4000)
    p.mu.mem_map(0x48000000,0x5000)
    # The two addresses name independent RAM in different processors.
    tx=rx=0x48000000
    src=wire=tx+0x1000
    ack=rx+0x2000
    saved=tx+0x3000
    assert off[80:-8]==native and sum(x!=y for x,y in zip(native,a[80:-8],strict=True))==8
    def ap(name,*args): return h.call('a9photo_'+name,*args)
    def cp(name,*args): return p.call(p.syms['a9photo_'+name],*args)
    assert ap('lane_init',tx,epoch) and cp('lane_init',rx,epoch)
    def stage(job):
        h.mu.mem_write(src,job)
        h.mu.mem_write(saved,native)
        ptr=ap('tx_stage',tx,src,saved,len(native))
        assert ptr
        parts=[]
        for i,n in enumerate((1020,1020,748)):
            assert ap('tx_piece',tx,i,ack)==n
            part=bytes(h.mu.mem_read(ack,n))
            assert struct.unpack_from('<I',part,16)[0]==zlib.crc32(part[:16]+part[20:])
            parts.append(part)
        assert not ap('tx_piece',tx,3,ack)
        assert not ap('tx_stage',tx,src,saved,len(native))
        h.mu.mem_write(saved,b'\xcc'*len(native))  # original AP frame no longer exists
        return tuple(parts)
    def offer(data):
        p.mu.mem_write(wire,data)
        return cp('rx_piece',rx,wire,len(data))
    def receipt():
        assert cp('rx_receipt',rx,ack)
        return bytes(p.mu.mem_read(ack,16))
    def response(data):
        h.mu.mem_write(ack,data)
        return ap('tx_receipt',tx,ack,saved,len(native))
    effects=[]
    def effect(job,native_only=False):
        if native_only:
            # Fallback uses only the preexisting native settings send.
            trace.current=None
            fallback=bytes(h.mu.mem_read(saved,len(native)))
            assert fallback==native
            out=trace.receiver.receive(fallback)
            assert len(out.writes)==9
            trace.native.stage(out.settings_payload)
        else:
            assert trace.deliver(job)
        effects.append((fallback if native_only else job[80:-8],trace.current))

    # Timeout while the first delivery has not arrived. A timeout on its
    # own is not permission to use the native sender. Cancel arrives first.
    one=stage(a)
    assert not offer(one[0][:-1]) and not cp('rx_receipt',rx,ack)
    assert cp('rx_cancel',rx,epoch,1)
    lost_cancel=receipt()
    assert all(offer(piece) for piece in one) and not cp('rx_start',rx,epoch,1)
    assert cp('rx_cancel',rx,epoch,1) and receipt()==lost_cancel
    assert response(lost_cancel)==2 and response(lost_cancel)==0
    effect(a,True)
    assert ap('tx_finish_fallback',tx,epoch,1,1)
    assert not ap('tx_finish_fallback',tx,epoch,1,1)

    # Two distinct original calls can have identical bytes. Duplicate
    # suppression uses the delivery ID, not CRC, recipe or native sequence.
    previous=one
    for serial,item in ((2,a),(3,a),(4,b)):
        d=stage(item)
        assert struct.unpack_from('<II',d[0])==(epoch,serial)
        assert response(lost_cancel)==0
        assert offer(d[2]) and not offer(previous[1]) and offer(d[2])
        assert not cp('rx_start',rx,epoch,serial)
        assert offer(d[0]) and response(receipt())==0 and not cp('rx_start',rx,epoch,serial)
        bad=bytearray(d[0]); bad[40]^=1
        assert not offer(bytes(bad))  # corruption in transit
        struct.pack_into('<I',bad,16,zlib.crc32(bad[:16]+bad[20:]))
        assert not offer(bytes(bad))  # same ID/index, conflicting already held bytes
        assert offer(d[1])
        ptr=cp('rx_start',rx,epoch,serial)
        assert ptr and bytes(p.mu.mem_read(ptr,2728))==item
        assert offer(d[0]) and not cp('rx_start',rx,epoch,serial)
        assert cp('rx_cancel',rx,epoch,serial) and response(receipt())==0
        effect(bytes(p.mu.mem_read(ptr,2728)))
        assert cp('rx_finish',rx,epoch,serial,1)
        lost=receipt()
        assert all(offer(piece) for piece in d) and not cp('rx_start',rx,epoch,serial)
        assert cp('rx_cancel',rx,epoch,serial) and receipt()==lost
        damaged=bytearray(lost); damaged[8]^=1  # DONE would become CANCELED
        assert response(bytes(damaged))==0
        assert response(lost)==1 and response(lost)==0
        previous=d
    # Cancellation after partial delivery permanently bars its late pieces.
    five=stage(b)
    assert offer(five[1]) and cp('rx_cancel',rx,epoch,5)
    assert all(offer(piece) for piece in five) and not cp('rx_start',rx,epoch,5)
    assert response(receipt())==2
    effect(b,True)
    assert ap('tx_finish_fallback',tx,epoch,5,1)
    # Failure after entering native processing is ambiguous. It may already
    # have produced an effect. Neither retry nor cancellation gets a second.
    six=stage(off)
    assert all(offer(piece) for piece in six)
    ptr=cp('rx_start',rx,epoch,6)
    assert ptr
    effect(bytes(p.mu.mem_read(ptr,2728)))
    assert cp('rx_finish',rx,epoch,6,0) and cp('rx_cancel',rx,epoch,6)
    assert response(receipt())==3 and not cp('rx_start',rx,epoch,6)
    h.mu.mem_write(saved,native)
    assert not ap('tx_stage',tx,src,saved,len(native)) and not cp('lane_init',rx,epoch+1)
    assert cp('lane_init',rx+0x3000,epoch+1)  # different, freshly drained fixture session
    p.mu.mem_write(wire,one[0])
    assert not cp('rx_piece',rx+0x3000,wire,len(one[0]))
    assert [batch for batch,_ in effects]==[native,a[80:-8],a[80:-8],b[80:-8],native,native]
    assert [identity for _,identity in effects]==[
        None,trace.resolve(a)[1],trace.resolve(a)[1],trace.resolve(b)[1],None,None]
    print('6 native settings executions for 6 calls: dropped/corrupt replies, two canceled '
          'deliveries, identical intentional repeats, uncertain completion and old session distinguished.')
    # Leave the ambiguous session without granting a fallback. Keep live
    # borrowed bytes until their owner returns, even across two disconnects.
    for endpoint,lane in ((ap,tx),(cp,rx)):
        endpoint('lane_retire',lane)
        assert not endpoint('lane_reopen',lane,epoch)
        assert endpoint('lane_reopen',lane,epoch+1)
    old=stage(off)
    assert all(offer(piece) for piece in old)
    ptr=cp('rx_start',rx,epoch+1,1)
    assert ptr
    for _ in range(2):
        cp('lane_retire',rx)
        assert not cp('lane_reopen',rx,epoch+2)
        assert not offer(old[0]) and not cp('rx_cancel',rx,epoch+1,1)
        assert not cp('rx_receipt',rx,ack)
    ap('lane_retire',tx)
    assert not ap('tx_piece',tx,0,ack)
    assert bytes(p.mu.mem_read(ptr,len(off)))==off
    assert not cp('rx_finish',rx,epoch+2,1,1)
    assert cp('rx_finish',rx,epoch+1,1,1) and not cp('rx_receipt',rx,ack)
    for endpoint,lane in ((ap,tx),(cp,rx)):
        assert endpoint('lane_reopen',lane,epoch+2)
    new=stage(a)
    assert offer(new[1]) and not offer(old[0])
    assert not cp('rx_finish',rx,epoch+1,1,1)
    assert cp('rx_cancel',rx,epoch+2,1)
    withdrawn=receipt()
    assert response(withdrawn)==2
    for _ in range(2):
        ap('lane_retire',tx)
        assert not ap('lane_reopen',tx,epoch+3) and not response(withdrawn)
    assert not ap('tx_finish_fallback',tx,epoch+1,1,0)
    assert ap('tx_finish_fallback',tx,epoch+2,1,0)
    assert ap('lane_reopen',tx,epoch+3) and not response(withdrawn)

    # Actual CP color boot entry clears its banks. Fresh lane storage is a
    # fixture assumption, not a claim about the stock OS queue across reset.
    assert trace.resolve(a)[0]==1
    p.call(p.syms['a9clut_cp_boot_init'])
    assert trace.resolve(a)[0]!=1 and trace.resolve(off)==(0,None)
    rx=0x48004000
    assert not offer(old[0])  # initially disabled
    assert cp('lane_init',rx,epoch+1)
    assert all(offer(piece) for piece in old)
    ptr=cp('rx_start',rx,epoch+1,1)
    assert ptr and bytes(p.mu.mem_read(ptr,len(off)))==off
    assert cp('rx_finish',rx,epoch+1,1,1)
    cp('lane_retire',rx)
    assert cp('lane_reopen',rx,epoch+3)
    assert not any(offer(piece) for piece in old)
    print('Reset replay: reused epoch admitted the old Off job; fresh epoch rejected it. '
          'Disconnect granted no fallback or completion; both borrowers drained before reuse.')
