"""Original NextCapExclusion -> lens sequencer wait chain.

Synthetic state/timestamp fixtures, real stock/patched instructions. This proves
conditional delay arithmetic, NOT a measured third-party 15-fps restriction.
OS flag queries, monotonic clock, timer services and diagnostic sinks are stubs.
No vendor or motor-ready result is stubbed into the function under test.
"""
from pathlib import Path
import sys
import struct
import unittest
from unicorn import arm_const as a

sys.path.insert(0,str(Path(__file__).resolve().parent))
from lens_unlock_replay import CP, OUT, builder

LENS_WAIT=0x1AA50E8
EXCLUSION=0x1B026AC
NOW=100000


def fixture(image,deadline,period=33*256,*,enabled=True):
    vm=CP(image);events=[]
    vm.u.mem_write(LENS_WAIT,bytes(0x100))
    # Native default sequencer object/vtable, not a hook returning ready.
    vm.word(LENS_WAIT,0x13B7584)
    vm.word(LENS_WAIT+8,2);vm.word(LENS_WAIT+12,1)
    vm.byte(LENS_WAIT+20,int(enabled));vm.byte(LENS_WAIT+21,1)
    vm.word(LENS_WAIT+24,deadline);vm.word(LENS_WAIT+28,deadline)
    vm.word(0x1AA5184,0);vm.word(0x1AA51D8,0)
    for address in (0x1BD0D53,0x1BCDB44,0x17AF380,0x17AF382,0x17AF349,0x1B0304F):vm.byte(address,0)
    vm.u.mem_write(EXCLUSION,bytes(32))
    vm.byte(EXCLUSION,1);vm.word(EXCLUSION+4,1);vm.word(EXCLUSION+12,period)
    def service(name,ret=0):
        def hook(peer):
            args=[peer.u.reg_read(r) for r in (a.UC_ARM_REG_R0,a.UC_ARM_REG_R1,a.UC_ARM_REG_R2,a.UC_ARM_REG_R3)]
            events.append((name,args));peer.ret(ret)
        return hook
    def flag_query(peer):
        peer.u.mem_write(peer.u.reg_read(a.UC_ARM_REG_R1),bytes(8));peer.ret(0)
    vm.boundaries={0x6412AC:flag_query,0x803750:service('clock',NOW),
                   0xB0B262:service('lens_trace'),0xB0B282:service('lens_trace2'),
                   0xBDDFC4:service('capture_trace'),0x502D20:service('timer_cancel'),
                   0x502D84:service('timer_arm'),0x648F38:service('context'),
                   0x6400F0:service('event_set'),0x4FD288:service('completion_dispatch')}
    return vm,events


class LensWaitChainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock=builder.STOCK_CPAPP.read_bytes();builder.verify_stock(cls.stock)
        cls.patched=builder.apply_patches(cls.stock,builder.PROFILE,acknowledge_experimental=True)
        for lo,hi,digest in ((0xB1CD54,0xB1CDC2,'3f9619b1514c6c5af37b37b314c75f3e400865b39f2d69a45974ecc5a1fb0214'),
                             (0xB1D3FC,0xB1D40E,'48f837d6de9e1ec8c75e1f64ae7b6693ee7496c6e9ab58c489065b52a23ff589'),
                             (0xB1E8BE,0xB1E8FE,'fda789f87562d088a1ddfaff8f3d51d6bc2f3aa65ab60adf2b7bc1f327e52660'),
                             (0xB1B254,0xB1B274,'4077971cb6a474d2e941576277c2e85c018d7b5399935b4914107c185dd3588e'),
                             (0x4FAA14,0x4FAA60,'91e8d8e58f13f34ffe8cf676a5e4759a5dc47ce64d9089ef0038f60e7ade5183'),
                             (0xB19342,0xB1936C,'73ec210dc7f59bc68ea5ac5fda9e1a81def99c824a050fee112b1b78b02f9dfd'),
                             (0xB19392,0xB193BA,'be07e2653e8ac24ad54bae3dbffbbbe0b0a1ab617a0bc6a7785fa9562c9641b0'),
                             (0xB1A360,0xB1A3B0,'85d08a689a2137a988a6e3902863a59ea29fa7b01eb94c8dfb8f698dab7be3cc'),
                             (0xB1A3B0,0xB1A42E,'6d36d49573039b657ea65b6099997409f11d0e21e7786ebc9e968401edfc9186'),
                             (0x467EF4,0x468112,'3f68ae57a65db102c05da7c09e0774b62d59112eb9aa765486ad6b8a2564d68d'),
                             (0xAF47AE,0xAF4808,'68faba5f419f3b66f1a0fd86be4f66d1e3e04219067c06a6e941723a25151e05'),
                             (0xB19226,0xB19254,'9e56600ad4af99dddda88dd7761fab729b2a2efef091dabf9213c36c8fdd1be5'),
                             (0xB1A006,0xB1A05C,'c140d07ca176014b7e4421db6c82f1b3806d27714c0f9db7d05d23c341d9b2b4'),
                             (0xB1A44E,0xB1A474,'40df2deb5d12edc4e40ca1890683db85a54fb523c49b87ff3bb5cee9e35f1b3c'),
                             (0xAF6A3E,0xAF6AA6,'76fa8bb7908c46a9fed2e275bf5a8f65ed0fe84c9e766d98997ed0d6c5c4a804'),
                             (0x4509E8,0x450A70,'e142f7eba5415f81cfa3d81cb791647b2b0c297db2825a207e4c377ac4a35be3'),
                             (0xB271FE,0xB2721C,'9bfc047daf488f811b8e7ccb9a4b77c7bc4916a302563052a2db92f78cc93222'),
                             (0xB19B74,0xB19C30,'219c35b6f56aae8d711a17046cd40fb6a37c8d58af0fd8479f94b5e257dfad85'),
                             (0xAF70E4,0xAF7258,'2778d195741f051648305dc41f9c0f1695563e2495f05e9cfa5967f73d08c563'),
                             (0xB18C32,0xB18E6C,'0d70fd6e2b1dbf23628fb5c686a79a7ae11b80aba158ecb44b7028a923941cd1'),
                             (0xBB6B12,0xBB6C54,'efbe324c1135301bddea39d280d190f828d26a17adb2eda4c8bcc8c55933636d'),
                             (0xB193CE,0xB1940A,'f0dc4bd806764343c5901c151be015ea63f9707172e78d847b01027ae420350b')):
            assert builder.sha256(cls.stock[lo-builder.CP_LOAD_BASE:hi-builder.CP_LOAD_BASE])==digest

    def test_native_wait_chain_delay_is_conditional_not_fixed_vendor_cap(self):
        count=0
        for deadline,cycles in ((90000,0),(110000,0),(120000,1),(176000,1),(200000,2),(500000,6)):
            for period in (8*256,16*256,33*256):
                # Independently calculated positive-time branch, signed division truncates toward zero.
                residual=deadline-NOW-10000
                scaled=int(residual*256/2000)
                expected=0 if residual<=0 else min(6,max(1,(scaled+period-1)//period))
                if period==33*256:self.assertEqual(expected,cycles)
                outputs=[]
                for image in (self.stock,self.patched):
                    vm,events=fixture(image,deadline,period)
                    vm.run(0xBB6B12,EXCLUSION,1)
                    self.assertIn(0xADB866,vm.trace)
                    self.assertIn(0xB193CE,vm.trace)
                    self.assertIn(0xB18C32,vm.trace)
                    self.assertIn(0xB1A1E6,vm.trace) # native vtable predicate
                    if expected==0:
                        self.assertIn(0xB1EB8A,vm.trace) # ready transition queries actual mode state
                    elapsed=struct.unpack('<I',vm.read(EXCLUSION+24,4))[0]
                    self.assertEqual(elapsed,expected*period)
                    arms=[args for name,args in events if name=='timer_arm']
                    if expected:
                        self.assertEqual(vm.read(EXCLUSION,1),b'\x01')
                        self.assertEqual(len(arms),1)
                        self.assertEqual(arms[0][:2],[3,(expected*period*125)>>10])
                        self.assertEqual(struct.unpack('<I',vm.read(EXCLUSION+28,4))[0],1)
                    else:
                        self.assertEqual(arms,[])
                        self.assertEqual(vm.read(EXCLUSION,1),b'\x00')
                        self.assertEqual(struct.unpack('<I',vm.read(EXCLUSION+12,4))[0],0)
                    outputs.append((vm.read(EXCLUSION,32),events))
                    count+=1
                self.assertEqual(outputs[0],outputs[1])
        print(f'{count} real wait-chain runs: 0..6 conditional cycles; identical supplied states match (upstream policy selection may differ)')

    def test_id_mask_to_focuswait_to_release_delay_native_chain(self):
        # Same declared command mask, same state/timestamp. Only ID differs.
        # FocusWait entry is explicitly supplied; real AF-C reachability is NOT proven.
        for image in (self.stock,self.patched):
            outputs=[]
            for ident,advertise4a in ((0x8051,True),(0x8051,False),(0xC123,True)):
                vm,events=fixture(image,NOW)
                from lens_unlock_replay import LENS
                vm.lens(ident)
                vm.u.mem_write(LENS+1,b'\xff'*16)
                if not advertise4a:
                    command=0x4a;index=(command-1)//8;bit=(command-1)%8
                    vm.byte(LENS+1+index,255^(1<<bit))
                vm.byte(0x14BA660,1);vm.byte(0x1BD0D95,0)
                vm.run(0xB271FE,count=30000) # stock command-support table builder
                self.assertIn(0x4509E8,vm.trace)
                self.assertIn(0xB2FE16,vm.trace)
                vm.byte(0x14AE248,1);vm.byte(0x1AA41C4,0)
                vm.word(LENS_WAIT,0x13B759C) # native FocusWait object, vtable 10902c8
                vm.word(0x1AA51D8,1) # select non-override mode; exact physical AF enum unresolved
                vm.boundaries.update({0x644D0C:lambda peer:peer.ret(0),0x645164:lambda peer:peer.ret(0)})
                events.clear()
                vm.run(0xBB6B12,EXCLUSION,1)
                self.assertIn(0xB1A238,vm.trace)
                self.assertIn(0xB2F860,vm.trace)
                self.assertIn(0xB27A20,vm.trace)
                self.assertIn(0xB18C32,vm.trace)
                delayed=ident==0xC123 or not advertise4a
                self.assertEqual(vm.read(0x17B0B28+0x4A,1),bytes([not delayed]))
                self.assertEqual(struct.unpack('<I',vm.read(EXCLUSION+24,4))[0],33*256 if delayed else 0)
                self.assertEqual(bool([e for e in events if e[0]=='timer_arm']),delayed)
                outputs.append(delayed)
                if delayed:
                    # No ACK/state transition: another invocation can defer AGAIN.
                    vm.run(0xBB6B12,EXCLUSION,1)
                    self.assertEqual(struct.unpack('<I',vm.read(EXCLUSION+24,4))[0],66*256)
                    # Native FocusWait event7 path with state+10==5 returns to default
                    # and marks completion. Event arrival is a fixture, not a physical ACK.
                    vm.word(LENS_WAIT+16,5)
                    vm.run(0xB1A006,0x13B759C,LENS_WAIT,7)
                    self.assertEqual(struct.unpack('<I',vm.read(LENS_WAIT,4))[0],0x13B7584)
                    # Service fixture advances monotonic time by the two elapsed
                    # periods. Repeating callbacks at frozen time is not a real timer.
                    vm.boundaries[0x803750]=lambda peer:peer.ret(NOW+132000)
                    vm.run(0xBB6B12,EXCLUSION,1)
                    self.assertEqual(vm.read(EXCLUSION,1),b'\x00')
            self.assertEqual(outputs,[False,True,True])
        # A low-capability Sony-like fixture and a filtered third-party fixture both
        # wait. Bypassing this test globally would remove genuine synchronization.

    def test_native_move_command_selects_focuswait_with_declared_support(self):
        from lens_unlock_replay import LENS
        for ident,advertise4a,expected_opcode in ((0x8051,True,0x4A),(0x8051,False,0x34),(0xC123,True,0x34)):
            vm=CP(self.stock);vm.lens(ident)
            vm.u.mem_write(LENS+1,b'\xff'*16)
            if not advertise4a:vm.byte(LENS+10,0xFD) # cmd4A = bitmap bit1 in byte9
            vm.byte(0x14BA660,1);vm.byte(0x1BD0D95,0)
            vm.run(0xB271FE,count=30000)
            vm.byte(0x14AE248,1);vm.byte(0x1AA41C4,0)
            request=0x1AA05F8+40
            vm.u.mem_write(0x1AA05F8,bytes(0x80))
            vm.byte(request+4,1);vm.word(request+8,123);vm.byte(request+12,1)
            callback=0xB2FC71 # isolated callback fixture; never the actual classifier getter
            vm.word(request+0x28,callback)
            vm.u.mem_write(LENS_WAIT,bytes(0x100));vm.word(LENS_WAIT,0x13B7598)
            vm.word(LENS_WAIT+16,1);vm.word(LENS_WAIT+60,200000)
            vm.byte(LENS_WAIT+20,1);vm.byte(LENS_WAIT+21,1);vm.word(LENS_WAIT+8,2)
            vm.byte(0x1393B20+0x2772,0)
            sends=[];alarms=[];callbacks=[]
            def send(peer):
                ptr=peer.u.reg_read(a.UC_ARM_REG_R0)
                sends.append((peer.read(ptr,24),peer.u.reg_read(a.UC_ARM_REG_R1)))
                peer.ret(0)
            def alarm(peer):
                alarms.append((peer.u.reg_read(a.UC_ARM_REG_R0),peer.u.reg_read(a.UC_ARM_REG_R1)))
                peer.ret(0)
            def accepted(peer):callbacks.append(peer.u.reg_read(a.UC_ARM_REG_R0));peer.ret(0)
            vm.boundaries={0x803750:lambda peer:peer.ret(NOW),0x451E58:send,0x45242C:send,
                           0xB0B262:lambda peer:peer.ret(0),0xBDF3E2:lambda peer:peer.ret(0),
                           0x63C76C:lambda peer:peer.ret(0),0x63C278:alarm,callback&~1:accepted}
            vm.run(0xB19B74,0x13B7598,LENS_WAIT)
            self.assertEqual(len(sends),1)
            self.assertEqual(sends[0][0][0],expected_opcode)
            self.assertEqual(struct.unpack('<I',vm.read(LENS_WAIT,4))[0],0x13B759C)
            self.assertEqual(alarms,[(11,50)]) # native conversion of supplied future timestamp
            self.assertEqual(callbacks,[0] if expected_opcode==0x4A else [])
            self.assertIn(0xAF70E4,vm.trace)
        # Send acceptance and ACK timing are different. No UART execution in this test.

    def test_native_response_queue_and_timeout_are_not_equivalent_completion(self):
        # Execute packet-result handling, queue descriptor creation, and deferred
        # native callback. Only response lookup and queue scheduling are fixtures.
        for image in (self.stock,self.patched):
            for status,valid in ((0,1),(0,0),(0xF0,1),(0xF1,1)):
                vm,_=fixture(image,NOW)
                vm.word(LENS_WAIT,0x13B759C);vm.word(LENS_WAIT+16,5)
                vm.word(0x1AA5184,0);vm.word(0x1AA0650,0)
                vm.u.mem_write(OUT,b'\x34\x00\x00\x00')
                queued=[]
                def queue(peer):
                    descriptor=peer.u.reg_read(a.UC_ARM_REG_R1)
                    queued.append(struct.unpack('<5I',peer.read(descriptor,20)))
                    peer.ret(0)
                def response(peer):
                    self.assertEqual(peer.u.reg_read(a.UC_ARM_REG_R2),0x34)
                    dest=peer.u.reg_read(a.UC_ARM_REG_R0)
                    peer.u.mem_write(dest,struct.pack('<II',valid,OUT));peer.ret(0)
                vm.boundaries.update({0x566464:queue,0xB26E66:response})
                vm.run(0xAF47AE,status)
                # Queueing alone does not mutate FocusWait to complete.
                self.assertEqual(struct.unpack('<I',vm.read(LENS_WAIT,4))[0],0x13B759C)
                if status in (0xF0,0xF1):
                    self.assertEqual(queued,[])
                else:
                    self.assertEqual(queued,[(0x7A6F35,0,0xB190F1,0,0)])
                    vm.run(queued[0][2]&~1)
                    self.assertIn(0xB188AA,vm.trace)
                    self.assertIn(0xB1A006,vm.trace)
                    self.assertEqual(struct.unpack('<I',vm.read(LENS_WAIT,4))[0],0x13B7584)
                    self.assertEqual(struct.unpack('<I',vm.read(LENS_WAIT+16,4))[0],4)
            # Focus-drive alarm dispatches event 13, NOT response event 7. In this
            # FocusWait state it clears +4D but does not itself complete the wait.
            vm,_=fixture(image,NOW)
            vm.word(LENS_WAIT,0x13B759C);vm.word(LENS_WAIT+16,5);vm.byte(LENS_WAIT+77,1)
            vm.word(0x1AA5184,0);vm.word(0x1AAFD8C,0xAF7353)
            queued=[]
            vm.boundaries[0x566464]=queue
            vm.run(0xB2D94E)
            self.assertEqual(queued,[(0x7A6F35,0,0xB19245,0,0)])
            vm.run(queued[0][2]&~1)
            self.assertIn(0xB188FA,vm.trace)
            self.assertEqual(vm.read(LENS_WAIT+77,1),b'\x00')
            self.assertEqual(struct.unpack('<I',vm.read(LENS_WAIT,4))[0],0x13B759C)
        # This is not a hang proof: other tasks/transitions remain outside scope.

    def test_alternate_wait_path_pending_flags_and_deadline(self):
        # B193CE dispatch is not always the 0..6-cycle legacy algorithm.
        for image in (self.stock,self.patched):
            for active,changed,timed in ((0,0,0),(1,0,0),(1,1,0),(0,0,1),(1,1,1)):
                for elapsed in (0,65999,66000,100000):
                    vm=CP(image);vm.word(0x1AA5184,3)
                    vm.byte(0x1BD0CB1,active);vm.byte(0x1BD0CB2,changed)
                    vm.byte(0x1BCB298,timed);vm.word(0x1AA07FC,NOW)
                    vm.byte(0x1BCB297,0)
                    vm.boundaries={0x803750:lambda peer:peer.ret(NOW+elapsed)}
                    got=vm.run(0xB193CE,0,33*256,OUT)
                    self.assertEqual(got,int(bool(active and changed) or bool(timed and elapsed<66000)))
                    self.assertIn(0xB1A44E,vm.trace)
                    self.assertNotIn(0xB18C32,vm.trace)
                    self.assertEqual(vm.read(0x1BCB298,1),bytes([timed if elapsed<66000 else 0]))
        # 66000 here is a raw clock-count threshold from 2000*p>>8, not
        # independently calibrated milliseconds or a vendor-selected FPS value.

    def test_capture_interval_selects_queued_sequencer_mode(self):
        # Original capture-init selector -> thunks -> queue -> original mode setter.
        # Native helpers reset supplied zero/empty ring buffers; no fake mode result.
        state=0x2100000
        for image in (self.stock,self.patched):
            for interval in (0,8,16,32,33,66,120):
                for flow in (0,3,4):
                    for override in (0,1):
                        vm=CP(image);vm.u.mem_write(state,bytes(0x7000))
                        vm.word(state+0xBEC,flow);vm.word(state+0x9F4,interval)
                        vm.word(0x1AA5184,0);vm.byte(0x1B03048+0xC1,override)
                        vm.u.reg_write(a.UC_ARM_REG_R9,state)
                        vm.u.reg_write(a.UC_ARM_REG_R11,0x1B03048)
                        vm.u.mem_write(0x171DD50,bytes(0x100))
                        vm.u.mem_write(0x1AA0478,bytes(0x200))
                        vm.word(0x1AA0478+0x84,0x2151000)
                        vm.word(0x1AA0478+0x80,0x2151100)
                        vm.word(0x1AA07F4,0)
                        queued=[]
                        def queue(peer):
                            p=peer.u.reg_read(a.UC_ARM_REG_R1)
                            queued.append((struct.unpack('<5I',peer.read(p,20)),peer.u.reg_read(a.UC_ARM_REG_R2)))
                            peer.ret(0)
                        vm.boundaries={0x566464:queue,0xB0B262:lambda peer:peer.ret(0)}
                        vm.run(0x4FAA14,end=0x4FAA5E)
                        chosen=2 if flow==4 and (1<=interval<=32 or override) else 1
                        self.assertEqual(queued, [((0x8D619F,0,0xB1A3B1,0,0),chosen)])
                        self.assertEqual(struct.unpack('<I',vm.read(0x1AA5184,4))[0],0)
                        vm.run(queued[0][0][2]&~1,queued[0][1])
                        self.assertEqual(struct.unpack('<I',vm.read(0x1AA5184,4))[0],chosen)
                        self.assertEqual(vm.read(0x1BD0CB1,1),bytes([chosen==2]))
                        self.assertIn(0xAF6588,vm.trace)
                        # Repeated request while mode !=0 is ignored, not a reswitch.
                        queued.clear()
                        vm.run(0xADB972,3-chosen)
                        self.assertEqual(queued,[])
        # Mode2 is not itself the alternate wait: B1A43A tests >2.

    def test_nominal_id_patch_changes_downstream_mode_selection(self):
        # Join the actual nominal rate result to the original capture-init selector.
        # This exposes an indirect consequence of the existing experiment, not a
        # new unlock profile or proof of physical FPS.
        state=0x2100000
        for ident,capbit in ((0x8051,0),(0xC123,0),(0xC123,0x80)):
            pairs=[]
            for image in (self.stock,self.patched):
                vm=CP(image);vm.lens(ident,byte51=capbit)
                nominal=vm.joined_primary_cadence(120,3)
                vm.word(state+0xBEC,4);vm.word(state+0x9F4,nominal)
                vm.word(0x1AA5184,0);vm.byte(0x1B03048+0xC1,0)
                vm.u.reg_write(a.UC_ARM_REG_R9,state);vm.u.reg_write(a.UC_ARM_REG_R11,0x1B03048)
                queued=[]
                def queue(peer):
                    p=peer.u.reg_read(a.UC_ARM_REG_R1)
                    queued.append((struct.unpack('<5I',peer.read(p,20)),peer.u.reg_read(a.UC_ARM_REG_R2)))
                    peer.ret(0)
                vm.boundaries={0x566464:queue,0xB0B262:lambda peer:peer.ret(0)}
                vm.run(0x4FAA14,end=0x4FAA5E)
                self.assertEqual(len(queued),1)
                pairs.append((nominal,queued[0][1]))
            self.assertEqual(pairs,[(33,1),(8,2)] if ident==0xC123 and capbit==0 else [(8,2),(8,2)])

    def test_mode2_activation_is_a_separate_queued_transition(self):
        for image in (self.stock,self.patched):
            for initial in (0,1,2,3,4,5):
                vm=CP(image)
                vm.u.mem_write(LENS_WAIT,bytes(0x100));vm.word(LENS_WAIT,0x13B7584)
                # 1AA5184 lies inside this broad fixture reset range; set AFTER reset.
                vm.word(0x1AA5184,initial)
                queued=[]
                def queue(peer):
                    p=peer.u.reg_read(a.UC_ARM_REG_R1)
                    queued.append(struct.unpack('<5I',peer.read(p,20)));peer.ret(0)
                vm.boundaries={0x566464:queue,0xB0B262:lambda peer:peer.ret(0)}
                vm.run(0xB19392)
                self.assertEqual(queued,[(0x7A6F35,0,0xB1A361,0,0)] if initial==2 else [])
                if initial!=2:continue
                for send_result,expected in ((0,4),(0x4F,4),(1,3)):
                    vm.word(0x1AA5184,2)
                    vm.boundaries[0x467EF4]=lambda peer:peer.ret(send_result)
                    vm.run(0xB1A360)
                    self.assertEqual(struct.unpack('<I',vm.read(0x1AA5184,4))[0],expected)
                    self.assertEqual(vm.run(0xB1A43A),1)
                    self.assertIn(0xB1A43A,vm.trace)
        # Numeric return 0 is not proof of sending: native no-support path returns 0.
        for image in (self.stock,self.patched):
            vm=CP(image);vm.lens(0xC123);vm.word(0x1AB7428+8,3)
            vm.u.mem_write(LENS_WAIT,bytes(0x100));vm.word(LENS_WAIT,0x13B7584)
            vm.word(0x1AA5184,2)
            vm.boundaries={0xB0B262:lambda peer:peer.ret(0)}
            vm.run(0xB1A360)
            self.assertIn(0x467EF4,vm.trace)
            self.assertIn(0x467F8E,vm.trace) # native unsupported/no-send return0
            self.assertNotIn(0xB4C304,vm.trace)
            self.assertEqual(struct.unpack('<I',vm.read(0x1AA5184,4))[0],4)
            self.assertEqual(vm.run(0xB1A43A),1)
        # Alternate mode can be entered without a real command being sent. This is
        # not evidence that communication completed or that the alternate policy is safe.

    def test_activation_call_sites_have_different_category_state_gates(self):
        # B1CD54 checks cached lens category/status before consulting flag D53.
        # B1D3FC consults D53 directly. Neither field is named AF-C here.
        for image in (self.stock,self.patched):
            for category in (3,4,5):
                for status in (1,4,5):
                    for reported_mode in (0,1,2):
                        for flag in (0,1):
                            vm=CP(image)
                            vm.lens(category=category,status=status)
                            vm.run(0xB1B258,end=0xB1B274) # native cache producer, no fake getter
                            self.assertEqual(struct.unpack('<II',vm.read(0x1AA51B8,8)),(category,status))
                            vm.word(0x1AA51D8,reported_mode);vm.byte(0x1BD0D53,flag)
                            vm.word(0x1AA5184,2)
                            queued=[];stops=[]
                            def queue(peer):
                                p=peer.u.reg_read(a.UC_ARM_REG_R1)
                                queued.append(struct.unpack('<5I',peer.read(p,20)));peer.ret(0)
                            def stop_at(pc):
                                def hook(peer):
                                    stops.append(pc);peer.u.reg_write(a.UC_ARM_REG_PC,0x100001)
                                return hook
                            vm.boundaries={0x566464:queue,0xB0B262:lambda peer:peer.ret(0)}
                            vm.boundaries.update({pc:stop_at(pc) for pc in (0xB1CD78,0xB1CD98,0xB1CDC0,0xB1CDC2)})
                            vm.run(0xB1CD54)
                            effective=0 if flag else reported_mode
                            if category>=4 and status>=4:
                                self.assertEqual(stops,[0xB1CD78 if effective==2 else 0xB1CD98])
                                self.assertEqual(queued,[])
                            else:
                                self.assertEqual(stops,[0xB1CDC2 if flag else 0xB1CDC0])
                                self.assertEqual(len(queued),flag)
                            queued.clear()
                            vm.run(0xB1D3FC,end=0xB1D40E)
                            self.assertEqual(queued,[(0x7A6F35,0,0xB1A361,0,0)] if flag else [])
        # Stops terminate at explicit branch boundaries; not a replay of whole
        # capture tasks or downstream work after B1CD78/B1CD98.

    def test_activation_flag_setter_masks_mode_getter(self):
        for image in (self.stock,self.patched):
            vm=CP(image)
            for mode in (0,1,2):
                for flag in (0,1,2):
                    vm.run(0xB1E8BE,mode)
                    vm.run(0xB1E8CA,flag)
                    self.assertEqual(vm.run(0xB1E8D6),flag)
                    self.assertEqual(vm.run(0xB1E8E2),0 if flag else mode)
        # Nonzero masks effective mode; only exactly1 admits B1D404 activation.

    def test_disabled_gate_and_zero_period_controls(self):
        for image in (self.stock,self.patched):
            vm,events=fixture(image,200000,enabled=False)
            self.assertEqual(vm.run(0xB18C32,LENS_WAIT,0,33*256,OUT),0)
            self.assertEqual(vm.read(OUT,4),bytes(4))
            vm,events=fixture(image,200000)
            self.assertEqual(vm.run(0xB18C32,LENS_WAIT,0,0,OUT),0)
            self.assertEqual(vm.read(OUT,4),bytes(4))

    def test_state_disabled_is_not_hardware_detach_claim(self):
        # Toggle the two native gates independently; do not identify their physical
        # meaning from fixture names. State selection remains an open causal join.
        for gate20,gate21 in ((0,0),(0,1),(1,0),(1,1)):
            vm,_=fixture(self.stock,200000)
            vm.byte(LENS_WAIT+20,gate20);vm.byte(LENS_WAIT+21,gate21)
            self.assertEqual(vm.run(0xB18C32,LENS_WAIT,0,33*256,OUT),2 if gate20 and gate21 else 0)

    def test_info8_filter_preserves_bit_used_by_cadence_predicate(self):
        for image in (self.stock,self.patched):
            vm=CP(image)
            for value in range(256):
                vm.u.mem_write(OUT,b'\xff'*256);vm.byte(OUT+0x0D,value)
                vm.run(0xB2FE6E,OUT)
                self.assertEqual(vm.read(OUT+0x0D,1)[0],value&0xD6)
                self.assertEqual(vm.read(OUT+0x0D,1)[0]&128,value&128)
        # Command8 copies to lif+44, hence response+D becomes lif+51. Bit7 is
        # not stripped by THIS filter; real third-party advertised value unknown.


if __name__=='__main__':unittest.main(verbosity=2)
