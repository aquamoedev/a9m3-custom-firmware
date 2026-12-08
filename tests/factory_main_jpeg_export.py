"""Match a stock main-JPEG descriptor to its software task in reverse export order.

The ordinary JPG success path, Image/task occupancy, encoded handles, lengths
and identifiers are fixture inputs. No JPEG, sensor, OS queue or AP is emulated.
"""
from factory_still_job_buffers import Replay, STOCK, STACK, TASK


class Export(Replay):
    ranges = tuple((lo,hi,None) for lo,hi in (
        (0x4dc322,0x4dc324),(0x4dc4ec,0x4dc556),(0xba6822,0xba6832),
        (0x4e6720,0x4e6730),(0x4e679a,0x4e67a2),(0x4e68e4,0x4e68ea),
        (0x4e698a,0x4e6990),(0x4e69ba,0x4e69c0),(0x4e69d0,0x4e69da),
        (0x4e69e8,0x4e69f0),(0x675300,0x675318),(0x6750c0,0x675158),
        (0x4e6bf0,0x4e6bf4)))

    def check_pc(self,vm,address,size,data):
        if address in (0x675300,0x6750c0):
            self.copy_calls.append((address,self.reg('r0'),self.reg('r1'),self.reg('r2')))
        super().check_pc(vm,address,size,data)

    def encode_result(self,image,length):
        self.run(0x4dc322,0x4dc324,r4=image)
        self.put(STACK+0x20,length)
        self.run(0x4dc4ec,0x4dc556,r8=0x5c10,r9=0x1b03048,r11=0,sp=STACK)

    def export(self,image,q):
        self.run(0x4e6720,0x4e6730,r0=image,sp=STACK)
        self.run(0x4e679a,0x4e67a2)
        self.run(0x4e68e4,0x4e68ea,r6=q)
        self.run(0x4e698a,0x4e6990,r0=0x5cf4)
        self.run(0x4e69d0,0x4e69da)
        self.run(0x4e69ba,0x4e69c0)
        self.copy_calls = []
        args = (q+0x1e8,self.reg('r4')+0x5d64,0x25c)
        self.run(0x4e69e8,0x4e69f0,count=1000)
        assert self.copy_calls == [(site,*args) for site in (0x675300,0x6750c0)]
        self.put(self.reg('sp')+0x50,q)  # supply retained message, stop before actual queue call
        self.run(0x4e6bf0,0x4e6bf4,r8=0x80050775)
        assert self.reg('r0') == 0x80050775 and self.reg('r1') == q
        return tuple(self.words(self.reg('r1')+off,1)[0] for off in (0x18,0x1c8,0x1e0,0x2b4,0x2bc))


def main():
    for capture_ids in ((0x154,0x2a1),(0x154,0x154)):
        vm = Export(STOCK)
        vm.map(0x1b03048,0x80)
        images = (TASK+0x8100,TASK+0x8200)
        tasks = (TASK,TASK+0x10000)
        vm.map(tasks[1],0x6900)
        q = TASK-0x4000
        vm.map(q,0x500)
        expected = {}
        for index,(image,task,capture_id) in enumerate(zip(images,tasks,capture_ids,strict=True),1):
            handle,length,seq = 0x92000000+index,0x40227*index,0x61
            vm.put(image,task)
            vm.put(task+0x220,index)
            vm.put(task+0x5cf4,capture_id)
            vm.put(task+0x5d0c,seq)
            vm.put(task+0x5c10,handle,0x85000000+index)  # distinct SCN output
            vm.encode_result(image,length)
            assert vm.words(task+0x5d64+0xcc,3) == (handle,0,length)
            expected[image] = (index,capture_id,seq,handle,length)
        for image in reversed(images):
            vm.vm.mem_write(q,bytes([0xee])*0x500)
            assert vm.export(image,q) == expected[image]
        print(f'PASS: reverse JPG exports, same SeqID, CaptureIDs {capture_ids}; '
              'both messages contain the matching index, main handle and output length')


if __name__ == '__main__':
    main()
