"""M3 Offline AArch64 Unicorn Replay Test Suite for a9clut AP Backend & IPC Worker:
  1. Compiles & links a9clut_ap_m3.elf as AArch64 PIC (-shared -nostdlib -Wl,-Bsymbolic),
     verifies ZERO relocations in RX, ZERO non-empty .got, fits strictly inside
     0x095B0000..0x095E0000 RX & 0x095E0000..0x095F0000 RW.
  2. Replays the EXACT linked binary at TWO DISTINCT ELF load biases (ASLR PIC proof!):
       bias_A = 0x10000000, bias_B = 0x40000000
     with full Linux AArch64 SVC #0 filesystem emulation (/setting/clut/looks/)
     AND Sony Fsys_* SD emulation AND live CP RPC emulation (0x90030001 / 0x41F0)!
  3. Verifies end-to-end AP flow in real AArch64 machine code:
     - a9clut_get_aslr_base() returns exact load bias at both biases;
     - Cold start stays idle. Explicit init -> SD scan -> Import slot 0
       (creates L00.JSON + C00.BIN + IDX0.BIN via SVC #0!);
     - Preview slot 0 (uploads chunks -> CP ACK -> sets marker 0xC0) ->
       the stock leaf still sees its original request object;
     - Re-preview identical slot 0 + settings -> CP bank cache HIT (uses fast
       A9CLUT_OP_SELECT with ZERO chunk re-upload!);
     - Commit slot 0 -> quiesce -> resume with no CP request or queued restore;
     - Delete slot 0 -> transitions cleanly to OFF -> Leaf 0x402F passes stock through!
"""
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm64_const as A64

ROOT = Path(__file__).resolve().parent.parent
AP_DIR = ROOT / "native" / "a9clut" / "ap"
COMMON = ROOT / "native" / "a9clut" / "common"

sys.path.insert(0, str(ROOT / "tests"))
import test_a9clut_host as m1

R_AARCH64_RELATIVE = 0x403
A9CLUT_IPC_API_ID = 0x41F0
A9CLUT_RPC_MAGIC = 0x41394C54
OP_PING, OP_BEGIN, OP_WRITE, OP_COMMIT, OP_SELECT, OP_OFF, OP_ABORT, OP_STATUS = 1, 2, 3, 4, 10, 6, 7, 9
OP_LIBRARY_COMMIT, OP_LIBRARY_SELECT = 12, 13

def operation_family(op):
    return {OP_LIBRARY_COMMIT: OP_COMMIT, OP_LIBRARY_SELECT: OP_SELECT}.get(op, op)
REQ_BOOT_RESTORE, REQ_PREVIEW, REQ_COMMIT, REQ_OFF, REQ_SCAN, REQ_IMPORT, REQ_DELETE, REQ_QUIESCE = 1, 2, 3, 4, 5, 6, 7, 8


def build_ap_m3_elf(tmpdir: Path, *, library_only=False, native_scalars=False, chain_stubs=(), inline_research=False) -> Path:
    srcs = [
        AP_DIR / "ap_control_hooks.S",
        AP_DIR / "ap_sd_ports.c",
        AP_DIR / ("ap_library_worker.c" if library_only else "ap_ipc_worker.c"),
        AP_DIR / "ap_color_hooks.c",
        AP_DIR / "live_source.c",
        AP_DIR / "ap_menu_tables.c",
        AP_DIR / "ap_ui_dispatch.c",
        COMMON / "p4_json.c",
        COMMON / "p4_library.c",
        COMMON / "lut_cache.c",
        COMMON / "p6_blend.c",
    ]
    if inline_research:
        assert not library_only and not native_scalars
        srcs += [AP_DIR/n for n in ('photo_inline_project.c','photo_inline_send.c','photo_inline_owner.c')]
        srcs += [COMMON/'photo_inline_codec.c']
    out_elf = tmpdir / ("library-only.elf" if library_only else "native-scalars.elf" if native_scalars else "a9clut_ap_m3.elf")
    layout = AP_DIR / 'ap_layout.ld'
    if library_only or native_scalars or chain_stubs or inline_research:
        lines = layout.read_text(encoding='utf-8').splitlines()
        if library_only or native_scalars:
            lines = [s for s in lines if not s.strip().startswith('a9clut_ap_ipc_')]
        if inline_research:
            lines.insert(0,'EXTERN(a9photo_send_owned a9photo_send_owned_open a9photo_send_owned_retire a9photo_still_send_gate)')
        layout = out_elf.with_suffix('.ld')
        layout.write_text('\n'.join([*(f'{name} = {addr:#x};' for name, addr in chain_stubs),
                                    *lines, '']), encoding='utf-8')
    cmd = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-musl",
        "-fPIC", "-fvisibility=hidden", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-Wall", "-Wextra", "-Werror", "-std=c11",
        f"-I{COMMON}", f"-I{AP_DIR}",
        *(["-DA9PHOTO_INLINE_RESEARCH=1"] if inline_research else []),
        *(["-DA9CLUT_LIBRARY_ONLY=1", "-Wl,--no-undefined"] if library_only else []),
        *(["-DA9CLUT_NATIVE_SCALARS=1", "-Wl,--no-undefined"] if native_scalars else []),
        f"-Wl,-T,{layout}",
        "-Wl,-z,max-page-size=0x1000",
        "-Wl,-Bsymbolic", "-shared", "-nostdlib",
        "-o", str(out_elf),
        *[str(s) for s in srcs],
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"AP zig cc failed:\n{r.stderr}\n{r.stdout}")
    return out_elf


def parse_ap_elf(elf_path: Path):
    syms = {}
    secs = {}
    relocs = []
    with open(elf_path, "rb") as f:
        ef = ELFFile(f)
        got = ef.get_section_by_name(".got")
        if got and got["sh_size"] > 0:
            rela_dbg = ef.get_section_by_name(".rela.dyn")
            print("DEBUG .got:", hex(got["sh_addr"]), got["sh_size"], got.data().hex())
            if rela_dbg:
                for r in rela_dbg.iter_relocations():
                    print("  RELA:", hex(r["r_offset"]), r["r_info_type"], hex(r["r_addend"]))
            raise AssertionError(f"Unexpected non-empty .got: {got['sh_size']}")
        rela = ef.get_section_by_name(".rela.dyn")
        if rela:
            for r in rela.iter_relocations():
                assert r["r_info_type"] == R_AARCH64_RELATIVE, f"Bad reloc type: {r['r_info_type']}"
                assert r["r_offset"] >= 0x095E0000, f"RX relocation forbidden: {r['r_offset']:#x}"
                relocs.append((r["r_offset"], r["r_addend"]))
        for nm in (".text", ".rodata", ".clut_rw", ".data.rel.ro", ".data", ".bss"):
            s = ef.get_section_by_name(nm)
            if s:
                secs[nm] = (s["sh_addr"], s["sh_size"], s.data() if nm != ".bss" else b"")
        for sym in ef.get_section_by_name(".symtab").iter_symbols():
            if sym.name:
                syms[sym.name] = sym["st_value"]
    rx_sz = sum(secs[n][1] for n in (".text", ".rodata") if n in secs)
    rw_sz = sum(secs[n][1] for n in (".clut_rw", ".data.rel.ro", ".data", ".bss") if n in secs)
    assert rx_sz <= 0x30000 and rw_sz <= 0x10000
    print(f"[PASS] Linked {elf_path.name} (PIC, 0 .got, 0 RX relocs, {len(relocs)} RW relocs): RX={rx_sz} B, RW={rw_sz} B")
    return secs, syms, relocs


class ApUnicornHarness:
    def __init__(self, secs, syms, relocs, bias, sd_files):
        self.bias = bias
        self.syms = syms
        self.sd_files = dict(sd_files)
        self.internal_fs = {}
        self.fds = {}
        self.next_fd = 10
        self.fsys_handles = {}
        self.next_fsys = 1
        self.find_list = []
        self.find_idx = 0

        # Simulated CP RPC state
        self.rpc_log = []
        self.cp_stage = bytearray()
        self.cp_total = 0
        self.cp_bank_gen = {}
        self.cp_looks = {}
        self.cp_next_bank = 0
        self.cp_active_marker = 0
        self.leaf_402f_seen = []
        self.capture_style_seen = []
        self.capture_seen = 0
        self.mock_manager = bias + 0x0C003000
        self.seconds = 100
        self.fail_alloc = False
        self.registered_jobs = []
        self.base_construct_cnt = 0
        self.base_destroy_cnt = 0
        self.sized_delete_cnt = 0

        self.mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        # Map stub pages, AP RX/RW at load bias, stack, heap, scratch
        self.mu.mem_map(bias + 0x017B0000, 0x00020000)  # PLT stubs
        self.mu.mem_map(bias + 0x02840000, 0x00020000)  # media_get stub
        self.mu.mem_map(bias + 0x02EF0000, 0x00020000)  # sequence base ctor/dtor/empty
        self.mu.mem_map(bias + 0x02FD0000, 0x00010000)  # sequence manager_get
        self.mu.mem_map(bias + 0x03070000, 0x00010000)  # sequence register
        self.mu.mem_map(bias + 0x03320000, 0x00020000)  # infra_cmd / leaf_402f / capture
        self.mu.mem_map(bias + 0x03450000, 0x00010000)  # Fsys_* stubs
        self.mu.mem_map(bias + 0x095B0000, 0x00040000)  # CLUT RX + CLUT RW
        self.stack_top = bias + 0x0A000000
        self.mu.mem_map(self.stack_top - 0x40000, 0x40000)
        self.heap_ptr = bias + 0x0B000000
        self.mu.mem_map(self.heap_ptr, 0x00800000)  # 8 MiB heap
        self.scratch = bias + 0x0C000000
        self.mu.mem_map(self.scratch, 0x00040000)
        self.ret_sentinel = bias + 0x0D000000
        self.mu.mem_map(self.ret_sentinel, 0x10000)

        # Load sections at bias + vaddr
        for nm in (".text", ".rodata", ".clut_rw", ".data.rel.ro", ".data"):
            if nm in secs:
                va, _sz, data = secs[nm]
                if data:
                    self.mu.mem_write(bias + va, data)
        # Apply R_AARCH64_RELATIVE relocations at bias!
        for r_off, r_add in relocs:
            self.mu.mem_write(bias + r_off, struct.pack("<Q", bias + r_add))

        # Media row buffer (card 0 ready at E:)
        self.media_va = self.scratch + 0x1000
        row = bytearray(224)
        row[0x19] = ord("E")
        struct.pack_into("<I", row, 0x1C, 3)
        self.mu.mem_write(self.media_va, bytes(row))

        # Place `ret` (c0 03 5f d6) at every stock stub VA + hook them
        ret_insn = bytes.fromhex("c0035fd6")
        self.stubs = {
            bias + 0x017BB250: "malloc",
            bias + 0x017BD4B0: "free",
            bias + 0x017BC730: "usleep",
            bias + 0x017BC900: "sized_delete",
            bias + 0x02848FE4: "media_get",
            bias + 0x02FD18F4: "manager_get",
            bias + 0x02F01250: "base_construct",
            bias + 0x02EFFD20: "base_destroy",
            bias + 0x02EFFA18: "empty_cancel",
            bias + 0x02EFFA1C: "empty_finish",
            bias + 0x0307E230: "native_register",
            bias + 0x034559F4: "find_first",
            bias + 0x03455A24: "find_next",
            bias + 0x0345594C: "fsys_open",
            bias + 0x03455980: "fsys_read",
            bias + 0x0345596C: "fsys_close",
            bias + 0x033258D0: "exec_infra_cmd",
            bias + 0x03332244: "orig_leaf_402f",
            bias + 0x03325BF0: "orig_capture_cmd",
        }
        # Source-only AP unit fixtures need a nonzero paired identity; built
        # component harnesses retain the exact ID already embedded in their ELF.
        self.fixture_cp_id=bytes.fromhex('112233445566778899aabbccddeeff00')
        if 'a9clut_expected_cp_id' in syms:
            ident_addr=bias+syms['a9clut_expected_cp_id']
            existing=bytes(self.mu.mem_read(ident_addr,16))
            if existing==bytes(16):self.mu.mem_write(ident_addr,self.fixture_cp_id)
            else:self.fixture_cp_id=existing
        self.async_reply = 'a9clut_recv_imaging' in syms
        self.refresh_requests = []
        if 'clut_native_queue_refresh' in syms:
            refresh = bias + syms['clut_native_queue_refresh']
            self.mu.mem_map(refresh & ~4095,4096)
            self.stubs[refresh]='native_queue_refresh'
        self.reply_buf = self.scratch + 0x3f000
        self.have_ack = False
        if self.async_reply:
            for name in ('clut_recv_imaging','clut_received_size','clut_received_source'):
                self.stubs[bias+syms[name]] = name
        for va in self.stubs:
            self.mu.mem_write(va, ret_insn)

        for addr in self.stubs:
            self.mu.hook_add(uc.UC_HOOK_CODE, self._on_code, begin=addr, end=addr)
        self.mu.hook_add(uc.UC_HOOK_INTR, self._on_svc)

    def _read_cstr(self, addr, maxlen=256):
        data = bytes(self.mu.mem_read(addr, maxlen))
        nul = data.find(b"\x00")
        return data[:nul].decode("utf-8", "replace") if nul >= 0 else data.decode("utf-8", "replace")

    def _on_svc(self, mu, _intno, _ud):
        nr = mu.reg_read(A64.UC_ARM64_REG_X8)
        x0 = mu.reg_read(A64.UC_ARM64_REG_X0)
        x1 = mu.reg_read(A64.UC_ARM64_REG_X1)
        x2 = mu.reg_read(A64.UC_ARM64_REG_X2)
        if nr == 113:  # clock_gettime(CLOCK_MONOTONIC)
            assert x0 == 1
            mu.mem_write(x1, struct.pack("<qq", self.seconds, 0))
            mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 34:  # mkdirat
            mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 35:  # unlinkat
            path = self._read_cstr(x1)
            self.internal_fs.pop(path, None)
            mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 56:  # openat
            path = self._read_cstr(x1)
            flags = x2
            if flags & 0o40000:  # O_DIRECTORY
                fd = self.next_fd; self.next_fd += 1
                self.fds[fd] = {"path": path, "dir": True, "buf": bytearray(), "pos": 0, "write": False}
                mu.reg_write(A64.UC_ARM64_REG_X0, fd)
            elif (flags & 3) == 0:  # O_RDONLY
                if path not in self.internal_fs:
                    mu.reg_write(A64.UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
                else:
                    fd = self.next_fd; self.next_fd += 1
                    self.fds[fd] = {"path": path, "dir": False, "buf": bytearray(self.internal_fs[path]), "pos": 0, "write": False}
                    mu.reg_write(A64.UC_ARM64_REG_X0, fd)
            else:
                if (flags & 0o200) and path in self.internal_fs:  # O_EXCL
                    mu.reg_write(A64.UC_ARM64_REG_X0, (-17) & 0xFFFFFFFFFFFFFFFF)
                else:
                    fd = self.next_fd; self.next_fd += 1
                    self.fds[fd] = {"path": path, "dir": False, "buf": bytearray(), "pos": 0, "write": True}
                    mu.reg_write(A64.UC_ARM64_REG_X0, fd)
        elif nr == 57:  # close
            st = self.fds.pop(x0, None)
            if st and st["write"]:
                self.internal_fs[st["path"]] = bytes(st["buf"])
            mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 63:  # read
            st = self.fds.get(x0)
            if not st:
                mu.reg_write(A64.UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
            else:
                rem = len(st["buf"]) - st["pos"]
                take = min(x2, rem)
                if take:
                    mu.mem_write(x1, bytes(st["buf"][st["pos"]:st["pos"] + take]))
                    st["pos"] += take
                mu.reg_write(A64.UC_ARM64_REG_X0, take)
        elif nr == 64:  # write
            st = self.fds.get(x0)
            if not st or not st["write"]:
                mu.reg_write(A64.UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
            else:
                st["buf"].extend(mu.mem_read(x1, x2))
                mu.reg_write(A64.UC_ARM64_REG_X0, x2)
        elif nr == 82:  # fsync
            st = self.fds.get(x0)
            if st and st["write"]:
                self.internal_fs[st["path"]] = bytes(st["buf"])
            mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            raise RuntimeError(f"Unhandled AArch64 syscall nr={nr}")

    def _fill_fileinfo(self, fi_va, fname):
        name_va = fi_va + 0x100
        nb = fname.encode("utf-8") + b"\x00"
        self.mu.mem_write(name_va, nb)
        self.mu.mem_write(fi_va, struct.pack("<QQ", name_va, len(self.sd_files[fname])))
        self.mu.mem_write(fi_va + 0x26, bytes([0]))  # regular file

    def _on_code(self, mu, addr, _sz, _ud):
        if addr not in self.stubs:
            return
        nm = self.stubs[addr]
        if nm == "native_queue_refresh":
            self.refresh_requests.append(bytes(mu.mem_read(mu.reg_read(A64.UC_ARM64_REG_X0),24)))
        elif nm == "malloc" and self.fail_alloc:
            mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "malloc":
            sz = (mu.reg_read(A64.UC_ARM64_REG_X0) + 15) & ~15
            p = self.heap_ptr
            self.heap_ptr += sz
            mu.reg_write(A64.UC_ARM64_REG_X0, p)
        elif nm == "usleep" and self.have_ack:
            self.have_ack = False
            out = self.reply_buf + 64
            mu.mem_write(out, struct.pack('<Q',self.reply_buf))
            mu.reg_write(A64.UC_ARM64_REG_X0,0x80020002)
            mu.reg_write(A64.UC_ARM64_REG_X1,out)
            mu.reg_write(A64.UC_ARM64_REG_X2,0xffffffff)
            mu.reg_write(A64.UC_ARM64_REG_PC,self.bias+self.syms['a9clut_recv_imaging'])
        elif nm in ("clut_recv_imaging","clut_received_size","clut_received_source"):
            mu.reg_write(A64.UC_ARM64_REG_X0,{"clut_recv_imaging":0,
                "clut_received_size":32,"clut_received_source":0x90030001}[nm])
        elif nm in ("free", "usleep", "empty_cancel", "empty_finish"):
            mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "manager_get":
            mu.reg_write(A64.UC_ARM64_REG_X0, self.mock_manager)
        elif nm == "base_construct":
            self.base_construct_cnt += 1
        elif nm == "base_destroy":
            self.base_destroy_cnt += 1
        elif nm == "sized_delete":
            self.sized_delete_cnt += 1
        elif nm == "native_register":
            self.registered_jobs.append((
                mu.reg_read(A64.UC_ARM64_REG_X0),
                mu.reg_read(A64.UC_ARM64_REG_X1),
                mu.reg_read(A64.UC_ARM64_REG_X2) & 0xFFFFFFFF,
                mu.reg_read(A64.UC_ARM64_REG_X3) & 0xFFFFFFFF,
                mu.reg_read(A64.UC_ARM64_REG_X4) & 0xFFFFFFFF,
            ))
        elif nm == "media_get":
            mu.reg_write(A64.UC_ARM64_REG_X0, self.media_va)
        elif nm == "find_first":
            fi = mu.reg_read(A64.UC_ARM64_REG_X1)
            self.find_list = sorted(self.sd_files.keys())
            self.find_idx = 0
            if not self.find_list:
                mu.reg_write(A64.UC_ARM64_REG_X0, 4)
            else:
                self._fill_fileinfo(fi, self.find_list[0])
                self.find_idx = 1
                mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "find_next":
            fi = mu.reg_read(A64.UC_ARM64_REG_X0)
            if self.find_idx >= len(self.find_list):
                mu.reg_write(A64.UC_ARM64_REG_X0, 4)
            else:
                self._fill_fileinfo(fi, self.find_list[self.find_idx])
                self.find_idx += 1
                mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "fsys_open":
            path = self._read_cstr(mu.reg_read(A64.UC_ARM64_REG_X0))
            out_p = mu.reg_read(A64.UC_ARM64_REG_X2)
            fname = path.split("/")[-1]
            if fname not in self.sd_files:
                mu.reg_write(A64.UC_ARM64_REG_X0, 1)
            else:
                h = self.next_fsys; self.next_fsys += 1
                self.fsys_handles[h] = {"data": self.sd_files[fname], "pos": 0}
                mu.mem_write(out_p, struct.pack("<Q", h))
                mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "fsys_read":
            h = mu.reg_read(A64.UC_ARM64_REG_X0)
            dst = mu.reg_read(A64.UC_ARM64_REG_X1)
            cap = mu.reg_read(A64.UC_ARM64_REG_X2)
            got_p = mu.reg_read(A64.UC_ARM64_REG_X3)
            st = self.fsys_handles.get(h)
            if not st:
                mu.reg_write(A64.UC_ARM64_REG_X0, 1)
            else:
                rem = len(st["data"]) - st["pos"]
                take = min(cap, rem)
                if take:
                    mu.mem_write(dst, st["data"][st["pos"]:st["pos"] + take])
                    st["pos"] += take
                mu.mem_write(got_p, struct.pack("<Q", take))
                mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "fsys_close":
            self.fsys_handles.pop(mu.reg_read(A64.UC_ARM64_REG_X0), None)
            mu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "exec_infra_cmd":
            mq = mu.reg_read(A64.UC_ARM64_REG_X0)
            req_p = mu.reg_read(A64.UC_ARM64_REG_X1)
            req_len = mu.reg_read(A64.UC_ARM64_REG_X2)
            api = mu.reg_read(A64.UC_ARM64_REG_X3)
            rep_p = mu.reg_read(A64.UC_ARM64_REG_X4)
            assert mq == 0x90030001 and api == (0 if self.async_reply else A9CLUT_IPC_API_ID)
            if self.async_reply:
                assert rep_p == mu.reg_read(A64.UC_ARM64_REG_X5) == 0
                rep_p=self.reply_buf
                self.have_ack=True
            raw = bytes(mu.mem_read(req_p, req_len))
            mt, op, rapi, mag, seq, a0, a1, a2, a3, declared = struct.unpack_from("<BBHIIIIIII", raw, 0)
            assert mt == 5 and rapi == A9CLUT_IPC_API_ID and mag == A9CLUT_RPC_MAGIC
            self.rpc_log.append(operation_family(op))
            st_code, bank, gen = 0, 0xFFFFFFFF, 0
            if op == OP_PING:
                pass
            elif op == OP_BEGIN:
                self.cp_total = a0
                self.cp_stage = bytearray(a0)
                bank = self.cp_next_bank % 63
                self.cp_next_bank += 1
                gen = self.cp_bank_gen.get(bank, 0) + 1
                self.cp_bank_gen[bank] = gen
                self._cur_bank = bank
            elif op == OP_WRITE:
                self.cp_stage[a0:a0 + a1] = raw[32:32 + a1]
                bank = self._cur_bank
            elif op in (OP_COMMIT, OP_LIBRARY_COMMIT):
                if op == OP_LIBRARY_COMMIT:
                    assert declared == req_len == 80
                    assert raw[60:80] == self.cp_stage[28:48]
                expected_crc = struct.unpack_from("<I", raw, 32 + 20)[0]
                calc_crc = zlib.crc32(self.cp_stage) & 0xFFFFFFFF
                assert calc_crc == expected_crc
                bank = self._cur_bank
                gen = self.cp_bank_gen[bank]
                self.cp_looks[bank] = (bytes(self.cp_stage[48:80]), struct.unpack_from("<H", raw, 48)[0])
                flags = struct.unpack_from("<H", raw, 32 + 18)[0]
                if flags & 1:
                    self.cp_active_marker = 0xC0 + bank
            elif op in (OP_SELECT, OP_LIBRARY_SELECT):
                want_gen = a2 | (a3 << 32)
                assert req_len == declared == (88 if op == OP_LIBRARY_SELECT else 64)
                if self.cp_bank_gen.get(a0) == want_gen and self.cp_looks.get(a0) == (raw[32:64],a1):
                    bank, gen = a0, want_gen
                    self.cp_active_marker = 0xC0 + bank
                else:
                    st_code = -3
            elif op == OP_OFF:
                self.cp_active_marker = 0
            marker = self.cp_active_marker
            if ('a9clut_ap_live_serial' in self.syms and not st_code and
                    op in (OP_LIBRARY_COMMIT, OP_LIBRARY_SELECT)):
                marker |= seq << 8
            reply = struct.pack("<BBHIIiIIII", 1, op, A9CLUT_IPC_API_ID, A9CLUT_RPC_MAGIC,
                                seq, st_code, bank, marker,
                                gen & 0xFFFFFFFF, gen >> 32)
            if op==11:reply=struct.pack('<BBHIIi',1,op,A9CLUT_IPC_API_ID,A9CLUT_RPC_MAGIC,seq,0)+self.fixture_cp_id
            mu.mem_write(rep_p, reply)
        elif nm == "orig_leaf_402f":
            p = mu.reg_read(A64.UC_ARM64_REG_X0)
            self.leaf_402f_seen.append((p, struct.unpack('<II', mu.mem_read(p + 4, 8))))
        elif nm == "orig_capture_cmd":
            self.capture_seen += 1
            p = mu.reg_read(A64.UC_ARM64_REG_X0)
            if p:
                self.capture_style_seen.append((p, struct.unpack('<II', mu.mem_read(p + 0xf0, 8))))

    def callback(self, job, index):
        vt, = struct.unpack('<Q', self.mu.mem_read(job, 8))
        addr, = struct.unpack('<Q', self.mu.mem_read(vt + index * 8, 8))
        self.syms['__job_method'] = addr - self.bias
        self.call('__job_method', job)

    def poll(self, ticket):
        result = self.scratch + 0x8000
        if self.call('a9clut_library_poll', ticket, result): return 'waiting'
        return struct.unpack('<i', self.mu.mem_read(result, 4))[0]

    def request(self, kind, slot=0, arg=0, settings=0):
        ticket = self.call('a9clut_worker_submit', kind, slot, arg, 0, settings)
        assert ticket and self.poll(ticket) == 'waiting'
        self.callback(self.registered_jobs[-1][1], 2)
        return self.poll(ticket)

    def call(self, sym_name, x0=0, x1=0, x2=0, x3=0, x4=0):
        self.mu.reg_write(A64.UC_ARM64_REG_SP, self.stack_top - 0x400)
        self.mu.reg_write(A64.UC_ARM64_REG_X0, x0)
        self.mu.reg_write(A64.UC_ARM64_REG_X1, x1)
        self.mu.reg_write(A64.UC_ARM64_REG_X2, x2)
        self.mu.reg_write(A64.UC_ARM64_REG_X3, x3)
        self.mu.reg_write(A64.UC_ARM64_REG_X4, x4)
        self.mu.reg_write(A64.UC_ARM64_REG_X30, self.ret_sentinel)
        self.mu.emu_start(self.bias + self.syms[sym_name], self.ret_sentinel, timeout=60_000_000)
        assert self.mu.reg_read(A64.UC_ARM64_REG_PC) == self.ret_sentinel, f"Timeout or early stop in {sym_name}"
        r = self.mu.reg_read(A64.UC_ARM64_REG_X0)
        return r - (1 << 64) if (r & (1 << 63)) else r


class SelectorHarness(ApUnicornHarness):
    """Trace storage and peer boundaries; replace native UI calls with small spies."""
    def __init__(self, secs, syms, relocs, bias, sd_files):
        super().__init__(secs, syms, relocs, bias, sd_files)
        self.file_calls, self.sd_calls, self.labels, self.forwarded = [], [], [], []
        self.pause_read = False
        self.setter_echo = None
        self.on_register = None
        self.native_opt = self.scratch + 0x8100
        self.mu.mem_write(self.native_opt, struct.pack('<I', 0x1425))  # placeholder Off option ID
        for name in ('clut_orig_c6_pres_update', 'clut_orig_c6_dispatch', 'clut_orig_pcm_process_evt',
                     'clut_native_c6_opt_id',
                     'clut_native_dialog_widget', 'clut_native_init_text_slot', 'clut_native_assign_text'):
            addr = bias + syms[name]
            if not any(lo <= addr <= hi for lo, hi, _ in self.mu.mem_regions()):
                self.mu.mem_map(addr & ~4095, 4096)
            self.mu.mem_write(addr, bytes.fromhex('c0035fd6'))
            self.stubs[addr] = name
            self.mu.hook_add(uc.UC_HOOK_CODE, self._on_code, begin=addr, end=addr)
        self.ui = self.call('a9clut_ui_get_state')
        self.presenter = self.scratch + 0xa000
        self.mu.mem_write(self.presenter + 0x20, struct.pack('<Q', self.presenter + 0x100))

    def _on_svc(self, mu, num, data):
        nr = mu.reg_read(A64.UC_ARM64_REG_X8)
        if nr != 113:  # exclude monotonic clock used by ticket deadlines
            path = self._read_cstr(mu.reg_read(A64.UC_ARM64_REG_X1)) if nr in (34, 35, 56) else None
            flags = mu.reg_read(A64.UC_ARM64_REG_X2) if nr == 56 else None
            self.file_calls.append((nr, path, flags))
        super()._on_svc(mu, num, data)
        if nr == 63 and self.pause_read:
            self.pause_read = False
            mu.emu_stop()

    def _on_code(self, mu, addr, size, data):
        name = self.stubs[addr]
        if name.startswith(('find_', 'fsys_')) or name == 'media_get':
            self.sd_calls.append(name)
        if name == 'clut_orig_c6_dispatch':
            event = mu.reg_read(A64.UC_ARM64_REG_X2)
            self.forwarded.append(event)
            if event == 0x02010003:
                row_id, = struct.unpack('<I', mu.mem_read(self.native_opt, 4))
                mu.mem_write(self.native_opt, struct.pack('<I', row_id + 1))
        if name == 'clut_orig_c6_pres_update':
            self.painted_opt, = struct.unpack('<I', mu.mem_read(self.native_opt, 4))
        if name == 'native_register' and self.on_register:
            super()._on_code(mu, addr, size, data)
            if self.on_register == 'paint':
                mu.reg_write(A64.UC_ARM64_REG_X0, self.presenter)
                target = 'a9clut_hook_c6_pres_update'
            else:
                ev = self.scratch + 0x9000
                mu.mem_write(ev, struct.pack('<I', 0x03000002))
                mu.reg_write(A64.UC_ARM64_REG_X1, ev)
                target = 'a9clut_hook_pcm_process_event'
            mu.reg_write(A64.UC_ARM64_REG_PC, self.bias + self.syms[target])
        elif name == self.setter_echo:
            # A native callback echoing the placeholder Off row during paint/exit.
            mu.reg_write(A64.UC_ARM64_REG_X0, 0)
            mu.reg_write(A64.UC_ARM64_REG_PC, self.bias + self.syms['a9clut_menu_select_setter'])
        elif name == 'clut_native_c6_opt_id':
            mu.reg_write(A64.UC_ARM64_REG_X0, self.native_opt)
        elif name == 'clut_native_dialog_widget':
            mu.reg_write(A64.UC_ARM64_REG_X0, self.scratch + 0xb000)
        elif name == 'clut_native_assign_text':
            self.labels.append(self._read_cstr(mu.reg_read(A64.UC_ARM64_REG_X1), 129))
        else:
            super()._on_code(mu, addr, size, data)

    def word(self, offset):
        return struct.unpack('<I', self.mu.mem_read(self.ui + offset, 4))[0]

    def paint(self):
        self.call('a9clut_hook_c6_pres_update', self.presenter)

    def key(self, event, message=0):
        return self.call('a9clut_hook_c6_dispatch', 0, message, event)

    def standby(self):
        ev = self.scratch + 0x9000
        self.mu.mem_write(ev, struct.pack('<I', 0x03000002))
        self.call('a9clut_hook_pcm_process_event', 0, ev)

    def assert_read_only(self, saved):
        assert self.internal_fs == saved and not self.fds
        assert not self.rpc_log and not self.sd_calls
        assert all(nr in (56, 57, 63) and (nr != 56 or (flags == 0 and
                   path.startswith('/setting/clut/looks/'))) for nr, path, flags in self.file_calls)


def run_selector(secs, syms, relocs, bias, sd_files):
    args = secs, syms, relocs, bias, sd_files
    root = '/setting/clut/looks/'
    slot, off, unknown = 4, 16, 0xffffffff
    ok, menu, touch = 0x0201000c, 0x0201000f, 0x020f0001
    ready, loading, failed = 0, 1, 2  # selector_status at UI +124, ticket +128
    edits = struct.pack('<8hHH', 2, -1, 0, 0, 0, 0, 0, 0, 70, 0)
    defaults = (2, -3, 4, 1, -2, 5, 3, 2)
    seed = ApUnicornHarness(*args)
    seed.mu.mem_write(seed.scratch, edits)
    assert seed.request(REQ_SCAN) == seed.request(REQ_IMPORT, slot) == 0
    assert seed.request(REQ_COMMIT, slot, settings=seed.scratch) == 0
    saved = dict(seed.internal_fs)
    assert all(root + name in saved for name in ('IDX0.BIN', 'IDX1.BIN', 'C00.BIN', 'L00.JSON'))
    # Force JSON fallback; orphan records expose an accidental garbage collection.
    del saved[root + 'C00.BIN']
    saved[root + 'L63.JSON'] = b'orphan'
    saved[root + 'C63.BIN'] = b'orphan'

    def boot(files):
        h = SelectorHarness(*args)
        h.internal_fs = dict(files)
        return h

    def open_cold(h):
        counts = len(h.file_calls), len(h.registered_jobs)
        assert h.call('a9clut_ui_open_selector') == 0
        assert h.call('a9clut_ui_open_selector') == 0  # duplicate route, same ticket
        assert h.word(0) == 1 and h.word(124) == loading and h.word(128)
        assert h.word(12) == h.word(16) == unknown
        assert (len(h.file_calls), len(h.registered_jobs)) == (counts[0], counts[1] + 1)
        assert not h.sd_calls and not h.rpc_log
        return h.registered_jobs[-1][1]

    def guard(h, status):
        msg = h.scratch + 0x8800
        h.mu.mem_write(msg, struct.pack('<7I', 4, 0, touch, 0, 9, 0xc6, 0))
        before = len(h.registered_jobs), len(h.file_calls), len(h.forwarded)
        for value in (0, slot + 1):
            h.call('a9clut_menu_select_setter', value)
        for event in (ok, touch, 0x02010000, 0x02010009, 0x0201004c):
            assert h.key(event, msg) == 1
        h.call('a9clut_ui_close_selector', 1)
        assert h.call('a9clut_ui_enter_detail') != 0
        assert h.word(0) == 1 and h.word(124) == status
        assert h.word(12) == h.word(16) == unknown and h.word(108) == 0  # no commit
        assert before == (len(h.registered_jobs), len(h.file_calls), len(h.forwarded))
        assert not h.rpc_log and not h.sd_calls

    def restored(h):
        assert h.word(0) == 1 and h.word(124) == ready and not h.word(128)
        assert h.word(12) == h.word(16) == slot and h.word(80) == 1 << slot
        assert bytes(h.mu.mem_read(h.ui + 20, 40)) == edits * 2
        assert struct.unpack('<8h', h.mu.mem_read(h.ui + 60, 16)) == defaults
        assert h.call('a9clut_menu_select_getter') == slot + 1

    h = boot(saved)
    h.on_register = 'paint'  # UI reentry before submit has returned a ticket
    job = open_cold(h)
    assert h.labels == ['Loading looks...']
    h.setter_echo = 'clut_orig_c6_pres_update'
    h.paint()
    assert h.labels[-1] == 'Loading looks...'
    guard(h, loading)
    h.callback(job, 2)
    assert h.word(124) == loading  # worker publishes metadata, never UI state
    assert any(p == root + 'L00.JSON' for _, p, _ in h.file_calls)
    assert {p for _, p, _ in h.file_calls} >= {root + 'IDX0.BIN', root + 'IDX1.BIN'}
    reads = len(h.file_calls)
    h.assert_read_only(saved)
    h.call('a9clut_menu_select_setter', 0)  # result available, still not presented
    h.paint()
    restored(h)
    assert h.labels[-1] == 'LUT 05: AP_Unicorn_FL2'
    assert h.painted_opt == 0x1425 + slot + 1
    h.setter_echo = 'clut_orig_c6_dispatch'
    assert h.key(menu) == 1 and h.word(0) == 0 and h.forwarded == [menu]
    assert h.call('a9clut_ui_open_selector') == 0
    restored(h)
    assert len(h.file_calls) == reads and len(h.registered_jobs) == 1
    h.assert_read_only(saved)
    h.setter_echo = None
    assert h.key(0x02010003) == 1 and h.word(12) == 16  # only saved slot exists: skip empty slots, wrap to Off

    # Corruption is different from a verified empty store. No save, and
    # restoring readable files allows an explicit reopen to retry successfully.
    damaged = {**saved, root + 'IDX0.BIN': b'x', root + 'IDX1.BIN': b'y'}
    h = boot(damaged)
    h.callback(open_cold(h), 2)
    h.paint()
    assert h.labels[-1] == 'Cannot load looks'
    guard(h, failed)
    h.setter_echo = 'clut_orig_c6_dispatch'
    assert h.key(menu) == 1 and not h.word(0)
    h.assert_read_only(damaged)
    h.internal_fs = dict(saved)
    h.callback(open_cold(h), 2)
    assert h.key(ok) == 1  # input arriving before the ready page isn't replayed
    restored(h)
    assert len(h.registered_jobs) == 2
    h.assert_read_only(saved)

    # Native registration can fail, or the page may close during registration.
    h = boot(saved)
    h.mock_manager = 0
    assert h.call('a9clut_ui_open_selector') == 0
    h.paint()
    guard(h, failed)
    h.key(menu)
    assert not h.registered_jobs and not h.file_calls
    h = boot(saved)
    h.on_register = 'standby'
    assert h.call('a9clut_ui_open_selector') == 0 and not h.word(0) and not h.word(128)
    h.callback(h.registered_jobs[0][1], 2)
    assert not h.word(0) and not h.file_calls
    h.assert_read_only(saved)

    # A canceled/expired queue entry may execute or be destroyed AFTER a new
    # open. It cannot make even the first openat on behalf of the replacement.
    for exit_kind in ('menu', 'standby', 'deadline'):
        h = boot(saved)
        old = open_cold(h)
        if exit_kind == 'standby':
            h.setter_echo = 'clut_orig_pcm_process_evt'
            h.standby()
        else:
            if exit_kind == 'deadline':
                h.seconds += 15
                h.paint()
                guard(h, failed)
            h.setter_echo = 'clut_orig_c6_dispatch'
            h.key(menu)
        assert not h.word(0) and len(h.registered_jobs) == 1
        new = open_cold(h)
        assert new != old
        for method in (2, 3, 1):
            h.callback(old, method)
        assert not h.file_calls and h.word(124) == loading
        h.callback(new, 2)
        h.paint()
        restored(h)
        h.assert_read_only(saved)

    # Stop after the first real index read and run the UI on a separate
    # emulated stack. A running read can finish but cannot re-open a page or
    # clear an already reported timeout, nor does it send/persist anything.
    for exit_kind in ('menu', 'standby', 'deadline'):
        h = boot(saved)
        job = open_cold(h)
        vt, = struct.unpack('<Q', h.mu.mem_read(job, 8))
        execute, = struct.unpack('<Q', h.mu.mem_read(vt + 16, 8))
        h.mu.reg_write(A64.UC_ARM64_REG_X0, job)
        h.mu.reg_write(A64.UC_ARM64_REG_SP, h.stack_top - 0x400)
        h.mu.reg_write(A64.UC_ARM64_REG_X30, h.ret_sentinel)
        h.pause_read = True
        h.mu.emu_start(execute, h.ret_sentinel, timeout=60_000_000)
        assert not h.pause_read and h.mu.reg_read(A64.UC_ARM64_REG_PC) != h.ret_sentinel
        suspended = h.mu.context_save()
        h.stack_top -= 0x20000
        if exit_kind == 'standby':
            h.standby()
        elif exit_kind == 'menu':
            h.key(menu)
        else:
            h.seconds += 120
            h.paint()
            guard(h, failed)
        h.stack_top += 0x20000
        h.mu.context_restore(suspended)
        h.mu.emu_start(h.mu.reg_read(A64.UC_ARM64_REG_PC), h.ret_sentinel, timeout=60_000_000)
        assert h.mu.reg_read(A64.UC_ARM64_REG_PC) == h.ret_sentinel
        h.paint()
        if exit_kind == 'deadline':
            guard(h, failed)
            h.key(menu)
        assert not h.word(0) and len(h.registered_jobs) == 1
        h.assert_read_only(saved)

    # Genuine Off is published only after both indices and originals were
    # checked. A later explicit mutating operation can still prepare the store.
    h = boot({})
    h.callback(open_cold(h), 2)
    ticket = h.word(128)
    h.assert_read_only({})
    assert (56, root + 'L63.JSON', 0) in h.file_calls
    assert h.request(REQ_SCAN) == 0  # a different completion before UI poll
    assert h.poll(ticket) == 0
    h.paint()
    assert h.word(124) == ready and h.word(12) == h.word(16) == off and not h.word(80)
    assert h.labels[-1] == 'Off'
    assert h.request(REQ_IMPORT, slot) == 0 and root + 'IDX0.BIN' in h.internal_fs
    assert any(nr == 34 for nr, _, _ in h.file_calls) and not h.rpc_log
    print(f'[PASS] Selector {bias:#x}: cold UI 0 file/SD/CP calls; worker {reads} read-only file calls '
          '(JSON fallback); warm reopen 0 I/O/jobs; failure, queued/running MENU, standby and deadlines')


def run_at_bias(secs, syms, relocs, bias, sd_files):
    h = ApUnicornHarness(secs, syms, relocs, bias, sd_files)

    # 1. Verify ASLR base computation
    got_bias = h.call("a9clut_get_aslr_base")
    assert got_bias == bias, f"ASLR slide mismatch: got {got_bias:#x}, expected {bias:#x}"

    # 2. Init + recover + SD scan + Import slot 0
    h.call('a9clut_hook_power_resume')
    assert not h.rpc_log and not h.internal_fs and not h.registered_jobs
    assert h.call("a9clut_ap_backend_init") == 0
    assert h.request(REQ_SCAN, 0, 0, 0) == 0
    assert h.request(REQ_IMPORT, 0xFFFFFFFF, 0, 0) == 0
    assert "/setting/clut/looks/L00.JSON" in h.internal_fs
    assert "/setting/clut/looks/C00.BIN" in h.internal_fs
    assert "/setting/clut/looks/IDX0.BIN" in h.internal_fs

    # 3. Upload creates an active bank; the native builder must still see its original object.
    st_va = h.scratch + 0x2000
    h.mu.mem_write(st_va, struct.pack("<8hHH", 2, -1, 0, 0, 0, 0, 0, 0, 100, 0))
    h.rpc_log.clear()
    assert h.request(REQ_PREVIEW, 0, 0, st_va) == 0
    assert OP_BEGIN in h.rpc_log and OP_WRITE in h.rpc_log and OP_COMMIT in h.rpc_log
    assert h.cp_active_marker == 0xC0

    style_va = h.scratch + 0x2100
    h.mu.mem_write(style_va, struct.pack("<III", 0xcafef00d, 0, 11))  # native FL3
    h.call("a9clut_tramp_leaf_402f", style_va, 0)
    assert h.leaf_402f_seen[-1] == (style_va, (0, 11))

    # 4. Commit same (slot 0, settings) -> CP bank cache HIT (uses fast OP_SELECT, ZERO OP_WRITE!)
    h.rpc_log.clear()
    assert h.request(REQ_COMMIT, 0, 0, st_va) == 0
    assert h.rpc_log == [OP_SELECT], f"Expected fast OP_SELECT cache hit, got {h.rpc_log}"

    # Fresh AP, existing dual-index library: the UI must use the author's
    # defaults even before its first preview upload, including a positive range.
    reboot = SelectorHarness(secs, syms, relocs, bias, sd_files)
    reboot.internal_fs = dict(h.internal_fs)
    # Reading the summary and availability of all 16 options may happen
    # without entering the selector; it must not start recovery or disk I/O.
    assert reboot.call('a9clut_menu_select_getter') == 0
    assert [reboot.call(f'a9clut_slot_prohib_{i}') for i in range(16)] == [1]*16
    assert not reboot.file_calls and not reboot.registered_jobs and not reboot.rpc_log, 'menu paint performed storage I/O'
    assert reboot.call('a9clut_ui_open_selector') == 0
    assert not reboot.file_calls and not reboot.rpc_log and len(reboot.registered_jobs) == 1
    reboot.callback(reboot.registered_jobs[0][1], 2)
    reboot.paint()
    reboot.assert_read_only(h.internal_fs)
    assert reboot.labels[-1] == 'LUT 01: AP_Unicorn_FL2'
    assert reboot.call('a9clut_menu_select_getter') == 1
    assert [reboot.call(f'a9clut_slot_prohib_{i}') for i in range(16)] == [0]+[1]*15
    # An actual model write on a cold AP must still apply the saved edits;
    # observe the request at the receiving end after the worker executes.
    cold = SelectorHarness(secs, syms, relocs, bias, sd_files)
    cold.internal_fs = dict(h.internal_fs)
    cold.call('a9clut_menu_select_setter', 1)
    assert len(cold.registered_jobs) == 1 and not cold.file_calls and not cold.rpc_log
    cold.callback(cold.registered_jobs[0][1], 2)
    assert cold.file_calls and OP_COMMIT in cold.rpc_log and cold.cp_active_marker == 0xc0
    # Re-enter the page and check the persisted deltas, not only the menu label.
    assert cold.call('a9clut_ui_open_selector') == 0
    cold_ui = cold.call('a9clut_ui_get_state')
    assert struct.unpack('<8h', cold.mu.mem_read(cold_ui+20, 16)) == (2,-1,0,0,0,0,0,0)
    ui = reboot.call('a9clut_ui_get_state')
    defaults = (2, -3, 4, 1, -2, 5, 3, 2)
    assert struct.unpack('<8h', reboot.mu.mem_read(ui + 60, 16)) == defaults, 'editor lost author defaults'
    assert struct.unpack('<8h', reboot.mu.mem_read(ui + 20, 16)) == (2,-1,0,0,0,0,0,0)
    # The native setter may be called without a list-key event.
    reboot.call('a9clut_menu_select_setter', 0)
    reboot.call('a9clut_menu_select_setter', 1)
    assert struct.unpack('<8h', reboot.mu.mem_read(ui + 60, 16)) == defaults
    assert not reboot.rpc_log
    assert reboot.call('a9clut_ui_enter_detail') == 0
    assert reboot.call('a9clut_hook_c7_dispatch', 0, 0, 0x02010000) == 1  # up: contrast +1
    assert struct.unpack('<8h', reboot.mu.mem_read(ui + 20, 16)) == (3,-1,0,0,0,0,0,0)
    for _ in range(6):
        reboot.call('a9clut_hook_c7_dispatch', 0, 0, 0x02010009)  # right: next item
    for _ in range(4):
        reboot.call('a9clut_hook_c7_dispatch', 0, 0, 0x02010003)  # down: lower value
    assert struct.unpack('<8h', reboot.mu.mem_read(ui + 20, 16)) == (3,-1,0,0,0,0,-2,0)

    # 5. Standby and capture leave private transport idle even with a saved look.
    registered = len(h.registered_jobs)
    h.call("a9clut_hook_power_quiesce")
    h.rpc_log.clear()
    cap_req = h.scratch + 0x2800
    h.mu.mem_write(cap_req + 0xf0, struct.pack('<II', 0x10, 7))
    h.call('a9clut_tramp_capture_cmd', cap_req, 0)
    assert h.capture_style_seen[-1] == (cap_req, (0x10, 7))
    assert not h.rpc_log, 'capture while unsynced must never run a restore worker'
    assert len(h.registered_jobs) == registered, 'capture enqueued a restore'
    h.call("a9clut_hook_power_resume")
    assert h.rpc_log == [], "power_resume must NOT execute blocking IPC synchronously!"
    assert len(h.registered_jobs) == registered
    assert not h.rpc_log

    # 6. Capture hook executes stock capture cleanly
    h.call("a9clut_tramp_capture_cmd", 0, 0)
    assert h.capture_seen == 2

    # 7. The original FL3 object is preserved on OFF as well.
    assert h.request(REQ_DELETE, 0, 1, 0) == 0
    assert h.cp_active_marker == 0
    h.call("a9clut_tramp_leaf_402f", style_va, 0)
    assert h.leaf_402f_seen[-1] == (style_va, (0, 11))

    # 8. Native Sony Sequence Manager async job registration, single-flight coalescing, execute & delete!
    h.registered_jobs.clear()
    h.rpc_log.clear()
    h.call("a9clut_worker_submit", REQ_SCAN, 0, 0, 0, 0)
    assert h.call("a9clut_worker_submit", REQ_BOOT_RESTORE, 0, 0, 0, 0) == 0
    assert len(h.registered_jobs) == 1, f"Expected single-flight job, got {len(h.registered_jobs)}"
    mgr, job_ptr, seq_kind, a3, a4 = h.registered_jobs[0]
    assert mgr == h.mock_manager and seq_kind == 0x1A6 and a3 == 0 and a4 == 1
    vt = struct.unpack("<Q", bytes(h.mu.mem_read(job_ptr, 8)))[0]
    rtti = struct.unpack("<Q", bytes(h.mu.mem_read(vt - 8, 8)))[0]
    assert rtti == bias + 0x0544FBB8, f"Bad RTTI: {rtti:#x}"
    fn_delete = struct.unpack("<Q", bytes(h.mu.mem_read(vt + 8, 8)))[0]
    fn_exec   = struct.unpack("<Q", bytes(h.mu.mem_read(vt + 16, 8)))[0]
    # The manager must still execute the original SD scan.
    h.mu.reg_write(A64.UC_ARM64_REG_SP, h.stack_top - 0x400)
    h.mu.reg_write(A64.UC_ARM64_REG_X0, job_ptr)
    h.mu.reg_write(A64.UC_ARM64_REG_X30, h.ret_sentinel)
    h.mu.emu_start(fn_exec, h.ret_sentinel, timeout=60_000_000)
    assert h.mu.reg_read(A64.UC_ARM64_REG_PC) == h.ret_sentinel
    assert not h.rpc_log
    candidates = h.scratch + 0x2400
    total = h.scratch + 0x2600
    assert h.call('a9clut_ap_get_candidates', 0, 1, candidates, total) == 0
    assert struct.unpack('<I', h.mu.mem_read(total, 4))[0] == 1
    # Run job_delete(job_ptr) -> calls base_destroy + sized_delete cleanly
    h.mu.reg_write(A64.UC_ARM64_REG_SP, h.stack_top - 0x400)
    h.mu.reg_write(A64.UC_ARM64_REG_X0, job_ptr)
    h.mu.reg_write(A64.UC_ARM64_REG_X30, h.ret_sentinel)
    h.mu.emu_start(fn_delete, h.ret_sentinel, timeout=60_000_000)
    assert h.base_destroy_cnt == 1 and h.sized_delete_cnt == 1
    # Next submit must enqueue a fresh 2nd job (proving worker_queued cleared cleanly!)
    h.call("a9clut_worker_submit", REQ_SCAN, 0, 0, 0, 0)
    assert len(h.registered_jobs) == 2

    print(f"[PASS] Unicorn AArch64 AP replay at bias={bias:#x} passed (ASLR/SVC/Fsys/RPC/CacheHit/PowerResume/AsyncSeqMgr/Delete)")



def run_scheduler(secs, syms, relocs, sd_files):
    class SchedulerHarness(ApUnicornHarness):
        pause_fsync = False
        card_patterns = None
        ctrl_state = 7

        def _on_svc(self, mu, num, data):
            nr = mu.reg_read(A64.UC_ARM64_REG_X8)
            super()._on_svc(mu, num, data)
            if nr == 82 and self.pause_fsync:
                self.pause_fsync = False
                mu.emu_stop()  # first file fsync returned, transaction has not finished

        def _on_code(self, mu, addr, size, data):
            if self.stubs.get(addr) == 'controller_state':
                mu.reg_write(A64.UC_ARM64_REG_X0, self.ctrl_state)
                return
            if self.stubs.get(addr) == 'find_first':
                self.card_patterns.append(self._read_cstr(mu.reg_read(A64.UC_ARM64_REG_X0)))
            super()._on_code(mu, addr, size, data)

    h = SchedulerHarness(secs, syms, relocs, 0x10000000, sd_files)
    h.card_patterns = []
    h.mu.mem_map(h.bias + 0x056f0000, 0x20000)
    state_fn = h.bias + syms['clut_native_controller_state']
    h.mu.mem_map(state_fn & ~4095, 4096)
    h.mu.mem_write(state_fn, bytes.fromhex('c0035fd6'))
    h.stubs[state_fn] = 'controller_state'
    h.mu.hook_add(uc.UC_HOOK_CODE, h._on_code, begin=state_fn, end=state_fn)
    ui = h.call('a9clut_ui_get_state')
    mode = lambda: struct.unpack('<I', h.mu.mem_read(ui, 4))[0]
    header = lambda off: struct.unpack('<I', h.mu.mem_read(h.bias + off, 4))[0]
    submit = lambda kind, arg=0: h.call('a9clut_worker_submit', kind, 0, arg, 0, 0)
    latest = lambda: h.registered_jobs[-1][1]

    # Select and scan card 2 on the first request (no eager backend init).
    row = bytearray(h.mu.mem_read(h.media_va, 112)); row[0x19] = ord('F')
    h.mu.mem_write(h.media_va + 112, bytes(row))
    t = h.call('a9clut_worker_submit', REQ_SCAN, 0, 0, 1, 0)
    assert h.poll(t) == 'waiting' and submit(REQ_PREVIEW) == 0
    h.callback(latest(), 2)
    assert h.poll(t) == 0 and all(p.startswith('F:') for p in h.card_patterns) and h.card_patterns

    # Invoke the actual confirm and spinner callbacks with no manager. Neither
    # reads the card nor deletes anything; both exit the wait screen with an error.
    h.mock_manager = 0
    for initial, confirmation, tick, result_mode, offset in (
        (8, 'a9clut_hook_confirm_ok', 'a9clut_hook_wait_tick', 3, 0x5700f08),
        (9, 'a9clut_hook_delall_ok', 'a9clut_hook_delall_wait_tick', 9, 0x5701418),
    ):
        h.mu.mem_write(ui, struct.pack('<I', initial))
        # Start each case with a fresh menu session (normal menu-route behavior).
        h.mu.mem_write(h.bias + syms['library_message'], bytes(4))
        h.ctrl_state = 7 if initial == 8 else 6
        h.call(confirmation, 0, 0); assert mode() == 10
        saved = dict(h.internal_fs)
        h.call(tick, 0); assert mode() == result_mode and header(offset) == 0x0200ab6f
        assert not h.rpc_log and h.internal_fs == saved
    h.mock_manager = h.scratch + 0x3000
    h.fail_alloc = True
    assert h.poll(submit(REQ_SCAN)) == -1403
    h.fail_alloc = False
    for method in (3, 4, 0):
        t = submit(REQ_DELETE, 0xffff); obj = latest(); h.callback(obj, method)
        assert h.poll(t) == -1410
        h.callback(obj, 2); assert h.poll(t) == -1410
    # An expired owner cannot cancel or execute a new request, even if the UI
    # never polled the original preview. An old storage result survives previews.
    t = submit(REQ_PREVIEW); old = latest(); h.seconds += 16
    fresh = submit(REQ_SCAN); obj = latest(); assert fresh != t and obj != old
    for method in (2, 3, 1): h.callback(old, method)
    assert h.poll(fresh) == 'waiting'
    h.callback(obj, 2); assert h.poll(fresh) == 0
    p1 = submit(REQ_PREVIEW); obj = latest(); p2 = submit(REQ_PREVIEW)
    assert obj == latest() and h.poll(p1) == -1410 and h.poll(p2) == 'waiting'
    h.callback(obj, 3); assert h.poll(fresh) == 0
    t = submit(REQ_DELETE, 0xffff); obj = latest(); h.seconds += 15
    assert h.poll(t) == -1410; h.callback(obj, 2); assert h.poll(t) == -1410

    # Pause a real import half-way, run the UI on a separate emulated stack,
    # then let the original transaction finish. No second write may start.
    h.mu.mem_write(ui, struct.pack('<I', 8)); h.ctrl_state = 7
    h.call('a9clut_hook_confirm_ok', 0, 0); assert mode() == 10
    t, = struct.unpack('<I', h.mu.mem_read(h.bias + syms['wait_ticket'], 4))
    obj = latest(); vt, = struct.unpack('<Q', h.mu.mem_read(obj,8))
    execute, = struct.unpack('<Q', h.mu.mem_read(vt+16,8))
    h.mu.reg_write(A64.UC_ARM64_REG_SP, h.stack_top - 0x400)
    h.mu.reg_write(A64.UC_ARM64_REG_X0, obj)
    h.mu.reg_write(A64.UC_ARM64_REG_X30, h.ret_sentinel)
    h.pause_fsync = True; h.mu.emu_start(execute, h.ret_sentinel, timeout=60_000_000)
    assert not h.pause_fsync and h.mu.reg_read(A64.UC_ARM64_REG_PC) != h.ret_sentinel
    ctx = h.mu.context_save(); h.stack_top -= 0x20000
    h.seconds += 119; assert h.poll(t) == 'waiting'
    h.seconds += 1; h.call('a9clut_hook_wait_tick', 0)
    assert mode() == 3 and header(0x5700f08) == 0x0200ab80 and h.poll(t) == -1412
    count = len(h.registered_jobs)
    assert submit(REQ_DELETE, 0xffff) == submit(REQ_PREVIEW) == 0
    h.callback(obj, 3); assert len(h.registered_jobs) == count and h.poll(t) == -1412
    h.stack_top += 0x20000; h.mu.context_restore(ctx)
    h.mu.emu_start(h.mu.reg_read(A64.UC_ARM64_REG_PC), h.ret_sentinel, timeout=60_000_000)
    assert h.mu.reg_read(A64.UC_ARM64_REG_PC) == h.ret_sentinel and h.poll(t) == 0
    assert h.internal_fs['/setting/clut/looks/L00.JSON'] == next(iter(sd_files.values()))
    assert h.request(REQ_DELETE, arg=0xffff) == 0 and not h.rpc_log
    print('[PASS] Menu wait callbacks, late and canceled jobs, card 2 lazy init and running import timeout')

def main():
    raw0 = m1.look_v2.encode(m1.make_valid_look(with_grid=True, name="AP_Unicorn_FL2"))
    sd_files = {"01_fl2.json": raw0}
    with tempfile.TemporaryDirectory() as td:
        elf = build_ap_m3_elf(Path(td))
        secs, syms, relocs = parse_ap_elf(elf)
        run_scheduler(secs, syms, relocs, sd_files)
        for bias in (0x10000000, 0x40000000):
            run_at_bias(secs, syms, relocs, bias, sd_files)
            run_selector(secs, syms, relocs, bias, sd_files)
        print("\n=== ALL M3 AP UNICORN AArch64 DUAL-BIAS TESTS PASSED 100% ===")


if __name__ == "__main__":
    main()
