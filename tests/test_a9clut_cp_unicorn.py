"""M2 Offline ARMv7-A / Thumb-2 Unicorn Replay Test Suite for a9clut CP Engine:
  1. Compiles & links real CP ELF (boot_wrapper.S + cp_gates.S + color_engine.c +
     rpc_handler.c + cache_core.c + p6_blend.c) with cp_layout.ld -> verifies
     SLACK <= 1984 B, CLUT_RW <= 24 KiB, CLUT_RX <= 96 KiB, zero undefined syms.
  2. Replays ARM boot_mmu_wrapper in Unicorn ARMv7 with real stock Gamma table
     from A9M3 cpapp-b.bin -> verifies MMU calls (0x10A000 RW 0xC, 0x110000 RX 0xF),
     copy of original rows 0..51 into the 178-row Gamma table. Pass
     --synthetic-gamma to use distinct generated records without reading stock data.
  3. Replays full chunked RPC flow (PING -> BEGIN -> WRITE*N -> COMMIT -> STATUS)
     over 0x38E2AC -> verifies legacy or optional OSAL reply frames, SOLID_malloc slab alloc,
     Gamma table rows 52/53 wired with +0x23C=2, and active marker 0xC0.
  4. Replays ALL CP color consumer gates in Unicorn Thumb-2:
     - CC1 24-halfword custom expansion and stock 16-halfword auxiliary passthrough.
     - Block13 matrix (0x7AB662): exact expansion vs native_codec.expand_matrix!
     - Gamma selector (0x482C20): custom photo row 52 & live row 53 vs stock passthrough!
     - 405-Grid producer (0x245B78): custom grid ptr/enable & disabled=0!
     - No mutable MakerNote fallback in current builds.
     - Partial strength without a complete ST baseline must leave the active look intact.
     - Delayed consumers retain their published marker and tables until CP reset.
"""
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm_const as A

ROOT = Path(__file__).resolve().parent.parent
CP_DIR = ROOT / "native" / "a9clut" / "cp"
COMMON = ROOT / "native" / "a9clut" / "common"
A9M3_CP_BIN = ROOT.parent / "unpacked" / "a9m3_fw" / "firmware.tar_unpacked" / "0700_part_image" / "dev" / "nflasha8_unpacked" / "cpapp-b.bin"

sys.path.insert(0, str(ROOT / "tests"))
import test_a9clut_host as m1  # reuse make_valid_look & native_codec

ST_STATE = -7
A9CLUT_IPC_API_ID = 0x41F0
A9CLUT_RPC_MAGIC = 0x41394C54
OP_PING, OP_BEGIN, OP_WRITE, OP_COMMIT, OP_SELECT, OP_OFF, OP_ABORT, OP_STATUS = 1, 2, 3, 4, 10, 6, 7, 9


def run_zig(args):
    r = subprocess.run([sys.executable, "-m", "ziglang"] + args, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"zig failed:\nCMD: {' '.join(args)}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r


def build_cp_elf(tmpdir: Path, *, st_source: Path | None = None, photo_tasks=False, inline_research=False) -> Path:
    c_flags = [
        "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_r5",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-ffunction-sections", "-fdata-sections",
        "-Wall", "-Wextra", "-Werror", "-std=c11",
        *(["-DA9CLUT_PHOTO_TASKS=1"] if photo_tasks else []),
        *(["-DA9PHOTO_INLINE_RESEARCH=1"] if inline_research else []),
        f"-I{COMMON}", f"-I{CP_DIR}",
        f"-I{ROOT / 'sdk'}", f"-I{ROOT / 'native' / 'pilot'}", "-c",
    ]
    objs = []
    for src in [
        CP_DIR / "color_engine.c",
        CP_DIR / "unified_color.c",
        CP_DIR / "evf_gamma.c",
        CP_DIR / "evf_runtime.c",
        CP_DIR / "live_origin.c",
        CP_DIR / "evf_grid.c",
        CP_DIR / "evf_direct.c",
        CP_DIR / "rpc_handler.c",
        CP_DIR / "pilot_uipc_v4.c",
        *([CP_DIR/'photo_inline_directory.c', CP_DIR/'photo_receive_prepare.c', COMMON/'photo_inline_codec.c', COMMON/'p4_json.c'] if inline_research else []),
        *([CP_DIR / "photo_task.c"] if photo_tasks else []),
        *([CP_DIR / "photo_settings_job.c", CP_DIR / "photo_book_owner.c"] if photo_tasks and inline_research else []),
        st_source if st_source is not None else CP_DIR / "st_reference.c",
        COMMON / "cache_core.c",
        COMMON / "p6_blend.c",
    ]:
        o = tmpdir / (src.stem + ".o")
        run_zig(c_flags + [str(src), "-o", str(o)])
        objs.append(str(o))

    # Assemble boot_wrapper.S (ARM mode) and cp_gates.S (Thumb-2)
    for asm, target in [(CP_DIR / "boot_wrapper.S", "arm-freestanding-eabi"),
                        (CP_DIR / "cp_gates.S", "thumb-freestanding-eabi"),
                        (CP_DIR / "evf_runtime.S", "thumb-freestanding-eabi"),
                        (CP_DIR / "live_origin.S", "thumb-freestanding-eabi")]:
        o = tmpdir / (asm.stem + "_asm.o")
        run_zig(["cc", "-target", target, "-mcpu=cortex_r5", "-c", str(asm), "-o", str(o)])
        objs.append(str(o))

    elf_path = tmpdir / "a9clut_cp.elf"
    layout = CP_DIR / "cp_layout.ld"
    if photo_tasks:
        # The replay calls these directly; no firmware entry is redirected.
        entries = " ".join("a9photo_" + n for n in
                           ("ordinary_creation_begin", "ordinary_snapshot_observed", "ordinary_source_observed",
                            "ordinary_image_acquired", "before_final_return", "bind_st", "lookup",
                            "read_selection", "read_tone", "ordinary_tone_observed", "write_cc1", "write_matrix", "pqd_sources", "grid_source",
                            "develop_cc1", "develop_observed_cc1", "develop_matrix", "develop_observed_matrix",
                            "develop_grid", "direct_gamma"))
        if inline_research:
            entries += ' ' + ' '.join('a9photo_'+n for n in ('book_prepare','book_close','ordinary_snapshot_invalidated',
                'source_begin','source_end','source_sample','source_unchanged','copy_begin','copy_end'))
        source = layout.read_text(encoding="utf-8")
        layout = tmpdir / "photo_tasks.ld"
        layout.write_text(f"EXTERN({entries})\n" + source, encoding="utf-8")
    if inline_research:
        text = layout.read_text(encoding='utf-8')
        layout = tmpdir/'inline_directory.ld'
        layout.write_text('EXTERN(a9photo_dir_session a9photo_dir_bytes a9photo_dir_receive a9photo_receive_prepare)\n'+text,encoding='utf-8')
    run_zig([
        "cc", "-target", "arm-freestanding-eabi", "-mcpu=cortex_r5",
        "-nostdlib", "-Wl,--gc-sections", f"-T{layout}",
        "-o", str(elf_path),
    ] + objs)
    return elf_path


def inspect_elf(elf_path: Path):
    syms = {}
    secs = {}
    with open(elf_path, "rb") as f:
        ef = ELFFile(f)
        for s in ef.iter_sections():
            if s.name in (".slack", ".text", ".data", ".bss"):
                secs[s.name] = (s["sh_addr"], s["sh_size"], s.data() if s.name != ".bss" else b"")
            if s.name == ".symtab":
                for sym in s.iter_symbols():
                    if sym.name:
                        syms[sym.name] = sym["st_value"]
    slack_sz = secs.get(".slack", (0, 0, b""))[1]
    text_sz = secs.get(".text", (0, 0, b""))[1]
    rw_sz = secs.get(".data", (0, 0, b""))[1] + secs.get(".bss", (0, 0, b""))[1]
    slack_va = secs.get('.slack', (0, 0, b''))[0]
    # Archived components used the later cave; new boot wrappers must fit the
    # first boot page in both DRAM and XIP modes.
    slack_capacity = {0x108F20: 0xE0, 0xCCB840: 0x7C0, 0: 0}[slack_va]
    assert slack_sz <= slack_capacity, f"SLACK overflow at {slack_va:#x}: {slack_sz}"
    assert text_sz <= 0x16000, f"CLUT_RX overflow: {text_sz}"
    assert rw_sz <= 0x8000, f"CLUT_RW overflow: {rw_sz}"
    print(f"[PASS] Linked a9clut_cp.elf: SLACK={slack_sz} B, CLUT_RX={text_sz} B, CLUT_RW={rw_sz} B")
    return secs, syms


def compile_p3_envelope_host(doc):
    """Build exact 128-byte P3 envelope using M1 host compiler DLL."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        dll = m1.build_and_verify_cross_compile(Path(td))
        import ctypes
        lib = ctypes.CDLL(str(dll))
        lib.p4_json_compile.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(m1.P4JsonResult)]
        lib.p4_json_compile.restype = ctypes.c_int32
        raw = m1.look_v2.encode(doc)
        ws = (ctypes.c_uint8 * m1.P4_JSON_WORKSPACE_BYTES)()
        res = m1.P4JsonResult()
        assert lib.p4_json_compile(raw, len(raw), ws, m1.P4_JSON_WORKSPACE_BYTES, ctypes.byref(res)) == 0
        return bytes(res.envelope[:res.envelope_bytes])


class CpUnicornHarness:
    STACK_TOP = 0x04000000
    HEAP_BASE = 0x05000000
    HEAP_SIZE = 0x00400000  # 4 MiB simulated SOLID heap
    SCRATCH   = 0x06000000
    RET_SENTINEL = 0x07FFFF00
    REPLY_BUF = 0x07000000  # separate from request scratch and the SOLID heap

    def __init__(self, secs, syms, *, synthetic_gamma=False):
        self.syms = syms
        self.mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        # Map regions
        self.mu.mem_map(0x00100000, 0x00030000)  # 0x100000..0x130000 (boot + CLUT_RW + CLUT_RX)
        self.mu.mem_map(0x00240000, 0x00020000)  # 0x240000..0x260000 (P3 sel / grid / makernote stubs)
        self.mu.mem_map(0x00380000, 0x00010000)  # 0x380000..0x390000 (IPC stub)
        self.mu.mem_map(0x00480000, 0x00010000)  # 0x480000..0x490000 (Gamma stub)
        self.mu.mem_map(0x00660000, 0x00020000)  # 0x660000..0x680000 (SOLID_malloc/free stubs)
        self.mu.mem_map(0x007A0000, 0x00020000)  # 0x7A0000..0x7C0000 (CC1/Blk13 stubs)
        self.mu.mem_map(0x00950000, 0x00010000)  # 0x950000..0x960000 (0x95AAEA reply stub)
        self.mu.mem_map(0x00C80000, 0x00010000)
        # Stock osal_msg_size: read the OSAL payload length at msg-8.
        self.mu.mem_write(0x00C86CAC, bytes.fromhex("10 b1 50 f8 08 0c 70 47 4f f6 00 40 cf f6 ff 70 70 47"))
        self.size_checks = 0
        def size_check(*_):
            self.size_checks += 1
        self.mu.hook_add(uc.UC_HOOK_CODE, size_check, begin=0x00C86CAC, end=0x00C86CAC)
        self.mu.mem_map(0x00CC0000, 0x00010000)  # 0xCC0000..0xCD0000 (SLACK)
        self.mu.mem_map(0x01090000, 0x00020000)  # stock Gamma records (0x109ECA4..0x10A7000)
        self.mu.mem_map(0x013B0000, 0x00010000)  # stock Gamma ptr table 0x13B94A8
        self.mu.mem_map(0x03E42000, 0x1000)  # factory DRAM/XIP boot-mode byte
        self.mu.mem_map(self.STACK_TOP - 0x10000, 0x10000)
        self.mu.mem_map(self.HEAP_BASE, self.HEAP_SIZE)
        self.mu.mem_map(self.SCRATCH, 0x20000)
        self.mu.mem_map(0x07FF0000, 0x10000)

        # Load compiled ELF sections
        for nm in (".slack", ".text", ".data"):
            if nm in secs:
                addr, _sz, data = secs[nm]
                if data:
                    self.mu.mem_write(addr, data)

        if synthetic_gamma:
            # Distinct records for photo contexts and live; no stock image is opened.
            start = 0x0109E000
            ptrs = [start + 576 * ((r + c) % 17) for r in range(52) for c in range(7)]
            self.mu.mem_write(0x013B94A8, struct.pack("<364I", *ptrs))
            for i in range(17):
                self.mu.mem_write(start + 576*i, struct.pack("<129I", *(x*(900+i) for x in range(129))))
        else:
            cp = A9M3_CP_BIN.read_bytes()
            base = 0x108000
            self.mu.mem_write(0x013B94A8, cp[0x013B94A8 - base : 0x013B94A8 - base + 52 * 28])
            self.mu.mem_write(0x0109E000, cp[0x0109E000 - base : 0x0109E000 - base + 0x9000])

        # Tracking state for stub traps
        self.mmu_calls = []
        self.replies = []
        self.reply_events = []  # ordered calls for the current input only
        self.reply_fault = None  # inject 'alloc' or 'send'; unrelated to fail_alloc
        self.reply_owned = False  # true only while CP must release or transfer it
        self.heap_ptr = self.HEAP_BASE
        self.stock_fallthroughs = []
        self.makernote_seen_style = None

        # Record SP at cross-language call boundaries, before any callee
        # prologue. Include the original MakerNote entry via its known
        # 36-byte displaced prologue at the stub below.
        self.call_sp = {}
        def record(mu, address, size, name):
            self.call_sp.setdefault(name, set()).add(mu.reg_read(A.UC_ARM_REG_SP) % 8)
        for name in ("a9clut_cp_boot_init", "a9clut_cp_rpc_dispatch", "a9clut_cp_cc1_gate",
                     "a9clut_cp_blk13_gate", "a9clut_cp_set_custom_grid"):
            entry = syms[name] & ~1
            self.mu.hook_add(uc.UC_HOOK_CODE, record, name, begin=entry, end=entry)

        # Place `bx lr` (ARM: 1e ff 2f e1 / Thumb: 70 47) at stub targets and hook them
        self.stubs = {
            0x00108768: ("mmu_map", True),
            0x0066F5A0: ("malloc", True),
            0x0066F640: ("free", True),
            0x0095AAEA: ("send_reply", False),
            0x007AB992: ("cc1_delta", False),
            0x0038E2B4: ("stock_ipc", False),
            0x007AB8BC: ("stock_cc1_photo", False),
            0x007ABC14: ("stock_cc1_live", False),
            0x007AB66A: ("stock_blk13", False),
            0x00245B80: ("stock_grid405", False),
            0x00259B64: ("stock_makernote", False),
        }
        # Hook native targets, not the ELF's bridges: a wrong bridge or a
        # fallback to the old blocking helper must not look like a good send.
        if 'a9clut_cp_msg_alloc' in syms:
            self.mu.mem_map(0x005BA000, 0x2000)
            self.mu.mem_map(self.REPLY_BUF, 0x1000)
            self.stubs.update({
                0x005BB39C: ('msg_alloc', False),
                0x00C86A42: ('msg_set_source', False),
                0x005BACD0: ('msg_send', False),
                0x005BB498: ('msg_release', False),
            })
        for addr, (_name, is_arm) in self.stubs.items():
            self.mu.mem_write(addr, bytes.fromhex("1eff2fe1") if is_arm else bytes.fromhex("7047"))

        for addr in self.stubs:
            self.mu.hook_add(uc.UC_HOOK_CODE, self._on_code, begin=addr, end=addr)

    def _on_code(self, mu, addr, _size, _ud):
        if addr not in self.stubs:
            return
        name, _is_arm = self.stubs[addr]
        if name == "mmu_map":
            r0 = mu.reg_read(A.UC_ARM_REG_R0)
            r1 = mu.reg_read(A.UC_ARM_REG_R1)
            r2 = mu.reg_read(A.UC_ARM_REG_R2)
            r3 = mu.reg_read(A.UC_ARM_REG_R3)
            self.mmu_calls.append((r0, r1, r2, r3))
        elif name == "malloc":
            if getattr(self, 'fail_alloc', False):
                mu.reg_write(A.UC_ARM_REG_R0, 0)
                return
            sz = (mu.reg_read(A.UC_ARM_REG_R0) + 15) & ~15
            ptr = self.heap_ptr
            self.heap_ptr += sz
            mu.reg_write(A.UC_ARM_REG_R0, ptr)
        elif name == "free":
            pass
        elif name.startswith('msg_'):
            self._on_reply_op(mu, name)
        elif name == "send_reply":
            self.reply_events.append('send_reply')
            buf = mu.reg_read(A.UC_ARM_REG_R0)
            ln = mu.reg_read(A.UC_ARM_REG_R1)
            dst = mu.reg_read(A.UC_ARM_REG_R2)
            self.replies.append((dst, bytes(mu.mem_read(buf, ln))))
        elif name == "cc1_delta":
            out_p = mu.reg_read(A.UC_ARM_REG_R0)
            # Return fixed dynamic delta [+1, -1, +2, -2, +3, -3, +4, -4]
            mu.mem_write(out_p, struct.pack("<8h", 1, -1, 2, -2, 3, -3, 4, -4))
        elif name.startswith("stock_"):
            self.stock_fallthroughs.append(name)
            if name == 'stock_cc1_live':
                self.aux_args = tuple(mu.reg_read(r) for r in (A.UC_ARM_REG_R0, A.UC_ARM_REG_R1,
                                                                A.UC_ARM_REG_R2, A.UC_ARM_REG_R3))
            if name == "stock_makernote":
                # Observe [[r0] + 0x3F] inside stock MakerNote body!
                r0 = mu.reg_read(A.UC_ARM_REG_R0)
                st_ptr = struct.unpack("<I", mu.mem_read(r0, 4))[0]
                self.makernote_seen_style = mu.mem_read(st_ptr + 0x3F, 1)[0]
                # Pop the prologue pushed by a9clut_gate_makernote: {r8,sb,sl,fp} then {r4,r5,r6,r7,pc}
                sp = mu.reg_read(A.UC_ARM_REG_SP)
                self.call_sp.setdefault("stock_makernote_entry", set()).add((sp + 36) % 8)
                regs = struct.unpack("<9I", mu.mem_read(sp, 36))
                mu.reg_write(A.UC_ARM_REG_SP, sp + 36)
                for reg_id, val in zip([A.UC_ARM_REG_R8, A.UC_ARM_REG_SB, A.UC_ARM_REG_SL, A.UC_ARM_REG_FP,
                                        A.UC_ARM_REG_R4, A.UC_ARM_REG_R5, A.UC_ARM_REG_R6, A.UC_ARM_REG_R7], regs[:8]):
                    mu.reg_write(reg_id, val)
                mu.reg_write(A.UC_ARM_REG_LR, regs[8])
            elif name in ("stock_ipc", "stock_cc1_photo", "stock_cc1_live"):
                # Pop {r8,sb,fp} + {r4-r7,lr} pushed by gate fallthrough
                sp = mu.reg_read(A.UC_ARM_REG_SP)
                regs = struct.unpack("<8I", mu.mem_read(sp, 32))
                mu.reg_write(A.UC_ARM_REG_SP, sp + 32)
                mu.reg_write(A.UC_ARM_REG_LR, regs[7])
                mu.reg_write(A.UC_ARM_REG_R0, 0x5555)
            elif name in ("stock_blk13", "stock_grid405"):
                if name == "stock_blk13":
                    self.matrix_args = tuple(mu.reg_read(reg) for reg in (
                        A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2, A.UC_ARM_REG_R3))
                sp = mu.reg_read(A.UC_ARM_REG_SP)
                regs = struct.unpack("<9I", mu.mem_read(sp, 36))
                mu.reg_write(A.UC_ARM_REG_SP, sp + 36)
                mu.reg_write(A.UC_ARM_REG_LR, regs[8])

    def _on_reply_op(self, mu, name):
        r0, r1, r2, r3 = (mu.reg_read(r) for r in (A.UC_ARM_REG_R0, A.UC_ARM_REG_R1,
                                                     A.UC_ARM_REG_R2, A.UC_ARM_REG_R3))
        self.reply_events.append(name)
        rc = 0
        if name == 'msg_alloc':
            assert (r0, r2, r3) == (0x80020002, 32, 0), 'expected 32-byte no-wait reply to AP'
            assert not self.reply_owned
            if self.reply_fault == 'alloc':
                rc = -1  # OSAL does not return a buffer on failure
            else:
                self.reply_owned = True
                self.mu.mem_write(self.REPLY_BUF, b'\xa5' * 32)
                mu.mem_write(r1, struct.pack('<I', self.REPLY_BUF))
        elif name == 'msg_set_source':
            assert self.reply_owned and (r0, r1) == (self.REPLY_BUF, 0x90030001)
        else:
            assert self.reply_owned and (r0, r1) == (0x80020002, self.REPLY_BUF)
            if name == 'msg_send' and self.reply_fault == 'send':
                rc = -1  # caller still owns this buffer
            else:
                if name == 'msg_send':
                    self.replies.append((r0, bytes(mu.mem_read(r1, 32))))
                else:
                    assert name == 'msg_release'
                self.reply_owned = False  # transferred or released; not CP's to free
        mu.reg_write(A.UC_ARM_REG_R0, rc & 0xffffffff)

    def call(self, addr, r0=0, r1=0, r2=0, r3=0, r4=0, stack_words=(), thumb=True, sp_offset=0):
        sp = self.STACK_TOP - 0x400 - sp_offset
        if stack_words:
            sp -= (len(stack_words) * 4 + 7) & ~7
            self.mu.mem_write(sp, struct.pack(f"<{len(stack_words)}I", *stack_words))
        self.mu.reg_write(A.UC_ARM_REG_SP, sp)
        self.mu.reg_write(A.UC_ARM_REG_R0, r0)
        self.mu.reg_write(A.UC_ARM_REG_R1, r1)
        self.mu.reg_write(A.UC_ARM_REG_R2, r2)
        self.mu.reg_write(A.UC_ARM_REG_R3, r3)
        self.mu.reg_write(A.UC_ARM_REG_R4, r4)
        self.mu.reg_write(A.UC_ARM_REG_LR, self.RET_SENTINEL | (1 if thumb else 0))
        start = (addr | 1) if thumb else (addr & ~1)
        self.mu.emu_start(start, self.RET_SENTINEL, timeout=2_000_000)
        assert self.mu.reg_read(A.UC_ARM_REG_PC) == self.RET_SENTINEL, "call did not return"
        assert self.mu.reg_read(A.UC_ARM_REG_SP) == sp, "call returned with incorrect SP"
        return self.mu.reg_read(A.UC_ARM_REG_R0)

    def receive_ipc(self, raw, source=0x80020002, *, osal_size=None):
        msg_addr = self.SCRATCH + 0x100
        self.mu.mem_write(msg_addr - 12, struct.pack("<II", source, (len(raw) if osal_size is None else osal_size) & 0xffffffff))
        self.mu.mem_write(msg_addr, raw)
        self.replies.clear()
        self.reply_events.clear()
        result = self.call(self.syms["a9clut_gate_ipc"], msg_addr, source, thumb=True)
        assert not self.reply_owned, 'CP leaked its optional reply buffer'
        return result

    def send_rpc(self, op, seq, arg0=0, arg1=0, arg2=0, arg3=0, payload=b""):
        declared = 32+len(payload) if op in (OP_SELECT,12,13) else 0
        hdr = struct.pack("<BBHIIIIIII", 5, op, A9CLUT_IPC_API_ID, A9CLUT_RPC_MAGIC, seq, arg0, arg1, arg2, arg3, declared)
        self.receive_ipc(hdr + payload)
        assert len(self.replies) == 1, f"Expected 1 RPC reply, got {len(self.replies)}"
        dst, raw = self.replies[0]
        assert dst == 0x80020002 and len(raw) == 32
        mt, rop, api, mag, rseq, status, bank, marker, glo, ghi = struct.unpack("<BBHIIiIIII", raw)
        assert mt == 1 and rop == op and api == A9CLUT_IPC_API_ID and mag == A9CLUT_RPC_MAGIC and rseq == seq
        return status, bank, marker, (glo | (ghi << 32))


def main():
    doc_grid = m1.make_valid_look(with_grid=True, name="UnicornGrid405")
    env_grid = compile_p3_envelope_host(doc_grid)
    assert len(env_grid) == 8398

    with tempfile.TemporaryDirectory() as td:
        elf = build_cp_elf(Path(td))
        secs, syms = inspect_elf(elf)
        h = CpUnicornHarness(secs, syms, synthetic_gamma="--synthetic-gamma" in sys.argv)

        # 1. Replay ARM pre-MMU map hook (0x1086D0) + post-MMU init hook (0x108758)
        assert secs['.slack'][0]==0x108F20 and secs['.slack'][1]<=0xE0
        for mode,rx_pa in ((0,0x00112000),(1,0xD020A000)):
            h.mu.mem_write(0x03E42000,bytes([mode]));h.mmu_calls.clear()
            h.call(syms["a9clut_pre_mmu_map"], r0=0x01C44000, r1=0x00008000, r2=0x01C44000, r3=0x08, thumb=False)
            assert h.mmu_calls == [
                (0x01C44000, 0x00008000, 0x01C44000, 0x08),
                (0x0010A000, 0x00008000, 0x0010A000, 0x0C),
                (0x00112000, 0x00016000, rx_pa, 0x0F),
            ], f"Unexpected mode={mode} MMU calls: {h.mmu_calls}"
        h.mu.mem_write(0x03E42000,b'\0')

        r4_buf = h.SCRATCH + 0x40
        h.mu.mem_write(r4_buf, struct.pack("<I", 0xCAFEBABE))
        for offset in (0, 4):  # inserted at a load, not a normal function call
            ret_r0 = h.call(syms["a9clut_post_mmu_init"], r4=r4_buf, thumb=False, sp_offset=offset)
            assert ret_r0 == 0xCAFEBABE, f"Displaced ldr r0, [r4] failed: {ret_r0:#x}"
        # Verify stock Gamma table rows 0..51 copied into a9clut_gamma_table
        gtbl_va = syms["a9clut_gamma_table"]
        assert bytes(h.mu.mem_read(gtbl_va, 52 * 28)) == bytes(h.mu.mem_read(0x013B94A8, 52 * 28))
        print("[PASS] Unicorn ARMv7 pre_mmu_map (0x1086D0) + post_mmu_init (0x108758) mapped CLUT_RW/RX & initialized 178-row Gamma table")

        # 2. Replay Stock IPC passthrough (api_id 0x402F MUST NOT be intercepted!)
        h.stock_fallthroughs.clear()
        h.receive_ipc(struct.pack("<BBHI", 5, 0, 0x402F, 0), osal_size=-1024)
        assert h.stock_fallthroughs == ["stock_ipc"] and h.size_checks == 0
        private = struct.pack("<BBHIIIIIII", 5, OP_PING, A9CLUT_IPC_API_ID,
                              A9CLUT_RPC_MAGIC, 1, 0, 0, 0, 0, 0)
        h.receive_ipc(private, source=0x80020003)
        assert not h.replies and h.stock_fallthroughs == ["stock_ipc", "stock_ipc"] and h.size_checks == 0
        h.receive_ipc(private, osal_size=-1024)
        assert not h.replies and len(h.stock_fallthroughs) == 3
        h.receive_ipc(private[:8])
        assert not h.replies and len(h.stock_fallthroughs) == 3 and h.size_checks == 2

        # 3. Replay Full Chunked RPC Upload (PING -> BEGIN -> WRITE*9 -> COMMIT strength=100% activate=1)
        st, bank, marker, gen = h.send_rpc(OP_PING, 1)
        assert st == 0 and marker == 0
        st, bank0, _, gen0 = h.send_rpc(OP_BEGIN, 2, arg0=len(env_grid))
        assert st == 0 and bank0 == 0 and gen0 == 1
        assert h.send_rpc(OP_WRITE, 3, arg0=0, arg1=2, payload=env_grid[:1])[0] == -1
        for off in range(0, len(env_grid), 1024):
            chunk = env_grid[off : off + 1024]
            st, _, _, _ = h.send_rpc(OP_WRITE, 10 + off, arg0=off, arg1=len(chunk), payload=chunk)
            assert st == 0
        crc = zlib.crc32(env_grid) & 0xFFFFFFFF
        commit_tail = struct.pack("<8hHHI", 0, 0, 0, 0, 0, 0, 0, 0, 100, 1, crc)
        assert h.send_rpc(OP_COMMIT, 98, payload=commit_tail[:-1])[0] == -1
        st, bank_c, marker_c, gen_c = h.send_rpc(OP_COMMIT, 99, payload=commit_tail)
        assert st == 0 and bank_c == 0 and marker_c == 0xC0 and gen_c == 1
        # Verify Gamma table rows 52 (photo) & 53 (live) wired and +0x23C == 2!
        row52 = struct.unpack("<7I", h.mu.mem_read(gtbl_va + 52 * 28, 28))
        row53 = struct.unpack("<7I", h.mu.mem_read(gtbl_va + 53 * 28, 28))
        for p in row52 + row53:
            assert p >= h.HEAP_BASE
            tail = struct.unpack("<I", h.mu.mem_read(p + 0x23C, 4))[0]
            assert tail == 2, f"Materialized Gamma tail word must be 2, got {tail}"
        print("[PASS] Unicorn Thumb-2 RPC PING->BEGIN->WRITE*9->COMMIT materialized bank 0 (marker=0xC0, Gamma rows 52/53, +0x23C=2)")

        # 4. Replay CC1 Photo & Live Gates (Custom 0xC0 vs Stock 0x05 passthrough)
        cc1_out = h.SCRATCH + 0x2000
        h.call(syms["a9clut_gate_cc1_photo"], cc1_out, 0xC0, h.SCRATCH + 0x2100, thumb=True)
        got_cc1 = list(struct.unpack("<24h", h.mu.mem_read(cc1_out, 48)))
        p_coeff = doc_grid["parameters"]["photo"]["coefficients"]["values"]
        dyn = [1, -1, 2, -2, 3, -3, 4, -4]
        exp_b = [p_coeff[0][i] + dyn[i] for i in range(8)]
        exp_cc1 = exp_b + [exp_b[i] + p_coeff[1][i] for i in range(8)] + [exp_b[i] + p_coeff[2][i] for i in range(8)]
        assert got_cc1 == exp_cc1, f"CC1 photo mismatch: {got_cc1} != {exp_cc1}"

        # 0x7ABC0C has one 16-halfword destination, not CC1's three endpoints.
        # Until the photo/live identity is established, defer to the original
        # ST selector; preserve the native auxiliary-table index and context.
        for selector in (0xc0, 5):
            for aux in (0, 1, 2):
                h.mu.mem_write(cc1_out-4, bytes([0x9b])*56)
                ctx = h.SCRATCH + 0x2100
                h.call(syms['a9clut_gate_cc1_live'], cc1_out, selector, aux, ctx)
                assert bytes(h.mu.mem_read(cc1_out + 32, 16)) == bytes([0x9b])*16, 'CC1 aux wrote beyond 32 bytes'
                assert h.aux_args == (cc1_out, 0 if selector == 0xc0 else selector, aux, ctx)
                assert bytes(h.mu.mem_read(cc1_out-4, 4)) == bytes([0x9b])*4

        # Stock CC1 passthrough check
        h.stock_fallthroughs.clear()
        h.call(syms["a9clut_gate_cc1_photo"], cc1_out, 0x05, h.SCRATCH + 0x2100, thumb=True)
        assert h.stock_fallthroughs == ["stock_cc1_photo"]

        # 5. Replay Block13 Matrix Gate (0x7AB662) and compare against native_codec.expand_matrix!
        blk_out = h.SCRATCH + 0x2200
        blk_ctx = h.SCRATCH + 0x2300
        blk_hdr = h.SCRATCH + 0x2340
        blk_inn = h.SCRATCH + 0x2400
        h.mu.mem_write(blk_hdr, bytes([0, 1]))  # is_photo = 1
        h.mu.mem_write(blk_inn + 0x1A0, struct.pack("<3H", 1024, 2048, 1536))
        h.mu.mem_write(blk_ctx, struct.pack("<2I", blk_hdr, blk_inn))
        h.call(syms["a9clut_gate_blk13"], blk_out, 5, blk_ctx, 0xC0, thumb=True)
        got_mat = list(struct.unpack("<27h", h.mu.mem_read(blk_out, 54)))
        exp_mat = []
        for e in range(3):
            exp_mat.extend(m1.native_codec.expand_matrix(doc_grid["parameters"]["photo"]["matrices"]["values"][e][5], [1024, 2048, 1536]))
        assert got_mat == exp_mat, f"Block13 mismatch:\n{got_mat}\n{exp_mat}"
        # Declined private selection uses a native mode; native selectors pass
        # unchanged. The stand-in records args without writing an output.
        h.mu.mem_write(blk_inn + 0x1A0, struct.pack('<3H', 65535, 2048, 1536))
        for selector, native in ((0xC0,0), (0xFE,0), (5,5)):
            before = bytes(range(58))
            h.mu.mem_write(blk_out-2, before)
            h.stock_fallthroughs.clear()
            h.call(syms['a9clut_gate_blk13'], blk_out, 5, blk_ctx, selector)
            assert h.stock_fallthroughs == ['stock_blk13']
            assert h.matrix_args == (blk_out,5,blk_ctx,native)
            assert bytes(h.mu.mem_read(blk_out-2,58)) == before

        # 7. Replay 405-Grid Producer Gate (0x245B78)
        fp_p = h.SCRATCH + 0x2700
        sl_p = h.SCRATCH + 0x2720
        r8_p = h.SCRATCH + 0x2740
        r5_p = h.SCRATCH + 0x2800
        h.mu.mem_write(sl_p, bytes([0, 1]))  # photo
        h.mu.mem_write(fp_p, struct.pack("<I", sl_p))
        h.mu.mem_write(r8_p + 8, struct.pack("<I", r5_p))
        h.mu.mem_write(r5_p + 4, bytes([0xC0]))
        h.call(syms["a9clut_gate_grid405"], fp_p, r8_p, thumb=True)
        g_ptr = struct.unpack("<I", h.mu.mem_read(r5_p + 0x184, 4))[0]
        g_en = h.mu.mem_read(r5_p + 0x188, 2)
        assert g_ptr >= h.HEAP_BASE and g_en == b"\x01\x01"
        expected_grid_bytes = struct.pack("<1215b", *m1.look_v2.flatten(doc_grid["parameters"]["grid"]["photo"]))
        assert bytes(h.mu.mem_read(g_ptr, 1215)) == expected_grid_bytes

        # Switch a previously populated descriptor to an unavailable custom bank.
        h.mu.mem_write(r5_p + 4, b"\xfe")
        h.call(syms["a9clut_gate_grid405"], fp_p, r8_p, thumb=True)
        assert bytes(h.mu.mem_read(r5_p + 0x184, 6)) == bytes(6), "stale grid on unavailable bank"

        assert "a9clut_gate_makernote" not in syms

        required = {"a9clut_cp_boot_init", "a9clut_cp_rpc_dispatch", "a9clut_cp_cc1_gate",
                    "a9clut_cp_blk13_gate", "a9clut_cp_set_custom_grid"}
        assert h.call_sp == {name: {0} for name in required}, f"misaligned or missing calls: {h.call_sp}"

        # Save exactly the pointers a downstream frame could retain. Do not
        # give the engine a synthetic capture owner or call a retire callback.
        saved_gamma = bytes(h.mu.mem_read(row52[0], 576))
        st, _, marker_off, _ = h.send_rpc(OP_OFF, 200)
        assert st == 0 and marker_off == 0
        # Use a visually distinct payload for later publications, with no grid.
        env_plain = compile_p3_envelope_host(m1.make_valid_look(with_grid=False, curve_power=1.8))
        for i in range(62):
            st, b_i, _, _ = h.send_rpc(OP_BEGIN, 300 + i * 3, arg0=len(env_plain))
            assert st == 0 and b_i == i+1
            for off in range(0, len(env_plain), 1024):
                ch = env_plain[off : off + 1024]
                assert h.send_rpc(OP_WRITE, 1000 + i * 16 + off // 1024, arg0=off, arg1=len(ch), payload=ch)[0] == 0
            ct = struct.pack("<8hHHI", *([0]*8), 100, i % 2, zlib.crc32(env_plain))
            st, _, _, _ = h.send_rpc(OP_COMMIT, 301 + i * 3, payload=ct)
            assert st == 0
        held = h.send_rpc(OP_STATUS, 9997)
        assert h.send_rpc(OP_BEGIN, 9999, arg0=len(env_plain))[0] == -2, 'published marker was recycled'
        assert h.send_rpc(OP_STATUS, 10000) == held
        assert h.mu.mem_read(g_ptr, 1215) == expected_grid_bytes
        assert h.mu.mem_read(row52[0], 576) == saved_gamma
        digest = bytes.fromhex(m1.look_v2.runtime_hash(doc_grid))
        wrong = digest[:-1] + bytes([digest[-1]^1])
        for op, strength, identity, expect in (
                (5, 0, b'', -1), (OP_SELECT, 100, b'', -1),
                (OP_SELECT, 100, wrong, -3), (OP_SELECT, 90, digest, -3)):
            assert h.send_rpc(op, 10001, arg0=bank0, arg1=strength, arg2=gen0, payload=identity)[0] == expect
            assert h.send_rpc(OP_STATUS, 10002) == held
        assert h.send_rpc(OP_SELECT, 10003, arg0=bank0, arg1=100, arg2=gen0, payload=digest) == (0, bank0, 0xc0, gen0)

        # New independent session: a real v2 grid-on -> grid-off upload on the
        # SAME descriptor. Check photo, live, and guard bytes around all six fields.
        h = CpUnicornHarness(secs, syms, synthetic_gamma="--synthetic-gamma" in sys.argv)
        h.call(syms["a9clut_cp_boot_init"])
        def commit(env, strength):
            assert h.send_rpc(OP_BEGIN, 1, arg0=len(env))[0] == 0
            for off in range(0, len(env), 1024):
                chunk = env[off:off+1024]
                assert h.send_rpc(OP_WRITE, 10+off, off, len(chunk), payload=chunk)[0] == 0
            tail = struct.pack("<8hHHI", *([0]*8), strength, 1, zlib.crc32(env))
            return h.send_rpc(OP_COMMIT, 99, payload=tail)
        status, _, grid_marker, grid_gen = commit(env_grid, 100)
        assert status == 0
        h.mu.mem_write(fp_p, struct.pack("<I", sl_p))
        h.mu.mem_write(r8_p + 8, struct.pack("<I", r5_p))
        h.mu.mem_write(r5_p + 4, bytes([grid_marker]))
        h.mu.mem_write(r5_p + 0x183, b"\xa5"*8)
        for photo_flag, key in [(1, "photo"), (0, "live")]:
            h.mu.mem_write(sl_p, bytes([0, photo_flag]))
            h.call(syms["a9clut_gate_grid405"], fp_p, r8_p)
            before, ptr, en1, en2, after = struct.unpack("<BIBBB", h.mu.mem_read(r5_p + 0x183, 8))
            assert (before, en1, en2, after) == (0xa5, 1, 1, 0xa5)
            assert h.mu.mem_read(ptr, 1215) == struct.pack("<1215b", *m1.look_v2.flatten(doc_grid["parameters"]["grid"][key]))
        # Losing the first fragment of a fresh transfer must not disturb
        # the look currently in use or publish part of the new transfer.
        state = h.send_rpc(OP_STATUS, 290)
        assert h.send_rpc(OP_BEGIN, 291, arg0=len(env_grid))[0] == 0
        missing_prefix = env_grid[1024:2048]
        assert h.send_rpc(OP_WRITE, 292, 1024, len(missing_prefix), payload=missing_prefix)[0] == ST_STATE
        assert h.send_rpc(OP_COMMIT, 293, payload=commit_tail)[0] == ST_STATE
        assert h.send_rpc(OP_STATUS, 294) == state

        wrong_grid = bytearray(env_grid)
        wrong_grid[-1] = 64  # beyond the highest signed seven-bit correction
        struct.pack_into('<I', wrong_grid, 104, zlib.crc32(wrong_grid[128:]))
        struct.pack_into('<I', wrong_grid, 108, zlib.crc32(wrong_grid[:108]))
        assert commit(bytes(wrong_grid), 100)[0] == -6
        assert h.send_rpc(OP_STATUS, 295) == state

        assert commit(env_plain, 55)[0] == -1, '55% is not a supported strength step'
        assert h.send_rpc(OP_STATUS, 100)[2:] == (grid_marker, grid_gen)
        assert commit(env_plain, 50)[0] == -8, "missing ST reference must reject partial strength"
        assert h.send_rpc(OP_STATUS, 100)[2:] == (grid_marker, grid_gen)
        status, _, plain_marker, _ = commit(env_plain, 100)
        assert status == 0 and plain_marker != grid_marker
        h.mu.mem_write(r5_p + 4, bytes([plain_marker]))
        h.call(syms["a9clut_gate_grid405"], fp_p, r8_p)
        assert bytes(h.mu.mem_read(r5_p + 0x183, 8)) == b"\xa5" + bytes(6) + b"\xa5"
        print("[PASS] Grid photo/live -> disabled/missing; partial strength rejection preserves active look")

        print("[PASS] Old grid and gamma survive OFF, 62 later publications and pool exhaustion; old look still selectable")
        print("\n=== ALL M2 CP UNICORN ARMv7/THUMB-2 TESTS PASSED 100% ===")


if __name__ == "__main__":
    main()
