"""Replay the A9M3 4.00 ordinary EVF Gamma rebuild with Unicorn.

Usage from tests/: FactoryEvfRebuild().rebuild(live_record) returns
(GammaWork, GammaCompanion). With no record it uses the factory row 0 / col 6.
Run this file directly for the stock, ACROS, Velvia, resolver and override checks.

The harness supplies a neutral native parameter block, the rebuild decision
byte, an active bank, and the stock callback pointer. It does not emulate
the input producer, menu, dirty comparator, ready store, slot publication,
other color blocks or the ISP. The optional late override supplies the
native RAM override buffers; both the initial and final curve are observed.
"""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct

import unicorn as uc
from unicorn import arm_const as arm


ROOT = Path(__file__).resolve().parents[1]
STOCK = (
    ROOT.parent / "unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image"
    / "dev/nflasha8_unpacked/cpapp-b.bin"
)
STOCK_SHA = "5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe"
BASE, PAGE = 0x108000, 0x1000
ENTRY, STOP = 0xB6E902, 0xB6E950
TABLE, STOCK_RECORD, TEST_RECORD = 0x13B94A8, 0x109EEE4, 0x04101000
RECORD_READS = {0x482F70: (1, arm.UC_ARM_REG_R6), 0x4839BA: (2, arm.UC_ARM_REG_R4)}
CALLBACK_SLOT, CALLBACK = 0x0205E470, 0x48371C
PARAMS, ACTIVE, OVERRIDE = 0x020592B0, 0x0205BFAC, 0x01AB8504
PARAMS_SIZE = 0x70  # through the Gamma cfg; next LV parameter block starts at +0x70
STOCK_RECORDS = {(0, 6): STOCK_RECORD, (10, 6): 0x109FEA4}
SLOTS, STRIDE = (0x02059FF0, 0x0205AA84), 0xA94
READY, META, GAMMA, WORK = 0x120, 0x18, 0x1AC, 0x1B0
X, DIVISIONS, Y = 0x28, 0x22C, 0x25C  # offsets from work, not W
GAMMA_SIZE, META_SIZE, Y_SIZE, RECORD_SIZE = 0x47C, 0x28, 129 * 4, 576
WIDTHS = (32, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768)
# The neutral path skips the contrast interpolators and source override.
# Stop at the return from the callback, before the shared ready path.
CODE = (
    (ENTRY, STOP), (0xB70E86, 0xB70EC2),
    (CALLBACK, 0x483A26), (0x482C20, 0x482D9E), (0x482DFC, 0x482E22),
    (0x482E54, 0x482F1C), (0x482F44, 0x483388),
    (0x48350E, 0x483516), (0x48365C, 0x483694),
    (0xB70098, 0xB700F8), (0x6757B4, 0x6758F0),
)


def record_bytes(record):
    """Accept a 576-byte CP record or a published 572-byte record.

    Published records omit the last companion word at +0x23C; in that case
    the harness supplies zero. Pass all 576 bytes to preserve that word.
    """
    record = bytes(record)
    if len(record) == 572:
        record += bytes(4)
    if len(record) != RECORD_SIZE:
        raise ValueError("expected a 572- or 576-byte CP Gamma record")
    divisions = record[Y_SIZE:Y_SIZE + 12]
    if (not all(e <= 15 and width >> e for width, e in zip(WIDTHS, divisions))
            or sum(1 << e for e in divisions) != 128):
        raise ValueError("Gamma divisions must describe 128 valid intervals")
    return record


@dataclass(frozen=True)
class RecordRead:
    phase: int
    original_address: int
    selected_address: int


@dataclass(frozen=True)
class GammaWork:
    slot: int
    raw: bytes  # W+0x1AC, including the four-byte wrapper
    primary_record: int
    direct_y_source: int
    direct_y: tuple[int, ...]
    late_override: bool
    record_reads: tuple[RecordRead, ...]

    @property
    def address(self):
        return self.slot + WORK

    @property
    def x(self):
        return struct.unpack_from("<129I", self.raw, 4 + X)

    @property
    def divisions(self):
        return struct.unpack_from("<12I", self.raw, 4 + DIVISIONS)

    @property
    def y(self):
        return struct.unpack_from("<129I", self.raw, 4 + Y)

    @property
    def gamma_control(self):
        return struct.unpack_from("<I", self.raw, 4 + 0x46C)[0]


@dataclass(frozen=True)
class GammaCompanion:
    raw: bytes  # W+0x18, as copied by the native reuse branch

    @property
    def main_row(self):
        return struct.unpack_from("<I", self.raw, 0)[0]

    @property
    def column(self):
        return struct.unpack_from("<I", self.raw, 4)[0]

    @property
    def reference_row(self):
        return struct.unpack_from("<I", self.raw, 8)[0]


class FactoryEvfRebuild:
    def __init__(self, stock=STOCK):
        self.stock = Path(stock).read_bytes()
        if hashlib.sha256(self.stock).hexdigest() != STOCK_SHA:
            raise ValueError("expected the original A9M3 4.00 CP image")

    def rebuild(self, record=None, *, active_bank=0, late_override=None, record_resolver=None,
                observer=None, params_snapshot=None, record_replacement=None):
        """Return (GammaWork, GammaCompanion) at the pre-ready boundary.

        record_resolver(phase, work, original) receives a phase number, the
        work VA (W+0x1B0) and the original 576 record bytes. Return None to
        keep the original, or exactly 576 replacement bytes. Phase 1 selects
        the curve record; phase 2 selects the main record read again to fill
        companion fields. Both lookups use the unmodified factory table and
        row numbers. The replacement lives in a phase-local emulation page.

        params_snapshot is a PARAMS_SIZE-byte block starting at PARAMS, e.g.
        factory_evf_st_row.produced_params(self.stock, mode, state). The native
        dirty byte must be 1. This fixture admits stock lookups at row 0/6 or
        row 10/6; record_reads preserves both original addresses even when
        replacements are used. None retains the neutral row 0/6 fixture.

        Passing record (or its keyword alias record_replacement) selects that
        record in both phases; it cannot be combined with record_resolver. late_override
        contributes only Y and divisions, leaving X and companion fields alone.
        """
        if params_snapshot is not None:
            params_snapshot = bytes(params_snapshot)
            if len(params_snapshot) != PARAMS_SIZE or params_snapshot[0] != 1:
                raise ValueError("expected a 0x70-byte PARAMS snapshot with native dirty byte 1")
        if record_replacement is not None:
            if record is not None:
                raise ValueError("record and record_replacement are aliases")
            record = record_replacement
        if observer is not None and (record is not None or record_resolver is not None):
            raise ValueError("observe the stock callback without substituting an input")
        if active_bank not in (0, 1):
            raise ValueError("active_bank must be 0 or 1")
        if record is not None:
            if record_resolver is not None:
                raise ValueError("record and record_resolver are mutually exclusive")
            record = record_bytes(record)
        override = None if late_override is None else record_bytes(late_override)
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)

        def read(addr, size):
            return bytes(mu.mem_read(addr, size))

        def word(addr, value):
            mu.mem_write(addr, struct.pack("<I", value))

        executable = {page for a, b in CODE for page in range(a & -PAGE, b, PAGE)}
        admitted = STOCK_RECORDS if params_snapshot is not None else {(0, 6): STOCK_RECORD}
        table_size = max(row * 7 + col + 1 for row, col in admitted) * 4
        data = {0x109E000, TABLE & -PAGE}  # row selector tables and record pointer table
        for ptr in admitted.values():
            data.update(range(ptr & -PAGE, ptr + RECORD_SIZE, PAGE))
        for page in executable | data:
            mu.mem_map(page, PAGE)
            mu.mem_write(page, self.stock[page - BASE:page - BASE + PAGE])
        table_rows = read(TABLE, table_size)
        for (row, col), ptr in admitted.items():
            if struct.unpack_from("<I", table_rows, 4 * (row * 7 + col))[0] != ptr:
                raise AssertionError(f"unexpected factory pointer for row {row} / col {col}")
        for addr, size in (
            (0x02059000, 3 * PAGE), (0x0204F000, 3 * PAGE), (0x0205E000, PAGE),
            (0x01AB8000, PAGE), (0x01BD4000, PAGE), (0x01B76000, PAGE),
            (0x04100000, PAGE),
        ):
            mu.mem_map(addr, size, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        for page in executable | data:
            mu.mem_protect(page, PAGE, uc.UC_PROT_READ
                           | (uc.UC_PROT_EXEC if page in executable else 0))
        mu.mem_write(PARAMS, b"\1" if params_snapshot is None else params_snapshot)
        mu.mem_write(ACTIVE, bytes([active_bank]))
        word(CALLBACK_SLOT, CALLBACK | 1)
        if override is not None:
            mu.mem_write(OVERRIDE, b"\1")
            mu.mem_write(OVERRIDE + 0x20, override[:Y_SIZE])
            mu.mem_write(OVERRIDE + 0x224, struct.pack("<12H", *override[Y_SIZE:Y_SIZE + 12]))

        slot = SLOTS[active_bank ^ 1]
        work = slot + WORK
        other = SLOTS[active_bank]
        mu.mem_write(other, bytes([0x5A]) * STRIDE)
        mu.mem_write(slot + META - 4, b"META")
        mu.mem_write(slot + META + META_SIZE, b"TAIL")
        mu.mem_write(slot + GAMMA - 4, b"HEAD")
        mu.mem_write(slot + GAMMA + GAMMA_SIZE, b"LAST")
        guards = [(slot + META - 4, b"META"), (slot + META + META_SIZE, b"TAIL"),
                  (slot + GAMMA - 4, b"HEAD"), (slot + GAMMA + GAMMA_SIZE, b"LAST")]
        visits = {"direct": 0, "override": 0}
        record_reads = []
        source, direct_y = None, None

        def select(phase, reg):
            original = mu.reg_read(reg)
            row = struct.unpack("<I", read(work + 0x10, 4))[0]
            col = read(work + 0x18, 1)[0]
            if (admitted.get((row, col)) != original or phase != len(record_reads) + 1
                    or (phase == 2 and original != record_reads[0].original_address)):
                raise AssertionError(f"unexpected factory record read {phase}: {row}/{col} -> {original:#x}")
            replacement = (record_resolver(phase, work, read(original, RECORD_SIZE))
                           if record_resolver is not None else record)
            selected = original
            if replacement is not None:
                replacement = bytes(replacement)
                if len(replacement) != RECORD_SIZE:
                    raise ValueError("record_resolver must return None or exactly 576 bytes")
                selected = TEST_RECORD + (phase - 1) * PAGE
                mu.mem_map(selected, PAGE)
                mu.mem_write(selected, record_bytes(replacement))
                mu.mem_protect(selected, PAGE, uc.UC_PROT_READ)
                mu.reg_write(reg, selected)
            record_reads.append(RecordRead(phase, original, selected))

        def trace(vm, pc, size, _):
            nonlocal source, direct_y
            if not any(start <= pc and pc + size <= end for start, end in CODE):
                raise AssertionError(f"left audited EVF rebuild at {pc:#x}")
            reg = vm.reg_read
            if observer is not None:
                if pc in RECORD_READS:
                    phase,r=RECORD_READS[pc]
                    observer(1 if phase==1 else 4,work,reg(r),0)
                elif pc==0x48324a:
                    sp=reg(arm.UC_ARM_REG_SP)
                    y,x=struct.unpack('<II',read(sp+0x1c,8))
                    observer(5 if reg(arm.UC_ARM_REG_R1) else 2,work,x,y)
                elif pc==0x483372 and visits["direct"]==1:
                    observer(3,work,reg(arm.UC_ARM_REG_R5),0)
                elif pc in (0x48331a,0x4837ce,0x4837d2,0x4837d6,0x4837dc) or (
                    pc==0x48380e and not visits["override"]):
                    observer(5,work,0,0)
            if pc == CALLBACK and (
                reg(arm.UC_ARM_REG_R0), reg(arm.UC_ARM_REG_R1),
                reg(arm.UC_ARM_REG_R2), reg(arm.UC_ARM_REG_R3),
            ) != (0, PARAMS + 0x30, work, slot):
                raise AssertionError("unexpected native callback arguments")
            if pc == 0x482F60 and reg(arm.UC_ARM_REG_R3) != work:
                raise AssertionError("lookup did not receive the native work pointer")
            if pc in RECORD_READS:
                select(*RECORD_READS[pc])
            if pc == 0x48336E:
                addr = reg(arm.UC_ARM_REG_R5)
                if source is None:
                    source = addr
                elif source != addr:
                    raise AssertionError("direct Y source changed inside the copy")
                visits["direct"] += 1
            if pc == 0x48337C:
                direct_y = struct.unpack("<129I", read(work + Y, Y_SIZE))
            if pc == 0x48380E:
                visits["override"] += 1

        mu.hook_add(uc.UC_HOOK_CODE, trace)
        mu.reg_write(arm.UC_ARM_REG_SP, 0x04100F00)
        mu.emu_start(ENTRY | 1, STOP, count=20000)
        if (mu.reg_read(arm.UC_ARM_REG_PC) != STOP
                or visits != {"direct": 129, "override": 129 if override else 0}
                or len(record_reads) != 2 or source != record_reads[0].selected_address
                or direct_y is None or read(TABLE, table_size) != table_rows):
            raise AssertionError(f"did not complete the requested direct Gamma path: {visits}")
        if (read(ACTIVE, 1) != bytes([active_bank]) or read(slot + READY, 1) != b"\0"
                or read(other, STRIDE) != bytes([0x5A]) * STRIDE
                or any(read(addr, 4) != value for addr, value in guards)):
            raise AssertionError("rebuild changed publication state or wrote outside its outputs")
        return (
            GammaWork(slot, read(slot + GAMMA, GAMMA_SIZE), record_reads[0].selected_address,
                      source, direct_y, bool(visits["override"]), tuple(record_reads)),
            GammaCompanion(read(slot + META, META_SIZE)),
        )


def _expected_x(divisions):
    x, base = [0], 0
    for width, e in zip(WIDTHS, divisions):
        stride = width >> e
        x.extend(min(base + stride * i, 0xFFFF) for i in range(1, (1 << e) + 1))
        base += width
    return tuple(x)


def _check_direct(work, companion, record):
    record = record_bytes(record)
    divisions = tuple(record[Y_SIZE:Y_SIZE + 12])
    assert work.y == work.direct_y == struct.unpack_from("<129I", record)
    assert work.gamma_control == struct.unpack_from("<I", record, 0x220)[0]
    assert work.divisions == divisions and work.x == _expected_x(divisions)
    assert not work.late_override
    assert (companion.main_row, companion.column, companion.reference_row) == (0, 6, 0)
    assert companion.raw[0x10:0x20] == record[0x228:0x238]
    assert companion.raw[0x20] == record[0x238]
    assert companion.raw[0x24:0x28] == record[0x23C:0x240]


def main():
    replay = FactoryEvfRebuild()
    stock = replay.stock[STOCK_RECORD - BASE:STOCK_RECORD - BASE + RECORD_SIZE]
    stock_work, stock_companion = replay.rebuild()
    _check_direct(stock_work, stock_companion, stock)
    print("PASS: stock row 0/6; native X, divisions, Y and companion fields")

    # Real stock records known to have independent Y[128] and control
    # values. Substitute at a recorded lookup in RAM; this does not mean
    # that direct ST selects any of these rows.
    for row in (42, 43, 44):
        slot = TABLE - BASE + 28 * row + 4 * 6
        offset = struct.unpack_from("<I", replay.stock, slot)[0] - BASE
        assert 0 <= offset <= len(replay.stock) - RECORD_SIZE
        alternate = replay.stock[offset:offset + RECORD_SIZE]
        assert (struct.unpack_from("<I", alternate, 512)[0],
                struct.unpack_from("<I", alternate, 0x220)[0]) == (122759, 122808)
        for phase in (1, 2):
            out, _ = replay.rebuild(record_resolver=lambda n, _w, _r:
                                    alternate if n == phase else None)
            expected = alternate if phase == 1 else stock
            assert out.y == struct.unpack_from("<129I", expected)
            assert out.gamma_control == struct.unpack_from("<I", expected, 0x220)[0]
    print("PASS: rows 42..44 as substitute inputs: the first lookup supplies both distinct words")
    records = []
    for bank, name in enumerate(("acros", "velvia")):
        path = ROOT / "build/a7m4-public-looks" / f"filters_fuji_{name}.json"
        doc = json.loads(path.read_bytes())
        record = bytes(doc["parameters"]["live"]["gamma"]["records"][0])
        _check_direct(*replay.rebuild(record, active_bank=bank), record)
        records.append(record)
        print(f"PASS: {name} live curve consumed in the other EVF slot (active={bank})")
    acros, velvia = records
    assert acros[:Y_SIZE] != velvia[:Y_SIZE]

    # Distinguish the companion reread even if two published records happen
    # to have identical controls. This word is copied, not used as Y.
    tagged_velvia = record_bytes(velvia)[:0x23C] + b"\x19\x27\x35\x43"
    direct_acros, _ = replay.rebuild(acros)
    for primary, metadata in ((None, None), (record_bytes(acros), None),
                              (None, tagged_velvia), (record_bytes(acros), tagged_velvia)):
        calls = []

        def resolver(phase, work, original):
            calls.append((phase, work, original))
            return (primary, metadata)[phase - 1]

        work, companion = replay.rebuild(record_resolver=resolver)
        assert calls == [(1, work.address, stock), (2, work.address, stock)]
        assert work.record_reads == tuple(
            RecordRead(i, STOCK_RECORD, TEST_RECORD + (i - 1) * PAGE if result else STOCK_RECORD)
            for i, result in enumerate((primary, metadata), 1)
        )
        assert work.y == (direct_acros.y if primary else stock_work.y)
        assert companion.raw[:0x10] == stock_companion.raw[:0x10]
        if metadata is None:
            assert companion == stock_companion
        else:
            assert companion.raw[0x24:0x28] == tagged_velvia[0x23C:0x240]
    print("PASS: resolver can retain or replace either read; both see the original factory record")

    # Change two valid early subdivision exponents as well as the Y values,
    # so leaving the original divisions in place would also fail the check.
    override = bytearray(velvia)
    acros_divisions = acros[Y_SIZE:Y_SIZE + 12]
    changed_divisions = bytearray(acros_divisions)
    changed_divisions[0], changed_divisions[2] = changed_divisions[2], changed_divisions[0]
    assert changed_divisions != acros_divisions
    override[Y_SIZE:Y_SIZE + 12] = changed_divisions
    def select_acros(phase, work, original):
        return record_bytes(acros) if phase == 1 else None

    original, original_companion = replay.rebuild(record_resolver=select_acros)
    final, companion = replay.rebuild(late_override=override, record_resolver=select_acros)
    assert final.late_override and final.direct_y == original.y and final.y != final.direct_y
    assert final.primary_record == final.direct_y_source == TEST_RECORD
    assert final.y == struct.unpack_from("<129I", velvia)
    assert final.divisions == tuple(changed_divisions)
    assert final.x == original.x and companion == original_companion
    print("PASS: late native RAM override changed final Y and divisions, leaving X and metadata")


if __name__ == "__main__":
    main()
