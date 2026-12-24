# 06 — CP AF-C 15 fps milestone and the B2FE16 audit

[Back to the research index](<../lens-burst-unlock-analysis.md>)

## Status and scope

**Entirely offline audit plus operator-reported hardware observations.**
`hardware_ready=false`; no builder change, firmware deployment, SSH, camera
access, fastboot, flashing, or network is part of this work. The builder
`build_a9m3_lens_unlock.py` is untouched. The saved machine verdict is
`FINALIZED_OFFLINE_CP_AUDIT_WITH_EXPLICIT_OPEN_RESIDUALS`; the new Tier C design
is a *hypothesis* to discriminate the surviving AF-C limiter, not a proven
unlock and not a motor-safety certificate.

This topic combines two distinct evidence classes and never conflates them:

1. **Operator-reported hardware observations** on a physical ILCE-9M3 (see the
   next section). These are human observations, not telemetry captured by this
   repository.
2. **Machine-verified offline CP analysis** of the stock 4.00 `cpapp-b.bin`
   and the verified Custom-LUT base `a0eb855` (`32d4395e...`), reproducible from
   the embedded fixture and regression suite.

## Operator-reported hardware milestone (ILCE-9M3 4.00)

Reported by the operator, on a physical camera with a **SAMYANG AF 35mm F2.8**
(`0xC932`) and the Custom-LUT CP base `a0eb855` (`32d4395e...`). These are
hardware observations, not measurements produced by this repository, and AF-C is
expressly measured with the reference lens rather than proved for every lens.

| Configuration | AF-S / MF Hi+ | AF-C Hi+ |
|---|---|---|
| Baseline (Stock / Custom-LUT) | **30 fps** (`~33 ms`) | **15 fps** (`~66 ms`) |
| Tier A (`0xB2FC9C`, 1 byte) | **120 fps** (`~8 ms`) ✅ | **15 fps** (`~66 ms`) |
| Tier B (`0xB2FC9C` + `0x450A3E`, 3 bytes) | **120 fps** (`~8 ms`) ✅ | **15 fps** (`~66 ms`) |

Interpretation: the single cadence byte at `0xB2FC9C` (Tier A) is sufficient to
lift the AF-S/MF Hi+ cadence from 30 fps to 120 fps on real hardware; adding the
non-fabricating command-table edit `0x450A3E` (Tier B) changes nothing further.
**AF-C Hi+ remains 15 fps in both**, which matches the offline conclusion that the
AF-C limiter is *not* the cadence classifier or the command mask — it is upstream
(requested rate / drive selector) or the per-frame FocusWait chain.

### Package identities for the reported packages

| Package | `cpapp-b.bin` SHA-256 | OSPI `bswap16` SHA-256 |
|---|---|---|
| `tier-a-custom-lut-cadence-only` | `771ca9bf7e2b9e98a55806c380f2e415423004946cd4b203be24425ee5d9406c` | `8b7ee2c11725d74622588876cac88f6438d57645f518a8e6296733b9f9d74ad7` |
| `tier-b-custom-lut-cadence-plus-mask` | `9709f789408a1854ecac4b1997b9a909cbacbd4d5138d8fae19871954a95e33b` | `9cfe0cde35f09f13ff3901e7d292004ebc87e854c11641048308ae66bb4e0a4f` |

## Machine-verified offline CP audit

Method: exhaustive 2-byte-aligned Capstone Thumb-2 decode of the whole
20,872,312-byte image, plus Unicorn execution of individual routines on the exact
stock bytes. All audited spans are byte-identical between stock and the
Custom-LUT base; the Custom-LUT diff (23,662 bytes, `0x1086d0..0x115114e`) lies
entirely outside the audited classifier / cadence / wait subsystem.

### The `0xB2FE16` classifier reader and its 13 callers

`0xB2FE16` decodes to `movw r0,#0x1328 ; movt r0,#0x1bd ; ldrb r0,[r0] ; bx lr`,
i.e. it returns the cached classifier byte at RAM `0x1BD1328`. `0x1BD1328` is
never a PC-relative literal word; it is materialised only by `MOVW #0x1328` /
`MOVT #0x1bd` in the writer `0xB2FDD4` and this reader.

The writer `0xB2FDD4` computes `flag = (id>>14)>2 && (id&0xfff)!=0xfff` (with a
debug override at `[0x14BA657]`): Sony IDs `<0xC000` yield `0`, third-party
`0xC932` yields `1`. The whole-image census finds **exactly 13 direct callers**
and **zero extras**:

| Caller | Function | Role | Only when |
|---|---|---|---|
| `0x450A2E` | `0x4509E8` | flagged command-mask select | flag==1 |
| `0x4512EA` | `0x450DA8` | extra packet filter `B301FA` | flag==1 |
| `0x4513A2` | `0x450DA8` | extra packet filter `B30308` | flag==1 |
| `0x45382E` | `0x453820` | extended-command mask | flag==1 & lif_state>=2 |
| `0x456B00` | `0x45572D` | cmd-8 response filter `B2FE6E` | flag==1 |
| `0x456D9E` | `0x45572D` | cmd-0x3D response filter `B3013E` | flag==1 |
| `0x4577F4` | `0x4577C8` | cmd-7 response filter `B2FE22` | flag==1 |
| `0x4578FA` | `0x4578D9` | cmd-9 response filter `B3017E` | flag==1 |
| `0xB1D49C` | `0xB1D459` | extra packet filter `B301E0` | flag==1 |
| `0xB1D614` | `0xB1D5E2` | extra packet filter `B301B6` | flag==1 |
| `0xB28B5C` | `0xB289F0` | 17-byte packet gating | flag==1 |
| `0xB28CE8` | `0xB289F0` | 17-byte packet gating | flag==1 |
| `0xB2FC96` | `0xB2FC7C` | cadence `ok` predicate | flag==1 |

`0xB2FDD4` itself has exactly two callers: `0x455B4A` and `0x4577F0`.

### Exact response-filter bit-maps (Unicorn basis vectors)

Each filter was executed on synthetic but byte-exact buffers; the per-byte
`out = (in & mask) | const` maps below are reproduced in the fixture.

| Filter | Va | Exact effect on the record |
|---|---|---|
| `B2FE22` cmd-7 | `0xB2FE22` | `+1&=0xF3`, `+2&=0x03` (LE16 `&0x03F3`); `+8=0`, `+9=0xA0`, `+0x0C..0x0F=0`, `+0x1A&=0x64`, `+0x1B..0x1D=0`, `+0x1E..0x22=0`; ID at `+0x0A/+0x0B` preserved |
| `B2FE6E` cmd-8 | `0xB2FE6E` | canned template; preserves `+0x0D&=0xD6` (bit7 → `lif+0x51`), `+0x0E=(in&0x7D)|0x80`, `+0x0F&=0x07`, `+0x10&=0x03`, `+0x56&=0x8C`; zero-fills 15 B at `+0xB4` |
| `B3013E` cmd-0x3D | `0xB3013E` | `+0x21&=0x01`, `+0x22&=0x0C` (LE16 `&0x0C01`), `+0x23..+0x29=0`, memset 22 B at `+0x2A`; zeroes `lif+0x15C..0x162` and `lif+0x163..0x178` (incl. `lif+0x16B`) |
| `B3017E` cmd-9 | `0xB3017E` | `+1&=0x70`, `+2&=0x02`, `+3&=0x80` (LE24 `&0x800270`); `+4..+7=0`, `+0xA=0`, `+0xB=0` |
| `B301FA` | `0xB301FA` | sub-records 3/4/5: `+2&=0xC1`, `+2&=0xE0`, zero `+1..+0x1B` of record 5 |
| `B30308` | `0xB30308` | records `0x40/0x41/0x42`: idx0x40 LE16`&=0x067F`, idx0x41 `+2=+3=0,+4&=0x10`, idx0x42 `+1..+3=0` |
| `B301E0` | `0xB301E0` | `+0x09=(in&6)|1`, `+0x24..+0x27=0` |
| `B301B6` | `0xB301B6` | `+0x09=(in&6)|1`, `+0x18..+0x20=0`, `+0x23=0` |

Every one of the eight filters is entered only inside a `cmp r0,#1 ; bne skip`
guard, so `B2FE16()==0` cleanly skips all of them.

### 17-byte capability packet (`B289F0`)

Executing stock `B289F0` with helper stubs for flag=0 vs flag=1 (and with the
`B3013E`-filtered `lif`) gives an exact 17-byte delta:

| Byte | flag=0 | flag=1 | flag=1 + filtered lif |
|---:|---:|---:|---:|
| 3 | `220 (0xDC)` | `192 (0xC0)` | `0` |
| 4 | `7` | `6` | `0` |
| 10 | `6` | `0` | `0` |

So flag==1 clears packet byte3 bits `0x1C` (bits 2/3/4), byte4 bit0 and byte10
bits `0x06`. There is no literal `0x1BD0FF8`; the packet is addressed through its
`r0` destination and flag byte `0x1BD0FF7`.

### Extended-command mask (`453820`)

`0x453820` loads `lif_state` from `B2740C`; if `<2` it returns 0. Otherwise, for
`lif_state>=2`, it reads the declared bit `lif[0x13A + (cmd>>3)] >> (cmd&7)`.
When `flag==0` it returns that declared bit; when `flag==1` it `AND`s with the
restriction mask at `0x45386C = 01 00 00 ...`, stripping every extended-command
bit except bit0 of byte0. (`B2FE16()==0` therefore keeps the *declared* bits.)

### `554D54` cadence table and `0x300AF` (66 ms is not a Hi+ floor)

Executing the original stock `0x554D54` against the archived parameter `0x300AF`
loaded at `0x1B77C2A`:

* Fallback (rate 0): Hi `33`, Mid `66`, Lo `200`, Hi+ `8` ms (both columns).
  The `0x300AF` row0 is Hi+ `8`, Hi `33`, Mid `66`, Lo `200`; **66 ms exists only
  as the Mid default** (record block offsets `+0x96/+0x98`). Rows 1–3 are zero.
* Requested-rate override: `120→8`, `60→16`, `30→33`, `15→66` ms for every
  selector; `66 ms` is exactly `1000//15`.
* Floor flags `A[0x30]` and `A[0x31]` each force a 33 ms minimum. They are
  **independent, not cumulative**: `f30=1,f31=1` still yields 33 ms, never 66.

Conclusion: `554D54` does **not** impose the observed AF-C 66 ms at Hi+; the
`+0x31` floor is the inversion of `B2FC7C` (which reads `B2FE16` at `0xB2FC96`),
and Tier A's `0xB2FC9C` byte only removes that floor. The surviving AF-C limiter
is upstream or the FocusWait chain.

### Sony-ID whitelist gates (do not feed `554D54`)

| Gate | Location | Condition | `0xC932` |
|---|---|---|---|
| `B28810` | in `0xB2E636` (caller `0x3C31B0` in `0x3C2E0C`) | exact sets `0x8050..0x805B &0xC1D`, `0x8137..0x813C`, `0x8024` | reject |
| `B2887C` | in `0xB2E636` (callers `0xB2E7B8`, `0xB2E90E`) | high byte `0x80..0xBF`, low-12 `!=0xFFF`, then `lif+0x5C/0x5D` tail | reject (stock) |
| `436F64` | `0xAEE3B4` | exact 16-bit match in 53-row table `0x14AA4AC` | table miss → zeros |
| `B2BF36` | `0x45572C` | cmd `0x4B` + `lif[0x1BC/0x1BD]` declarations | declared only |

None feeds `554D54` or a hardcoded FPS selector; they act on command support and
the 17-byte capability packet. `436F64` cannot be satisfied for `0xC932` without
adding a table row (fabrication), so it is left unpatched.

## Tier C — two zero-fabrication discriminators

Both tiers keep the builder untouched and are produced only by the offline
`tools/build_lens_burst_test_packages.py` (with the independent on-disk verifier
`tools/verify_lens_burst_test_packages.py`).

### Tier C1 — `0xB2FE16` → 0 (native-Sony path), 4 bytes

Patch `0xB2FE16`: `41f22830` → `00207047` (`movs r0,#0 ; bx lr`). Because every
one of the 13 callers branches only on `==1`, a flagged `0xC932` lens now runs the
identical path Sony's own `<0xC000` lenses already run: all eight ID-only filters
and the flagged command mask are skipped. Gate-2 real `lif` checks, the
`0x45060E` IS shift-cycle clamp, FIRMERR / unknown-protocol checks and the
embedded BUILD_ID are untouched. It subsumes Tier A + Tier B. Dirty sector: one,
`nor_00c27000.bin`.

### Tier C2 — Tier C1 + `0xB2887C` range widen, 5 bytes

Adds `0xB288B6`: `c02a` → `e02a` (`cmp r2,#0xC0` → `cmp r2,#0xE0`), so the
`B2887C` gate accepts the `0xC000..0xDFFF` high-byte range and evaluates the
lens's real `lif+0x5C..0x5F` tail instead of rejecting on `0xC9`. Dirty sectors:
two, `nor_00c20000.bin` and `nor_00c27000.bin`.

**Honest truth table (measured, not assumed).** The tail does not behave like a
simple "capability-bit AND". Reading the exact bytes: `tst.w r1,#0xC000` tests
`lif[0x5D]` bits 6/7; when those are clear the `beq` *bypasses to accept*; when
present it accepts only if `lif[0x5D]` bit 5 is clear (`lsls #0x12` → `pl`).
So over `lif[0x5D]=0..255`, C2 rejects exactly 96 values — those with bit 5 set
**and** bit 6 or 7 set (`0x60/0xA0/0xE0` families) — and accepts the other 160.
This is recorded as a residual limitation, **not** an absolute capability gate;
it is byte-identical to the native in-range Sony behaviour and fabricates no row
or bit.

### Tier C package identities

| Package | Changed bytes vs Custom-LUT | Dirty 4 KiB sectors | `cpapp-b.bin` SHA-256 |
|---|---:|---|---|
| `tier-c1-custom-lut-b2fe16-native` | 4 | `nor_00c27000.bin` | `14ddfea20f749095af3df6987cc30afc4f057351a72a3a230626258cdbbc74e4` |
| `tier-c2-custom-lut-b2fe16-plus-b2887c` | 5 | `nor_00c20000.bin`, `nor_00c27000.bin` | `7b171c6eea4292ce8a6a647f4ef04507d3efed2bdb5a384db2cec8b48c3b3af2` |

OSPI payloads: C1 `f9fb62a23de403a32ca18175c7cb1c99cd15993e22e4e275a0d6948577a09922`,
C2 `123c11629593764aa8e4c80d2da4fde3e8191db41c0f805327eb5158be14a91f`.
All four packages preserve the embedded BUILD_ID `8297acd13001a7bcc79b83b643d14a11`
at `0x10100` and are `hardware_ready=false`.

## Safety boundaries and preserved checks

Never touched: the Gate-2 `lif+1..32` declared-capability check inside `0x4509E8`,
`0x45060E` IS shift-cycle clamp, `B24818` calibration bounds, FIRMERR
(`lif+0x26`), unknown-protocol (`lif+0x22`), `0x45111A` SYNC timeout, FocusWait
arithmetic, and all AF / motor / aperture safety clamps. No capability row or bit
is fabricated; Tier C1 is native-path equivalence, Tier C2 is a range widen.

## Explicit open residuals

- The AF-C 15 fps / 66 ms is **not** imposed by `554D54`; it is upstream
  (requested rate / drive selector) or the per-frame FocusWait `33+33`, and only
  time-correlated live tracing can distinguish them.
- The exact named AF-C (CP still mode 3) → `ARG[0x04]/[0x10]/[0x28]/[0x2C]/[0x30]`
  join is unproven.
- `B2887C` tail bypass accepts `0xC932` when `lif[0x5D]` bits 6/7 are clear; it is
  not an absolute gate (documented above).
- The full bit-delta of the 17-byte packet `1BD0FF8` when `B2FE16()==1` is not
  fully enumerated; its ultimate consumer is unproven.
- Raw cmd-7/8/9/0x3D replies of the real `0xC932` lens are not captured.
- No candidate patch is proven safe or effective on hardware; **Tier C does not
  claim a 15-fps unlock**.

## Self-contained offline regression boundary

The [fixture](<../../tests/lens_cp_afc_audit_fixture.json>) and
[`tests/test_lens_cp_afc_audit.py`](<../../tests/test_lens_cp_afc_audit.py>)
validate the exact instruction slices, the 13-caller census, the `0x300AF`
invariants and the byte-derived `B2887C` truth without any `tmp/` or unpacked
binary dependency. The [extended package suite](<../../tests/test_lens_burst_test_packages.py>)
re-runs the Unicorn gate replay on the actually generated Tier C1/C2 images. All
state is synthetic; this proves instruction-level control flow, never a measured
lens ACK or physical timing.
