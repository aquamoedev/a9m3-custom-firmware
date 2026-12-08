# Milestone 2: unified native-ST color consumers

## Installed changes

- Retain the SOLID twelve-byte MMU fix from 54c2fb1. Partition the reserved range as RW `10A000..112000` (32 KiB, eight XN pages), RX `112000..128000` (88 KiB, 22 executable pages). RX physical base is `112000` for DRAM or `D020A000` for XIP. SLACK remains `108F20`, 152/224 bytes.
- AP ordinary still-send projection writes the existing activation serial into the empty three-byte padding of the embedded 402F record only after the native-ST/synchronized source checks. CP accepts the exact batch callsite LR `95A295` without reading a nonexistent subrecord OSAL prefix; direct message LR `38E3B9` retains source/size checks. Both require the current activation serial and raw ST.
- CC1 `7AB8B4` and Block13 `7AB662`: native ST output first, recover the actual weak endpoint, blend toward the selected live/photo authored endpoint, recheck ticket, then replace. Existing private marker compatibility and the auxiliary `7ABC0C` fallback remain. No new standalone EVF wrapper hooks are installed.
- Grid: only `245CCA..245CCE` changes in the original `245B78..246C40` producer/packer. The bridge preserves original registers except selected grid/flags, repeats `cmp r2,0` before the displaced store, and maintains native IT-block semantics. Four static last-pointer slots invalidate the native packed-grid cache; original packing and hardware enable decisions execute.
- Photo Gamma extends existing `482F70`/`4839B6` bridges for cm=1. Four static 576-byte buffers bind a primary and companion record to the same work pointer. Gate checks include cfg word `+18 == 0`, byte `+6 == 1`, native ST, no PP/Log, and native rows0/10/columns0..6. Null row10 columns use native row0/6 fallback. Existing EVF Gamma at `B6E938` is unchanged.
- Default builder now includes unified_color.c. Native consumers allocate no heap. Published bank data remains retained by the existing cache policy. Final linked CP has zero undefined symbols.

## Verification

The tested candidate uses 24184/32768 RW bytes and 24852/90112 RX bytes. Six specified core tests pass, as do packaged EVF preview `--require-authored` and its `--ten-step` variant.

`test_unified_evf_photo_lut.py` loads exact built AP and CP instruction sections, verifies them against component hashes, and uses no research ELF. One CP VM accepts actual AP import/preview RPCs and the AP still-send tag; the original `95A290` call and inner dispatcher apply the embedded record. Missing or wrong tags clear eligibility. The sequence includes Off, ACROS/Velvia at10/50/100, FL3 while a recipe remains activated, Off, a separately identified no-grid control, and Off.

Checks in that shared VM:

- 22 CC1 outputs, live/photo, compared against independently recovered raw/delta and signed strength rounding.
- 704 matrix outputs, all16 groups, native full family0 and compact family35, live/photo; compared against independent 27-halfword expansions.
- 22 grid paths through original producer, change detector, live state machine/photo path and packer. Every packed word is checked against an independent permutation/sign/strength calculation. An explicit native frame-completion input drives the live handshake; native grid backing uses a neutral calibration fixture, not a physical RAM measurement.
- 11 ordinary EVF Gamma publications and mode2 copies against independent authored/stock-grid blending.
- 700 photo Gamma callbacks: rows0/10, all seven columns, direct plus nonzero Contrast=2, PP/HLG/Log/disabled vetoes. 154 nonneutral Contrast outputs differ from their direct curves. Reference blends are independently computed, then transformed in a separate unpatched native VM; no hook-generated record/output supplies the oracle.
- Heap pointer is unchanged across consumer calls; native bank publication allocations are outside this hot-path claim.

### Important correction: OFF is native fallback, not universally enable=0

The verified grid jump table for descriptor mode0 selects native calibration pointer `1B7E877` on the ordinary live path. Therefore OFF/no-grid does not universally imply `desc+18 == 0`. In the fixture Photo disables; ordinary live ST replaces previous custom SRAM with the native neutral grid and remains enabled. FL3 disables in the selected fixture. Tests retain those native decisions rather than forcing an artificial disable to satisfy the original assumption. This does not claim that neutral fixture values equal every camera's calibrated grid.

## Scope and remaining acceptance

This is a unified consumer implementation and offline experimental image, not observed physical camera operation. Native contexts, calibration placement, frame-completion input, OSAL and system locks are fixtures. The AP mode entry and sender bridge execute, but the unrelated full mode procedure/transport and image encoder pipeline do not. Tests prove selected consumers and buffers, not cold boot, actual ISP latch, compressed JPEG pixels, complete task concurrency, display refresh scheduling or gallery behavior. Four photo Gamma slots are finite; unavailable slots silently retain the original record. Abnormal/interleaved invocation lifetimes beyond the tested synchronous callbacks remain unverified.

No camera connection, physical NOR access or flashing is performed. New AP and CP must be installed as a matched identity under an independently confirmed hardware procedure. Partition8 is staging, never evidence of physical NOR installation. Keep 54c2fb1 as the minimal startup rollback baseline.
