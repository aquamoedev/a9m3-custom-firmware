# 04 — CP observation channels

[Back to the research index](<../lens-burst-unlock-analysis.md>)

## Status and scope

**Offline research only; no confirmed safe raw-capability observation channel.**
`hardware_ready=false`; the builder remains unchanged. This audit introduces no
camera access, deployment, network operation, or execution of a camera binary.
Unicorn replays bounded stock instructions against synthetic memory only.

| Verdict field | Result |
|---|---|
| `status` | `partial_closure_with_explicit_residuals` |
| Raw read-only channel | `confirmed_read_only_raw_lif_channel=false` |
| Global absence | `global_absence_proven=false` |
| AP-kernel alog transaction | `passive_read_only=false` |

No safe, no-`/dev/mem`, read-only channel carrying raw `lif+0x0A` bit 1
(declared command `0x4A` / 74) was confirmed. This is bounded negative evidence,
not proof that no such channel exists anywhere in the firmware.
**Live `ulogio` invocation is NOT recommended.**
The audit does not authorize a new live probe or promote a diagnostic profile.

## Stock identities and coordinates

| Artifact | Architecture and coordinates | SHA-256 |
|---|---|---|
| `cpapp-b.bin` | Mixed ARM32/Thumb; `VA = file_offset + 0x108000` | `5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe` |
| `nflasha15_unpacked/bin/ulogio` | AArch64 ELF64; executable VAs resolved through ELF segments | `6bd5eb7a2df0c0edbc5cd7e9500d2a23bed624181090d4e68281f63100f24f0f` |
| `nflasha15_unpacked/kmod/osal_ulogio.ko` | AArch64 relocatable ELF; `.text` section-relative offsets, NOT runtime VAs | `306196d12586e60253d9680a2844392fa5501140b9c042b3b53f885b0dd825c4` |

The regression suite pins all three complete files before interpreting bytes.
Missing or changed artifacts fail rather than skip. No untracked audit JSON is
an input to the suite. Kernel relocations are inspected, not applied to hardware.

## Direct `lif` materializations: bounded inventory

`0x1AAF528` holds the allocation pointer conventionally called `lif` here.
The saved offline inventory classified 217 direct materializations as follows.
This inventory is not a transitive whole-program reachability proof.

| Class | Count | Interpretation |
|---|---:|---|
| Metadata/state consumers | 178 | Not established raw capability exports |
| Dynamic raw-bitmap reader | 1 | `0x4509FA -> 0x450A3A` within `0x4509E8` |
| Pointer/copy entries | 5 | Listed below; no demonstrated copy of `lif+1..32` |
| Call-escape candidates | 33 | Across ten callees; local closure is not global closure |
| **Total** | **217** | Direct materializations only |

The dynamic reader computes byte `(command-1)>>3` and bit `(command-1)&7`.
For `0x4A`, it reads `lif+0x0A`, bit 1. The stock flagged mask at `0x450A70`
has bit 1 of byte 9 clear (`0x450A79 & 2 == 0`). Therefore the post-mask cache
`0x17B0B28[0x4A]` cannot distinguish declared-`0x4A` Hypothesis A from
no-declared-`0x4A` Hypothesis B under that mask.
Its three references are `0xB27202`, `0xB27220`, and `0xB2723E`.

| Pointer/copy entry | Observed operation |
|---|---|
| `0x453832` | Reads `lif+0x13A` |
| `0xAECC18` | Pointer/copy-class entry; no established raw-bitmap export |
| `0xB21D6E` | Copies `lif+0x44`, length `0xCA` |
| `0xB26CF4` | Stores allocation pointer |
| `0xB2E612` | Copies `lif+0x17B`, length `0x40` |

The ten escape callees are `0xB2740C`, `0xB2748E`, `0xAE19A4`, `0xADF20C`,
`0xAF3A6E`, `0xB2EB0C`, `0xB2A3B2 -> 0xADA368`,
`0xB2C4B8 -> 0xB2A416 -> 0xADA9CE`, `0x6750C0`, and `0x6757B4`.

## Lead 1 — pointer record, not capability bytes

The allocation returned at `0xB26CF0` is stored into both `0x1AAF528`
(at `0xB26CFC`) and its alias `0x1AAF2FC` (at `0xB26D06`).
The record rooted at `0x1BD1293` has an apparent four-byte field at `+0x18`.
Its producer explains why that field is not a copied capability bitmap.

| Coordinate | Stock operation |
|---|---|
| `0x4581EE` / `0x4581FC` | `MOVW`/`MOVT` materialize alias slot `0x1AAF2FC` |
| `0x458204` | Loads the allocation pointer from that slot |
| `0x458206..0x458228` | Validates against four entries at `0x00D8C4D0`, stride `0x20`, size at `+0x18` |
| `0x458238 -> 0x6554EC` | ARM identity leaf, exact bytes `1eff2fe1` (`bx lr`) |
| `0x458248/4A/4E/52` | Writes little-endian pointer bytes to `0x1BD12AB..0x1BD12AE` |
| Fallback | Writes zero rather than copying the pointed-to bytes |
| `0x4583E0 -> 0x458416 -> 0x45841E..42E` | Writes self-pointer at record `+0x38..+0x3B` |
| `0xB2FA4A` | `movw r0, #0x1293; movt r0, #0x1bd; bx lr` returns record base |

Thus `+0x18` serializes a pointer, NOT `lif+1..32` contents.
A pointer-bearing record alone is neither a safe read mechanism nor proof of
external exposure. Explicit residual: **212 region materializations and 128
direct calls to `0xB2FA4A` have not been transitively closed**.

## Lead 2 — copy direction and scalar-only escapes

There are exactly **11 unique saved `lif` memcpy escape sites**, not twelve.
Ten are inbound writes (`lif_as_dst`), and only one is an outbound read
(`lif_as_src`). The separately reviewed nearby table copy is not part of eleven.

| Group | Count | Source/destination and boundary |
|---|---:|---|
| Inbound metadata writes | 10 | Commands `0x4c, 8, 0x32, 0x3d, 0x3f, 0x4e, 0x5a, 7, 7, 1` |
| Outbound read at `0xB2E5E2` | 1 | `r1=lif+0x17B`, `r2=0x40`; calls ARM memcpy `0x6750C0` |
| Nearby `0xB2C458` | Excluded | 32-byte fixed table from `0xB27298`, not `lif` |

The inbound symbolic lengths `L(k)` come from `0xB27250` / `0x13B7618`.
They remain unresolved: the offset-zero command-1 write's possible overlap with
the raw bitmap is not closed. Inbound writes are not outbound observations.
The single outbound read covers `[lif+0x17B, lif+0x1BB)`, disjoint from
`lif+1..32`. This does not imply that every indirect copy was enumerated.

`0xB2C458` receives a fixed table at `0x1233F18` or `0x1233F38` from
`0xB27298` and copies 32 bytes to `sp+5`. Its superficial proximity does not
make it a raw `lif` escape. `0x6757B4` is ARM zero-fill (`memset(0)`).

| Chain | Local closure |
|---|---|
| `0xB2C4B8` | Reads only `lif+0x22/+0x23` at `0xB2C4C0/C4/DC/E0` |
| `0xB2C4D6` / `0xB2C4F4 -> 0xB2A416` | Passes scalar `2` or `1`, NOT the `lif` pointer |
| `0xB2A416 -> 0xADA9CE` | Scalar 2 reads byte `0x14BA650`; scalar 1 returns true |
| `0xB2A3B2 -> 0xADA368` | Overwrites incoming `r0` before onward use |

Synthetic replay crosses bit-9/bit-10 combinations, zero/nonzero state byte,
and poisoned raw byte `lif+0x0A`. The raw byte has zero effect in this bounded
chain. Read hooks constrain accessed lens bytes, rather than merely comparing
return values. No external export is established by these scalar paths.

## Lead 3 — alog is not passive, no-`/dev/mem` observation

### AP user space

`ulogio_cmd_memread` at `0x403114` references `/dev/mem`, opens it read-only,
and calls `mmap(PROT_READ, MAP_SHARED)`. The path supplies no CP virtual-address
translation or whitelist. Read-only mapping does not remove MMIO read hazards.
It fails the no-`/dev/mem` constraint without needing any live invocation.

`ulogio_get_cp_alog_data` at `0x402B6C` sends synchronous OSAL message
`0x808F084A` using a 24-byte request/reply for types 1 and 2. The dump caller
passes returned address and size straight into `ulogio_cmd_memread`.
The same named kernel-side helper is at `.text+0x5948`; these are distinct
coordinate spaces, not interchangeable runtime addresses.

### AP kernel callback and secondary transaction

| `.text` offset in `osal_ulogio.ko` | Static observation |
|---|---|
| `+0x5A60` | `ulogio_master_get_alog_init` |
| `+0x5A84` | Relocated call to `osal_reg_sync_msg_queue_cb` for `0x808F084A` |
| `+0x5A7C` / literal `+0x5AB8` | Loads callback relocation to `.text+0x55C8` |
| `+0x55C8` | Actual AP-kernel callback, NOT `ulogio_sync_api_handler` at `+0x8F0` |
| `+0x5638` | Allocates secondary message through `osal_valloc_msg_wait` |
| `+0x5648/+0x564C` | Constructs distinct request `0x908F084B`, not `0x808F084A` |
| `+0x5650` / `+0x5664` / `+0x5698` | Forwards type, sends synchronously, frees message |
| `+0x56B4` | `ulogio_read_backup`: key `0x00FA006E`, 8-byte destination physical address |
| `+0x56E8` | `arch_phys_to_va` on AP destination |
| `+0x5708` | `__udif_cache_ctrl(..., 2)` |
| `+0x5710` | `pcidma_transfer_async` into AP buffer |
| `+0x57A4..+0x57AC` | Writes success, destination address, and length to reply |

The two-message chain includes allocation, cache control, and PCI DMA.
Its classification is `passive_read_only=false`, even before user-space
`/dev/mem` access. Neither log retrieval nor successful return implies that CP
log state was left unchanged. Live `ulogio` invocation is NOT recommended.

## CP→AP IPC, caches, and serialization

The 17-byte `0xB2B3F2 -> 0x45242C` path is CP→lens, not CP→AP.
AP `0x32CB5EC -> 0x3329C4C` (`0x414D`) returns status plus three scalars.
There are 85 AP lens-property joins (170 candidate RAM addresses), with no
proven raw `lif+0x0A` provenance. A convenient AP cache is not proof of origin.
The complete EXIF/MakerNote serializer is not closed by this audit.

## `residual_uncertainties`

- Transitive closure of 212 record-region materializations and 128 getter calls.
- Remaining indirect call/copy paths beyond the saved direct inventory.
- Symbolic inbound `L(k)` lengths and offset-zero command-1 bitmap overlap.
- Terminal receiver of secondary synchronous message `0x908F084B`.
- Numeric CP buffer addresses and sizes for alog types 1 and 2.
- CP freeze, clear, consume, and other log-lifecycle effects.
- `cp_alog` writers for lens data, `lif+0x0A`, `FocusWait`, and `NextCapExclusion`.
- Complete EXIF/MakerNote serialization and raw capability provenance.
- Real physical command acceptance, named AF-C timing, and lens safety.

Local exclusions do not convert any item above into global unreachability.
`cp_capability_vector=null` and `effective_burst_limit=null` remain unknown.

## Offline regression boundary

The [channel regression suite](<../../tests/test_lens_cp_channels.py>) checks
pinned bytes, instruction operands, ELF symbol relocations, bounded Unicorn
replays, builder guards, and this document's privacy/safety markers.
The 217-materialization inventory and eleven-copy classification are documented
audit results, not a claim that the suite rediscovers every transitive consumer.
No fixture depends on untracked working files or camera access.

The [index](<../lens-burst-unlock-analysis.md>) records the current ten-suite
serial total. Historical counts in modules 01–03 remain historical.
The [builder](<../../build_a9m3_lens_unlock.py>) retains only its acknowledged
one-byte offline cadence experiment; no capability-mask profile is added.
