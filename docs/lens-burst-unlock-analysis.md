# ILCE-9M3 4.00 third-party lens burst research

## Executive status

**Offline research only: not a proven 15-fps unlock and not hardware-ready.**
`hardware_ready=false`. The builder remains unchanged in Session 2.
Its default remains stock; the acknowledged one-byte cadence experiment is not
proof of higher physical AF-C frame rate or of safe lens operation.

This index separates measured historical observations from offline model results.
All original prose, tables, addresses, hashes, caveats, and checkpoint history
are retained in the topic documents. Original section numbering is preserved,
including the two historical section-15 headings; it is not a new chronology.

Session 2 performs no SSH, camera access, acquisition, or deployment.
Historical live probes were explicitly authorized and strictly read-only.
Their records do not authorize any future probe, instrumentation, or write.

## Proven facts at a glance

| Topic | Evidence-backed result | Boundary |
|---|---|---|
| CP cadence gate `0xB2FC7C` | ID-dependent nominal 33-ms floor; separate from command support | Removing it does not remove a 66-ms table floor |
| CP command mask `0x4509E8` | Orthogonal ID-filtered command-support gate | Declared capability and physical command acceptance remain distinct |
| Real mounted-lens snapshot | `0xC932` / `SAMYANG AF 35mm F2.8` | Saved AP caches; freshness and atomicity are not verified |
| C932 stock replay | Hi+ 33 ms / queued mode 1 | Synthetic CP state, not measured burst timing |
| C932 cadence-only replay | Hi+ 8 ms / queued mode 2; stock command inventory retained | Queued mode is not physical frame rate |
| Command-mask diagnostic | 66 to 99 admitted commands under a full synthetic declaration vector | In-memory diagnostic only; not a builder profile |
| AP identity proof | 91 offline ranges; 70 loaded executable scoped ranges | Neither whole-live-image nor installed-file identity is verified |
| AP limited-drive audit | Mode-2 table association; all 13 limited getter sites classified | No causal selector, confirmed CP-fed cache, or effective-FPS property proved |
| Lens regression coverage | Projected eleven suites / 124 tests (14 new planned); historical ten-suite 110 PASS | Projection is not a new execution result; bounded offline scope |

## Topic directory

| Document | Contents and original sections |
|---|---|
| [01 — CP gates and cadence](<lens-burst-unlock/01-cp-gates-and-cadence.md>) | Original status; §§1–5, 7, 14: stock identity, gate taxonomy, BK4 and archived/sensor cadence, AP mappings, reproducibility, named AF binding |
| [02 — Wait chain and Stage 2 boundaries](<lens-burst-unlock/02-wait-chain-and-stage2-boundaries.md>) | §§6, 8–13: safety, open obligations, historical dump search, numeric AF messages, timeout boundaries, command support, release waiting, activation gates |
| [03 — Historical AP probes and C932](<lens-burst-unlock/03-live-ap-probes-and-c932.md>) | Historical §§15, 16, second 15, 17: read-only acquisitions, Custom-LUT proof ranges, AP RAM cache evidence, C932 replay and latest regression table |
| [04 — CP observation channels](<lens-burst-unlock/04-cp-observation-channels.md>) | Offline direct-materialization inventory, pointer/copy closures, alog safety rejection, and explicit residual uncertainties |
| [05 — AP limited drive and lens caches](<lens-burst-unlock/05-ap-limited-drive-and-lens-caches.md>) | Exact direct-reference census, mode-2 table, fourteen option filters, lens caches, downstream AP path, and explicit nonclaims |

## Offline AP limited-drive verdict

[Topic 05](<lens-burst-unlock/05-ap-limited-drive-and-lens-caches.md>) records the finalized
bounded audit: `0x851` has 32 value / 34 descriptor BL references; `0x852` has
12 value BL + one tail B / 17 descriptor BL references, with all 13 value sites
classified. `(0x595,2)` stores limited reader/setter pointers; the causal selector
and shooting-time consumer remain unresolved. Fourteen drive-limit properties
support option filtering, not measured FPS. Lens caches `0x1466`, `0x1467`, and
`0x22FC` do not establish CP producers or effective burst rate. The AP update reads
normal `0x851`; tag `0x3333` is not a proved CP opcode. All 843 proof ranges match
stock/custom: 50,558 compared bytes **including overlaps**, not whole-image equality.
The [self-contained fixture](<../tests/lens_ap_limited_audit_fixture.json>) and
[planned 14-test suite](<../tests/test_lens_ap_limited_audit.py>) need no private
transport metadata or untracked audit JSON. No camera, SSH, or network access.

## Offline CP observation-channel verdict

Task C codifies the offline audit without camera access or live invocation.
`status=partial_closure_with_explicit_residuals`:
`confirmed_read_only_raw_lif_channel=false`; `global_absence_proven=false`.
No safe no-`/dev/mem` read-only channel carrying raw `lif+0x0A` bit 1 was
confirmed. Local exclusions do not prove global absence or unreachability.

The pointer record stores an address, not the raw capability bitmap. Of eleven
saved `lif` memcpy escapes, ten are inbound writes; the single outbound copy
reads `lif+0x17B` for `0x40` bytes. A nearby fixed-table copy is excluded.
The scalar-only chain does not read `lif+0x0A` in bounded poisoned-byte replay.

Live `ulogio` invocation is **NOT recommended**: its AP dump uses `/dev/mem`,
and the kernel callback sends a distinct secondary request `0x908F084B`, reads
a Backup destination, performs cache control, and initiates PCI DMA.
`passive_read_only=false`. Terminal CP receiver, buffer/lifecycle semantics,
log writers, record consumers, and complete serializers remain residuals.
See topic 04 for exact hashes, coordinates, closure limits, and regression scope.

## Reading guide

- Start with topic 01 for exact stock identities, address conventions, and the
  corrected distinction between a cadence predicate and capability filtering.
- Read topic 02 before interpreting any command-mask bypass as safe: native
  timeout and low-capability Sony controls constrain that conclusion.
- Read topic 03 for the latest saved C932 observations and their explicit split
  from synthetic stock-CP model inferences.
- Earlier checkpoint counts, failed probes, and unknown-lens statements remain
  historical evidence. Topic 03 retains the first acquisition and nine-suite total,
  then adds the AF-C/continuous differential observation without erasing history.
- Read topic 04 for the offline channel audit and its explicit residuals.
- Supplementary archived-dump results and numeric AP-to-CP binding are retained
  intact in topic 02 §9; the later named AF binding is in topic 01 §14.

## AF-C / continuous differential observation

Session 2 is entirely offline; the second read-only capture had already succeeded
in **1.719 s**. [Topic 03](<lens-burst-unlock/03-live-ap-probes-and-c932.md>) records
its digest and exact nine fields; the [sanitized fixture](<../tests/lens_c932_afc_cont_snapshot.json>)
contains no private transport metadata. Only focus **MF 6 -> AF-C 2** and drive
**single-shot 0 -> continuous 1** changed; seven raw fields are identical.
Operator-reported **Hi+** is separate: `DRIVE_MODE_CONT_SHOOTING=1` does not
independently distinguish Hi+ from Hi/Mid/Lo. Offline stock-AP replay maps the
observed AF-C **2 -> CP still mode 3**, versus MF **6 -> CP 0**; this is not live
CP observation. `snapshot_atomic=false` and `cache_freshness_verified=false`;
unchanged-cache freshness, declared `0x4A`, CP capability vector and effective
physical burst rate remain unverified. No builder change or hardware promotion.

## Two gates, two distinct claims

`0xB2FDD4` classification and `0xB2FC7C` cadence selection are orthogonal to the
`0x4509E8` command mask. The one-byte cadence experiment does not bypass the mask.
The saved C932 replay uses native archive parameter `0x300AF`, not current
camera NVRAM, and `0x4FAA14` selects the queued sequencer mode.

With the full synthetic declaration vector, the flagged mask admits 66 commands;
the non-flagged mask admits 99. The 33 stripped commands include `0x4A` / 74.
The diagnostic does not invent an undeclared command, and its behavior cannot
establish what the real lens declares or physically acknowledges.

The modeled chain runs through `0xAF70E4`, `BLSequencerState_FocusWait`, and
`0xBB6B12 NextCapExclusion`. A declared-`0x4A` hypothesis and a no-`0x4A`
hypothesis have different modeled wait outcomes. The latter matches the
low-capability Sony fallback control apart from lens ID, not a physical safety
certificate. Exact masks, downstream addresses, timers, and outputs are in 03.

## Safety and evidence boundaries

- `hardware_ready=false`; no unlock, AF-C rate, or motor-safety claim is made.
- The withdrawn V2 capability-forcing builder is not revived by this split.
- The existing experiment changes the `0xB2FC9C` instruction from `0ed1` to
  `0ee0` (changed byte `0xB2FC9D`) and remains explicitly acknowledged only.
- `mask_bypass_diagnostic` is in-memory research and emits no firmware.
- User-supplied boot evidence places CP in dedicated 64-MiB OSPI-NOR, with raw
  offset `0x00200000` in bswap16 order; Task A does not measure that hardware.
- An eMMC partition-8 modification is not evidence that patched CP executed.
- A CP payload is not a whole NOR image; no deployment commands are introduced.
- Preserved filters, a zero return, a queued mode, or a modeled callback are not
  proof of physical ACKs, safe synchronization, or measured exposure cadence.
- Historical cache reads were non-atomic; cache freshness remains unverified.
- `cp_capability_vector=null` and `effective_burst_limit=null` remain unknown.
- No camera writes, network operations, private-key reads, or live retries are
  part of Session 2. Protected backup/experimental paths stay untouched.

## Third saved capture: AF-C + H (Hi)

The [sanitized Hi fixture](<../tests/lens_c932_afc_hi_snapshot.json>) records a
historical **2.141 s** read-only capture: **15 caches / 121 bytes / 162 proof ranges**.
All nine original caches equal capture #2; only AF-C and continuous drive differ
from capture #1. Six new AP settings record **HI=1, limited LOW=2**, and dial
**Hi+ 0/120 fps, Hi 0/30 fps, Mid 2/15 fps, Lo 4/5 fps** (enum labels only).
Captures #1 and #2 omitted those six caches; capture #3 alone gave no tier differential.
These are not measured sensor cadence, lens FPS-cap proof, or CP capabilities.
See [topic 03](<lens-burst-unlock/03-live-ap-probes-and-c932.md>) for exact identities,
scoped verification and non-atomic/freshness limits. This session is entirely offline.

## Fourth saved capture: AF-C + Hi+ (15 caches)

The [sanitized fourth fixture](<../tests/lens_c932_afc_hiplus_15cache_snapshot.json>) records
**2.234 s**, **15 caches / 121 bytes / 162 proof ranges**. Against capture #3,
**exactly 1 of 15** changed: continuous tier **HI=1 -> HI_PLUS=0**
(`01000000 -> 00000000`). All other 14 match bit-for-bit: limited **LOW=2**,
dial **120/30/15/5** labels, and all nine original caches (also equal capture #2).
This is a live AP setting differential, not sensor cadence, a lens-dependent cap,
or CP capability evidence. Unchanged LOW proves neither active nor lens-driven
limiting. Freshness and atomicity remain unverified; see topic 03 for the digest.

## Serial regression verification

Run from the repository root with the existing adjacent Python environment.
No dependencies are installed and no optional-asset skips are accepted.
The detailed historical verification records remain in topics 01 and 03.

| Suite | Historical passing / planned new tests |
|---|---:|
| [Core unlock](<../tests/test_a9m3_lens_unlock.py>) | 16 |
| [Historical cadence restoration](<../test_burst_cadence_candidate.py>) | 1 |
| [Archived cadence](<../tests/test_lens_archived_cadence.py>) | 3 |
| [CP observation channels](<../tests/test_lens_cp_channels.py>) | 12 |
| [Live capture](<../tests/test_lens_live_capture.py>) | 12 |
| [RAM/protocol](<../tests/test_lens_ram_readonly.py>) | 26 |
| [Real C932 ID](<../tests/test_lens_real_id_c932.py>) | 18 |
| [Sensor cadence](<../tests/test_lens_sensor_cadence.py>) | 3 |
| [Stage 2 boundaries](<../tests/test_lens_stage2_boundaries.py>) | 6 |
| [Wait chain](<../tests/test_lens_wait_chain.py>) | 13 |
| [AP limited drive and lens caches](<../tests/test_lens_ap_limited_audit.py>) | 14 planned |
| **Projected total: eleven suites** | **124** |

Historical checkpoint: ten suites passed serially, **110/110 PASS, zero failures,
zero errors, zero skips**. The new fourteen-test suite projects **11 suites / 124
tests**, pending integrated execution; this is not a new PASS claim. Earlier
counts remain historical, not contradictions. Neither total claims all repository
functions pass or replaces topic 01's historical custom-sound opt-in limitation.

## Preservation and scope

Each original top-level section appears exactly once in the topic documents.
Historical section bodies retain their relative Markdown link relocation.
The original introductory title/preamble is retained with the first topic.
Breadcrumbs point back to this index; every relative file link is checked on disk.

The [builder](<../build_a9m3_lens_unlock.py>) remains unchanged (`hardware_ready=false`).
The fourth capture and exact-differential regressions are historical work.
The current offline addition documents the bounded AP audit and its self-contained
fixture/tests; no staging or commit is performed. Historical checkpoints remain.
Protected backup/experimental paths and untracked working material stay untouched.

## Remaining research

Further offline research must close the explicit residuals in topics 04 and 05
without confusing table association with selection, or observation channels with
modification mechanisms. Real CP capability-vector evidence remains absent.
Actual named AF-C operation, lens command responses, exposure timestamps, and
physical safety remain separate obligations; see topic 02 and the C932 caveats.
A future authorization is required for any live observation. This index grants
none and does not promote a diagnostic into a deployment profile.
