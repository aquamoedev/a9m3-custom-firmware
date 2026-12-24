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
| CP AF-C 15 fps audit | `554D54` has 2 callers. In that function 66 ms is the Mid default or a 15 fps request | The separate IMX810 deadline chain uses half-microsecond ticks. See topic 08 |
| Real-hardware milestone | Operator: AF-S/MF Hi+ 30→120 fps on Tier A & B; AF-C Hi+ stays 15 fps | Operator-reported, not repository telemetry |
| Tier C1/C2 packages | Zero-fabrication offline test artifacts (4 / 5 bytes) | Not hardware-tested; no 15-fps unlock claimed |
| BOF polling and Timer 3 | Direct BOF polling bypasses the timer threshold. Four simulated timer reloads can give 66.56 ms | Real path selection and exposure timing remain unknown |
| Tier D Custom-LUT | Operator reported no unlock after installation on 2026-12-13 | The 8.332 ms result depends on synthetic timing. See topic 08 for counterexamples |
| Lens regression coverage | Fourteen suites, 203/203 PASS, zero failures/errors/skips | Serial offline rerun on 2026-12-12 |

## Topic directory

| Document | Contents and original sections |
|---|---|
| [01 — CP gates and cadence](<lens-burst-unlock/01-cp-gates-and-cadence.md>) | Original status; §§1–5, 7, 14: stock identity, gate taxonomy, BK4 and archived/sensor cadence, AP mappings, reproducibility, named AF binding |
| [02 — Wait chain and Stage 2 boundaries](<lens-burst-unlock/02-wait-chain-and-stage2-boundaries.md>) | §§6, 8–13: safety, open obligations, historical dump search, numeric AF messages, timeout boundaries, command support, release waiting, activation gates |
| [03 — Historical AP probes and C932](<lens-burst-unlock/03-live-ap-probes-and-c932.md>) | Historical §§15, 16, second 15, 17: read-only acquisitions, Custom-LUT proof ranges, AP RAM cache evidence, C932 replay and latest regression table |
| [04 — CP observation channels](<lens-burst-unlock/04-cp-observation-channels.md>) | Offline direct-materialization inventory, pointer/copy closures, alog safety rejection, and explicit residual uncertainties |
| [05 — AP limited drive and lens caches](<lens-burst-unlock/05-ap-limited-drive-and-lens-caches.md>) | Exact direct-reference census, mode-2 table, fourteen option filters, lens caches, downstream AP path, and explicit nonclaims |
| [06 — CP AF-C 15 fps and B2FE16 audit](<lens-burst-unlock/06-cp-afc-15fps-and-b2fe16-audit.md>) | Operator hardware milestone; 13-caller `B2FE16` census; eight filter bit-maps; `B289F0` packet delta; `453820` mask; `554D54`/`0x300AF` execution; Sony-ID gates; Tier C1/C2 design and truth table |
| [07 — Route A AF-C 15 fps root cause](<lens-burst-unlock/07-routeA-afc-15fps-rootcause.md>) | Original offline deep audit (§§1–9) plus errata; **2026-12-07 zero-write read-only live AP BSS probe** (`camera_writes = 0`): 15-property tri-state table, full 4.9 MB BSS diff (266 B / 333 B), lens-difference list, and CP read-only visibility boundary |

## Tier D follow-up (2026-12-13)

The operator reported that Tier D did not unlock AF-C. [Topic 08](<lens-burst-unlock/08-tier-d-afc-deadline.md>) traces the two separate inputs to the deadline calculation. With the nominal request held at 8 ms, a synthetic 16.664 ms internal period makes both selectors retain the original targets. The active period on the camera is unknown. The updated Tier D suite passed 7/7. The historical 203-test full run predates this additional case.

## Tier D deadline experiment (2026-12-12)

[Topic 08](<lens-burst-unlock/08-tier-d-afc-deadline.md>) documents the two conditional timing targets, scope, image hashes and rollback requirements. The [separate builder](<../tools/build_lens_afc_tier_d.py>) requires the pinned Custom-LUT base and the experimental flag. The [replay tests](<../tests/test_lens_afc_tier_d.py>) cover both gates, queue delivery, pending focus, register preservation and both boot table modes. No hardware writes or measurements were performed.

## Post-install feedback (2026-12-12)

The operator reported **MF 120 fps and AF-C 15 fps in Hi+** on the Custom-LUT build with the Samyang AF 35mm F2.8. AF-S and installed image readback were not reported in this run. [Topic 07 §15](<lens-burst-unlock/07-routeA-afc-15fps-rootcause.md#15-2026-12-12-刷入反馈与-bof-上层判定对照>) records the BOF caller regression, the RAW busy cache and the separate state-6 extension. The operator reported 15 fps again after the suggested release-priority comparison. Section 15.2 separates the recomputed interval from the retained child cache and the module-init wait. The wait suite now passes 22/22. The current serial run covers the five additional cases and six Tier D tests.

## Timer 3 replay update (2026-12-12)

[Topic 07 §14](<lens-burst-unlock/07-routeA-afc-15fps-rootcause.md#14-2026-12-12-原厂-timer-3-多次到期重放>) joins the stock BOF initializer to a test-supplied first recheck and native queued timer callbacks. For flow 4, the initializer copies `parent+0x170C` into the wait period even as the nominal interval crosses 32 to 33 ms. The two inputs need separate measurements.

The direct BOF poll `0x4DDA4C → 0xBB7112 → 0xBB6C86` queries the same lens wait logic without arming Timer 3 or consulting the retry threshold. The calling state machine distinguishes active and inactive returns. Timing of those polls during a burst is unknown.

On the separate timer path with synthetic `P=0x10AA`, four successive reloads of 520 yield **66.56 ms** on the inferred timer clock. Both a delayed FocusWait exit and an independent precheck threshold of four can produce those reloads. All twelve archived second-region `0x30072` defaults have a zero threshold. The active first-region value, the event order during a real burst and the physical exposure interval remain unknown. See the [timer tests](<../tests/test_lens_wait_chain.py>) and [two-region lookup](<../tests/test_lens_archived_cadence.py>).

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
[14-test suite](<../tests/test_lens_ap_limited_audit.py>) need no private
transport metadata or untracked audit JSON. No camera, SSH, or network access.

## CP AF-C 15 fps milestone and B2FE16 / Tier C verdict

[Topic 06](<lens-burst-unlock/06-cp-afc-15fps-and-b2fe16-audit.md>) combines an
**operator-reported hardware milestone** with a **machine-verified offline CP
audit**. On a physical ILCE-9M3 4.00 with a SAMYANG AF 35mm F2.8 (`0xC932`, base
`a0eb855`), the operator reports AF-S/MF Hi+ **30 → 120 fps** on both Tier A
(`0xB2FC9C`) and Tier B (`+0x450A3E`), while **AF-C Hi+ stays 15 fps**. These are
human observations, not repository telemetry.

Offline, the whole 20,872,312-byte sweep shows `B2FE16` has **exactly 13 direct
callers** (zero extras), each branching only on `==1`, so forcing it to 0 routes a
flagged lens through the native-Sony path and skips all eight flag-gated ID-only
filters with zero fabrication. Exact `out=(in&mask)|const` maps, the `B289F0`
17-byte packet delta (byte3 `0x1C`, byte4 bit0, byte10 `0x06` cleared only when
flag==1) and the `453820` mask (`0x45386C = 01 00 ...`) are recorded in topic 06.
Executing `554D54` against `0x300AF` proves Hi+ 8 / Hi 33 / Mid 66 / Lo 200 ms,
that **66 ms is only the Mid default or a requested 15 fps**, and that
`+0x30`/`+0x31` are independent 33-ms floors (never 66). The Sony-ID gates reject
`0xC932` but feed command/status, not `554D54`.

Tier C1 (`0xB2FE16 41f22830→00207047`, 4 bytes, sector `nor_00c27000.bin`) is the
native-Sony path; Tier C2 adds `0xB288B6 c02a→e02a` (5 bytes, sectors
`nor_00c20000.bin` + `nor_00c27000.bin`). Its measured truth table (reject only
when `lif[0x5D]` bit 5 and bit 6/7 are set) is documented as a residual, not an
absolute gate. Both preserve BUILD_ID `8297acd1…` and are `hardware_ready=false`;
neither claims a 15-fps unlock (C1 `14ddfea2…`, C2 `7b171c6e…`).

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
- Read topic 03 for the saved C932 observations and their split from synthetic
  stock-CP model inferences; earlier checkpoint/failed-probe records stay historical.
- Read topic 04 for the offline channel audit and its explicit residuals.
- Read topic 06 for the operator hardware milestone, the B2FE16 audit, and Tier C.
- Supplementary archived-dump results and numeric AP-to-CP binding are retained
  intact in topic 02 §9; the later named AF binding is in topic 01 §14.

## AF-C / continuous differential observation

The second read-only capture succeeded in **1.719 s**; the [sanitized fixture](<../tests/lens_c932_afc_cont_snapshot.json>)
has no private transport metadata. Only focus **MF 6 → AF-C 2** and drive
**single-shot 0 → continuous 1** changed; seven raw fields are identical.
Operator-reported **Hi+** is separate: `DRIVE_MODE_CONT_SHOOTING=1` does not
distinguish Hi+ from Hi/Mid/Lo. Offline stock-AP replay maps AF-C **2 → CP still
mode 3** (MF **6 → CP 0**), not live CP observation. `snapshot_atomic=false`; cache
freshness, declared `0x4A`, CP capability vector and effective burst rate remain
unverified. No builder change or hardware promotion. See [topic 03](<lens-burst-unlock/03-live-ap-probes-and-c932.md>).

## Two gates, two distinct claims

`0xB2FDD4` classification and `0xB2FC7C` cadence selection are orthogonal to the
`0x4509E8` command mask; the one-byte cadence experiment does not bypass the mask.
The saved C932 replay uses native archive parameter `0x300AF` (not current NVRAM)
and `0x4FAA14` selects the queued sequencer mode. With the full synthetic vector
the flagged mask admits 66 commands (33 stripped, including `0x4A`/74) and the
non-flagged mask admits 99; the diagnostic invents no undeclared command. The
modeled chain runs through `0xAF70E4`, `BLSequencerState_FocusWait` and
`0xBB6B12 NextCapExclusion`; the no-`0x4A` outcome matches the low-capability Sony
fallback apart from ID, not a physical safety certificate. Exact masks, addresses,
timers and outputs are in topic 03.

## Safety and evidence boundaries

- `hardware_ready=false`; no unlock, AF-C rate, or motor-safety claim is made.
- The withdrawn V2 capability-forcing builder is not revived by this split.
- The existing experiment changes the `0xB2FC9C` instruction from `0ed1` to
  `0ee0` (changed byte `0xB2FC9D`) and remains explicitly acknowledged only.
- `mask_bypass_diagnostic` is in-memory research and emits no firmware.
- User-supplied boot evidence places CP in dedicated 64-MiB OSPI-NOR, with raw
  offset `0x00200000` in bswap16 order; Task A does not measure that hardware.
- An eMMC partition-8 modification is not evidence that patched CP executed; a CP
  payload is not a whole NOR image, and no deployment commands are introduced.
- Preserved filters, a zero return, a queued mode, or a modeled callback are not
  proof of physical ACKs, safe synchronization, or measured exposure cadence.
- Historical cache reads were non-atomic; cache freshness remains unverified.
- `cp_capability_vector=null` and `effective_burst_limit=null` remain unknown.
- No camera writes, network operations, private-key reads, or live retries are
  part of Session 2. Protected backup/experimental paths stay untouched.

## Third saved capture: AF-C + H (Hi)

The [sanitized Hi fixture](<../tests/lens_c932_afc_hi_snapshot.json>) records a
historical **2.141 s** capture: **15 caches / 121 bytes / 162 proof ranges**. All
nine original caches equal capture #2; only AF-C and continuous drive differ from
capture #1. Six new AP settings record **HI=1, limited LOW=2**, and dial
**Hi+ 0/120, Hi 0/30, Mid 2/15, Lo 4/5 fps** (enum labels only). These are not
measured sensor cadence, lens FPS-cap proof, or CP capability evidence. See
[topic 03](<lens-burst-unlock/03-live-ap-probes-and-c932.md>) for exact identities
and the non-atomic/freshness limits.

## Fourth saved capture: AF-C + Hi+ (15 caches)

The [sanitized fourth fixture](<../tests/lens_c932_afc_hiplus_15cache_snapshot.json>)
records **2.234 s**, **15 caches / 121 bytes / 162 proof ranges**. Against capture
#3 **exactly 1 of 15** changed: continuous tier **HI=1 → HI_PLUS=0**. All other 14
match bit-for-bit (limited **LOW=2**, dial **120/30/15/5** labels, nine original
caches). This is a live AP setting differential, not sensor cadence or a
lens-dependent cap; unchanged LOW proves neither active nor lens-driven limiting.
Freshness and atomicity remain unverified; see [topic 03](<lens-burst-unlock/03-live-ap-probes-and-c932.md>).

## Serial regression verification

Run from the repository root with the existing adjacent Python environment.
No dependencies are installed and no optional-asset skips are accepted.
The detailed historical verification records remain in topics 01 and 03.

| Suite | Passing tests |
|---|---:|
| [Core unlock](<../tests/test_a9m3_lens_unlock.py>) | 16 |
| [Historical cadence restoration](<../test_burst_cadence_candidate.py>) | 1 |
| [AP limited drive and lens caches](<../tests/test_lens_ap_limited_audit.py>) | 14 |
| [Archived cadence](<../tests/test_lens_archived_cadence.py>) | 4 |
| [Burst test packages (A/B/C1/C2)](<../tests/test_lens_burst_test_packages.py>) | 48 |
| [CP AF-C 15 fps and B2FE16 audit](<../tests/test_lens_cp_afc_audit.py>) | 15 |
| [CP observation channels](<../tests/test_lens_cp_channels.py>) | 12 |
| [Live capture](<../tests/test_lens_live_capture.py>) | 12 |
| [RAM/protocol](<../tests/test_lens_ram_readonly.py>) | 26 |
| [Real C932 ID](<../tests/test_lens_real_id_c932.py>) | 18 |
| [Sensor cadence](<../tests/test_lens_sensor_cadence.py>) | 3 |
| [Stage 2 boundaries](<../tests/test_lens_stage2_boundaries.py>) | 6 |
| [Wait chain](<../tests/test_lens_wait_chain.py>) | 22 |
| [Tier D deadline](<../tests/test_lens_afc_tier_d.py>) | 6 |
| **Total: fourteen suites** | **203** |

The latest 2026-12-12 serial run passed **203/203** with zero failures, errors or skips.
The preceding 192/192 checkpoint included these earlier additions.
Five additional tests cover the two BK4 roots, the BOF interval boundary, direct
polling, the timer precheck and queued expiry ordering. Earlier runs passed
110/110, 124/124 and 187/187. Coverage remains limited to the listed suites.
Topic 01's historical custom-sound opt-in limitation still applies.

## Preservation and scope

Each original top-level section appears exactly once in the topic documents.
Historical section bodies retain their relative Markdown link relocation.
The original introductory title/preamble is retained with the first topic.
Breadcrumbs point back to this index; every relative file link is checked on disk.

The [builder](<../build_a9m3_lens_unlock.py>) remains unchanged (`hardware_ready=false`).
The fourth capture and exact-differential regressions are historical work.
The current offline addition extends the CP test-package builder to Tier C1/C2,
adds the independent on-disk verifier, a self-contained CP AF-C/B2FE16 fixture and
suite, and topic 06. Protected backup/experimental paths and untracked working
material stay untouched; no `output/`, `tmp/`, or `ssh-channel/` file is staged.

## Remaining research

Further offline research must close the explicit residuals in topics 04, 05 and 06
without confusing table association with selection, or observation channels with
modification mechanisms. Real CP capability-vector evidence remains absent.
Actual named AF-C operation, the AF-C 66 ms source, lens command responses,
exposure timestamps, and physical safety remain separate obligations; see topics
02 and 06 and the C932 caveats. A future authorization is required for any live
observation. This index grants none and does not promote a diagnostic into a
deployment profile.
