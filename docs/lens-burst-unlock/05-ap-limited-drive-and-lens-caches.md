# 05 — AP limited drive and lens caches

[Back to the research index](<../lens-burst-unlock-analysis.md>)

## Status and scope

**Entirely offline research; no proved lens-driven selector or effective-FPS cache.**
`hardware_ready=false`; no builder change, firmware output, deployment, network,
SSH, camera access, or target execution is part of this audit.
The saved verdict is `FINALIZED_BOUNDED_OFFLINE_AUDIT_WITH_OPEN_RESIDUALS`.
It combines saved artifact queries, targeted Capstone disassembly, and exact
stock/custom byte comparisons. It does not re-scan the whole executable text.

The central distinction is **association versus selection**: the limited-tier
property has a mode-2 dependent-table association, but the upstream event or
predicate selecting mode 2 is not established. A saved limited LOW value is not
proof of active limiting, a lens-driven restriction, or measured exposure cadence.

## Artifact identity and proof boundary

Coordinates below are AP virtual addresses in the analyzed AArch64 application,
not CP addresses or newly observed live process addresses. The prior audit phase
supplied these complete-file identities; finalization freshly compared selected
proof bytes, not the complete files.

| Artifact role | Prior SHA-256 |
|---|---|
| Stock AP | `81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d` |
| Custom AP | `0fe68e79d305cc7b29562a728eb6fbea6d35cff40a894a9f956e48caf46d83e7` |

**843 listed proof ranges, 50,558 compared bytes including overlaps, all equal.**
The count is not 50,558 distinct bytes. `stock_equals_custom=true` and
`all_ranges_equal=true` apply to those ranges only, **not whole-binary equality**,
installed-file identity, live-image identity, or a runtime result. The saved
range-list digest is
`7d3d76d6b935e738445c5151957a71a5be2229d9972297594e3acf990df99b97`.
The direct-branch census is inherited; every listed direct site and reported
proof range was checked in finalization, without independently rediscovering
all references throughout every executable byte.

## Normal and limited tier: exact direct-reference census

| Property | Value getter / RAM | Descriptor getter / RAM | Value references | Descriptor references |
|---|---|---|---|---|
| `0x851` `setting_drive_mode_cont_shooting` | `0x28579BC` / `0x7B96CD0` | `0x28579D0` / `0x7B96CD8` | **32 BL, 0 B** | **34 BL, 0 B** |
| `0x852` `setting_drive_mode_cont_shooting_limited` | `0x28579E4` / `0x7B96CF8` | `0x28579F8` / `0x7B96D00` | **12 BL + 1 tail B = 13** | **17 BL, 0 B** |

Both values have established four-byte loads/stores and explicit four-byte
setters. Registration records are `0x504F120` and `0x504F138`, with tags
`0x85100000000` and `0x85200000000`; paired bindings are `0x2ACE1B8`
and `0x2ACE288`. The normal enum is 0 Hi+, 1 Hi, 2 Mid, 3 Low;
the limited enum is 0 Hi, 1 Mid, 2 Low. They are different enum domains.
No CP-fed origin is confirmed for either property.

### All thirteen limited value-getter sites

These are classified direct **sites**, not thirteen independently proved
containing-function extents. Only explicitly identified entries are asserted.
All listed site proof bytes match stock/custom.

| Site | Branch | Local role and boundary |
|---|---|---|
| `0x1CFCEC4` | BL | Locked scalar reader, returns the 32-bit limited tier; entry `0x1CFCEAC` is referenced by the mode-2 record |
| `0x1D41F20` | BL | Value/descriptor acquisition in setter `0x1D41EFC`; writes incoming `w0`, then notifies `0x852` |
| `0x2A0C820` | **B** | Tail alias of the value-address getter; **not a BL call** |
| `0x2A0C83C` | BL | Copies backing value into limited cache and descriptor value; configuration/cache synchronization |
| `0x2A0C868` | BL | Copies limited value cache into backing store `0x8081140` |
| `0x2ACE288` | BL | Builds value/descriptor wrapper for `0x852` during initialization |
| `0x2D556B0` | BL | Snapshot to `[x19+0x930]`, alongside normal value and descriptor |
| `0x2D5AC20` | BL | Snapshot to `[x19+0x3C]`, alongside normal value and descriptor |
| `0x2D7A96C` | BL | Snapshot to `[x19+0x1D34]`, alongside normal value and descriptor |
| `0x2DF3C90` | BL | Wrapper construction and saved-tier load from `[x20+0x930]`; restore/application path |
| `0x2E0CBAC` | BL | Conditional wrapper construction; exact high-level operation unresolved |
| `0x2E2B450` | BL | Wrapper construction and saved-tier load from `[x21+0x3C]`; restore/application path |
| `0x2E41AF0` | BL | Wrapper construction and saved-tier load from `[x21+0x3C]`; restore/application path |

Raw-RAM accessors `0x2781294`, `0x27812AC`, `0x2815894`, and `0x2824A78`
are additional investigation points, not a closed shooting-time consumer chain.
The shared windows `0x2D55690..0x2D556C4`, `0x2D5AC00..0x2D5AC34`, and
`0x2D7A94C..0x2D7A980` contain both normal and limited values in bulk snapshots.
Their co-location is **not a selection branch**. Indirect callbacks, raw RAM
readers, and generic-ID dispatch are outside this direct getter-call census.

## Dependent table: mode association, reader, and setter

The table base is `0x52D17D0`. Its keys name property `0x595`
(`setting_menu_drive_mode`), not a newly discovered lens capability.

| Key address | Key | Declared enum | Stored callback pointers |
|---|---|---|---|
| `0x52D17F0` | `(0x595, 1)` | `DRIVE_MODE_CONT_SHOOTING` | No normal callbacks asserted here |
| `0x52D18A0` | `(0x595, 2)` | `DRIVE_MODE_CONT_SHOOTING_LIMITED` | `0x52D18B0 -> 0x1CFCEAC` reader; `0x52D18B8 -> 0x1D41EFC` setter |

The limited setter receives the tier in `w0`, writes its 32-bit value, and calls
`0x254DDD4` with notification ID `0x852`. Relevant sites are `0x1D41F10`,
`0x1D41F78`, `0x1D41F8C`, and `0x1D41F90`.
**`exact_selection_predicate=null`; `runtime_shooting_consumer=null`.**
No lens, flash, dial, or feature trigger assigning `0x595=2` instead of 1 is proved.

### Concrete proximity-binding false positive

Property `0x595` is registered at `0x504AF80` (tag `0x59500000000`). Its
corroborated value getter/RAM pair is `0x285195C` / `0x7B90D18`, and descriptor
pair is `0x2851970` / `0x7B90D20`; infrastructure binding `0x2BAB5E0`
corroborates the paired object and immediate ID. The metadata size remains
unestablished; a local four-byte update does not establish every object's layout.

A proximity-only candidate at `0x22ECBF0` instead selected `0x286C144`.
That is a **false-positive `0x595` binding**, not an alternative trusted getter.
First-hit proximity matches must not override repeated paired-object evidence.

## Fourteen drive-limit properties: option filtering, not measured FPS

The aggregate properties `0x23EC` and `0x23ED` are
`drive_mode_expanded_option_limit` and `drive_mode_expanded_option_switch`.
Both declare option indices 0 single image, 1 Hi+, 2 Hi, 3 Mid, 4 Low,
5 self timer, 6 continuous self timer, 7 continuous bracket, 8 single bracket,
9 focus bracket, 10 white-balance bracket, and 11 DRO advanced bracket.
The following twelve names have prefix `setting_drive_mode_limit_` and declare
0 `DRIVE_MODE_NON_LIMITED`, 1 `DRIVE_MODE_LIMITED`.

| ID | Name or suffix | Value getter / RAM | Descriptor getter / RAM |
|---|---|---|---|
| `0x23EC` | `drive_mode_expanded_option_limit` | `0x287DAD4` / `0x7C4AB18` | `0x287DAE8` / `0x7C4AB20` |
| `0x23ED` | `drive_mode_expanded_option_switch` | `0x287DAFC` / `0x7C4AB48` | `0x287DB10` / `0x7C4AB50` |
| `0x23EE` | `1_image_shooting` | `0x287DB24` / `0x7C4AB78` | `0x287DB38` / `0x7C4AB80` |
| `0x23EF` | `cont_shooting_hi_plus` | `0x287DB4C` / `0x7C4AB98` | `0x287DB60` / `0x7C4ABA0` |
| `0x23F0` | `cont_shooting_hi` | `0x287DB74` / `0x7C4ABB8` | `0x287DB88` / `0x7C4ABC0` |
| `0x23F1` | `cont_shooting_mid` | `0x287DB9C` / `0x7C4ABD8` | `0x287DBB0` / `0x7C4ABE0` |
| `0x23F2` | `cont_shooting_lo` | `0x287DBC4` / `0x7C4ABF8` | `0x287DBD8` / `0x7C4AC00` |
| `0x23F3` | `self_timer` | `0x287DBEC` / `0x7C4AC18` | `0x287DC00` / `0x7C4AC20` |
| `0x23F4` | `cont_self_timer` | `0x287DC14` / `0x7C4AC38` | `0x287DC28` / `0x7C4AC40` |
| `0x23F5` | `cont_bracket` | `0x287DC3C` / `0x7C4AC58` | `0x287DC50` / `0x7C4AC60` |
| `0x23F6` | `bracket_single` | `0x287DC64` / `0x7C4AC78` | `0x287DC78` / `0x7C4AC80` |
| `0x23F7` | `focus_bracket` | `0x287DC8C` / `0x7C4AC98` | `0x287DCA0` / `0x7C4ACA0` |
| `0x23F8` | `white_balance_bracket` | `0x287DCB4` / `0x7C4ACB8` | `0x287DCC8` / `0x7C4ACC0` |
| `0x23F9` | `dro_adv_bracket` | `0x287DCDC` / `0x7C4ACD8` | `0x287DCF0` / `0x7C4ACE0` |

Sizes remain unestablished for this family; none is confirmed CP-fed.
At `0x1C92010`, the Hi+ setting is read; `cmp #0` / `cset eq` at
`0x1C92018` / `0x1C9201C` produces an option boolean stored at `0x1C92020`.
`0x1C92024`, `0x1C92038`, and `0x1C9204C` repeat for Hi/Mid/Low.
`0x2560DEC` and `0x2560E3C` construct the aggregate limit/switch wrappers.
These are observed boolean-filter mechanics. Names and enums support a
configurable-menu interpretation, **not proved runtime lens/CP restriction flags**.
The aggregates may be derived state; complete UI setters, persistence, and
runtime-override provenance for every member remain unresolved.

## Runtime lens candidates: local caches versus authenticated producers

The registry query contains 148 rows; ten candidates were selected for this
bounded audit. This is not a complete runtime capability inventory.
`confirmed_cp_fed_properties=[]`; `effective_measured_fps_property=null`.

| ID / name | Value getter / RAM | Descriptor getter / RAM | Established meaning |
|---|---|---|---|
| `0x1466` `lens_iris_drive_high_speed_mode_support` | `0x28673F0` / `0x7BCE3B8` | `0x2867404` / `0x7BCE3C0` | Four-byte high-speed iris status, not a user FPS cap |
| `0x1467` `lens_iris_drive_silent_mode_support` | `0x2867418` / `0x7BCE3D8` | `0x286742C` / `0x7BCE3E0` | Declared silent-mode support candidate; size and enums not established here |
| `0x22FC` `interchangeable_lens_information_status` | `0x287BC14` / `0x7C1C418` | `0x287BC28` / `0x7C1C420` | Four-byte lifecycle/error/warning status, not numeric effective FPS |

Registrations/bindings respectively are `0x5061318` / `0x2B0BDA4`,
`0x5061330` / `0x2B0BEA8`, and `0x5077128` / `0x2B70A6C`.
The `0x1466` enum is **0 NA, 1 NOT_SUPPORT, 2 SUPPORT**; do not invert it.
`0x29A25BC` copies backing cache `0x80B8808` to the getter-returned address.
At `0x31BD3E8`, writer `0x31BB4D8` takes incoming `[x19+0x8C]` and stores
four bytes at `0x31BB528` into `0x7BCE3B8`. The size is supported by
`mov x4,#4` in the writer and the 32-bit load at `0x31BD3D0`; local evidence
also includes `0x31BD3BC`. **The structure producer and CP-IPC handler/message
linkage are not authenticated.**

The consumer at `0x19D3328` tests the first value equal to 1, then the second
getter `0x2867418` equal to 1, returning a boolean. It does not establish an
FPS clamp or give an independently recovered enum for `0x1467`.
For `0x22FC`, the enum is **0 START, 1 ERROR, 2 WARNING, 3 INITIAL**.
`ldr w1` / `str w1` at `0x2922298` / `0x292229C` copies four bytes from backing
cache `0x8106860`. That backing-store origin remains unresolved, not CP-proved.

### Seven declared candidates without confirmed cache bindings

For every row below, getter, RAM address, size, and binding remain unestablished;
CP origin is not established. Names/enums justify candidates, not live truth.

| ID | Declared name | Registration | Declared enum values |
|---|---|---|---|
| `0xC8` | `lens_information` | `0x5043C48` | 0 NONE, 1 AMOUNT, 2 EMOUNT |
| `0xCF` | `lens_retracted_status` | `0x5043CF0` | 0 NA, 1 IN, 2 OUT, 3 INIT_ERROR |
| `0x11E` | `LensAFSupported` | `0x5044458` | 0 AF_C supported, 1 AF_C not supported, 2 AF not supported |
| `0x120` | `LensContrastAFSupport` | `0x5044488` | 0 supported, 1 not supported |
| `0x121` | `LensFocalPlanePhaseDetectionAFSupport` | `0x50444A0` | 0 supported, 1 not supported, 2 NA |
| `0x123` | `LensAFPossible` | `0x50444D0` | 0 impossible, 1 possible |
| `0x124` | `LensAF_ASupported` | `0x50444E8` | 0 supported, 1 not supported |

## Downstream AP path and transport boundary

The observed path is an AP property update, **not authenticated AP-to-CP send**:

1. `0x261CDE4` wraps the update with transaction tag `0x3333`.
2. `0x261CD04` receives the mode; `0x255C4CC` builds the `0x595` wrapper;
   `0x261CC08` performs the four-byte update.
3. `0x261CD94` calls normal-tier getter `0x28579BC` (`0x851`), **not `0x852`**.
   `0x2551EF4` performs mode/tier jump-table conversion.
4. `0x2560DEC` / `0x261CC80` update expanded-option state, and `0x254DDD4`
   notifies property `0x595`. Supporting sites include `0x261CD20`,
   `0x261CD40`, `0x261CDA0`, and `0x261CDD0`.

Tag sites `0x261CE1C`, `0x261CE40`, `0x261CE48`, and `0x261CE58` establish
an immediate transaction identifier. **`0x3333` is not a proved code VA or CP
opcode.** Generic framework dispatch remains unresolved; no CP endpoint or
transport operation has been authenticated.

Mode table `0x41F0704` has these ordered targets:
`0x2551FFC`, `0x2551F38`, `0x2552034`, `0x2552034`, `0x2552034`,
`0x2551F24`, `0x2552034`, `0x2552004`, `0x255200C`, `0x2552014`,
`0x255201C`, `0x2552024`, `0x255202C`.
Tier table `0x41F0714` targets, in order, are `0x2552094`, `0x2551F58`,
`0x2551F60`, `0x2551F68`. Repeated targets are retained, not deduplicated.

| Dial FPS property | Value getter / RAM | Enum values, in order starting at 0 |
|---|---|---|
| `0x596` Hi+ electric shutter | `0x2851984` / `0x7B90D48` | 120, 60, 30, 20, 15, 10, 5 shots/sec |
| `0x597` Hi electric shutter | `0x28519AC` / `0x7B90D70` | 30, 20, 15, 10, 5 shots/sec |
| `0x598` Mid electric shutter | `0x28519D4` / `0x7B90D98` | 30, 20, 15, 10, 5 shots/sec |
| `0x599` Lo electric shutter | `0x28519FC` / `0x7B90DC0` | 30, 20, 15, 10, 5 shots/sec |

These are user-setting enum labels, not measured physical rates. Metadata sizes
remain unestablished here. `cp_send_proved=false` and
`lens_dependent_fps_clamp_proved=false`; neither flag proves global absence.

## Explicit residuals and nonclaims

- The exact upstream predicate/event assigning `0x595=2` instead of 1 remains open.
- No complete shooting-time or CP consumer of `0x852` is identified. Direct
  reference classification does not close indirect callbacks, RAM reads, or dispatch.
- `0x1466`'s incoming structure field is known locally; its producer and CP-IPC
  linkage are not. No candidate is promoted to confirmed CP-fed status.
- `0x22FC`'s backing origin is unresolved; its lifecycle enum is not measured FPS.
- Aggregate option state may be derived; full UI/persistence/override provenance
  for the fourteen-member family is not closed.
- No lens-ID/third-party FPS clamp was proved in these windows. This does not
  prove absence of an AP clamp elsewhere or any CP-side clamp.
- Notifications and tag `0x3333` do not establish an authenticated CP send.
- The inherited branch census is not a fresh whole-text rescan; equality covers
  only the 843 listed ranges, with overlap included in the byte total.
- The `0x595` false-positive demonstrates why uncorroborated first-hit bindings
  must remain rejected rather than silently promoted.

No new runtime observations are made. Historical snapshots remain non-atomic,
with unverified freshness; `cp_capability_vector=null` and
`effective_burst_limit=null` remain unknown. No motor-safety, physical ACK,
AF-C throughput, 15-fps unlock, or hardware-readiness claim follows.

## Self-contained offline regression boundary

The [sanitized fixture](<../../tests/lens_ap_limited_audit_fixture.json>) and
[regression suite](<../../tests/test_lens_ap_limited_audit.py>) are repository-local
reproduction inputs, not dependencies on untracked audit JSON or private paths.
The fixture's embedded windows are a separate reproduction selection from the
finalized audit's 843 ranges / 50,558 overlapping bytes; do not conflate the totals.
They include census instruction sites, enum records/rows/strings, and registration
names. Per-slice digests validate recorded slices; they do not independently
rediscover the census or establish whole-image identity. The integration also
reverified the original 843-range comparison; neither range set is a live capture.
These checks preserve bounded evidence and explicit unknowns rather than
manufacture runtime observations. All eleven suites passed serially: **124 tests,
zero failures, errors, or skips**, including 14 new self-contained tests. The
original ten-suite checkpoint remains historical at 110 tests. The new suite also
passes with only its module and fixture copied into an isolated temporary folder.
Run individual test files with `python -B -m unittest discover -s tests -p
"test_lens_ap_limited_audit.py"`; use `-s .` for the root cadence-restoration suite.
Capstone is required: missing dependencies fail rather than skip.
