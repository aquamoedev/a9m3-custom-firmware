# ILCE-9M3 4.00 third-party lens burst research

## Status and hard boundary

**Offline research checkpoint, not a proven 15-fps unlock and NOT hardware-ready.**
The old V2 capability-forcing builder is withdrawn. A separately acknowledged,
one-byte **ID-dependent 33-ms-floor experiment** is available for offline replay.
It does not remove a 66-ms table floor. No claim is made that it increases actual
third-party AF-C capture rate, that all gates have been found, or that a lens can
safely follow the resulting cadence.

Work is serial on `exp/lens-unlock`. The initial offline research was based on
`6789f80`; the AP RAM follow-up below starts from `20741d0`. The initial offline
phase used no camera, SSH, network service, private key or parallel agent.
Later explicitly authorized read-only acquisitions and their limitations are
recorded separately below; the latest one-shot SSH attempt timed out with no
captured bytes. No flashing or camera writes were performed. Protected
backup/experimental directories are neither edited nor committed. Historical
source on `research/photo-look-apply` was inspected using `git show`, without
checking out or modifying that branch.

### Boot destination correction

User-supplied hardware evidence says Cetus executes CP from its dedicated 64-MiB
OSPI-NOR, with CP raw offset `0x00200000` in **bswap16** order. This offline session
does not independently measure the camera. An eMMC partition-8 CP modification
is not evidence that patched CP instructions executed. The legacy build from a
live partition-8 image was therefore the wrong basis for an execution claim.

The builder emits a logical CP file and a swapped **CP payload only**, not a
whole NOR dump or an eMMC partition. All other NOR bytes must remain outside its
scope. Dirty sectors are relative to official stock, not current physical NOR.
No deployment commands are provided or run. The new experiment is in existing
Thumb code and adds no section, trampoline, MMU mapping, or boot modification.
The historical SOLID MMU note remains relevant only to future out-of-line code.

## 1. Exact stock evidence and analysis corrections

| Artifact | Size | SHA-256 |
|---|---:|---|
| [Official CP](<../../unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin>) | 20,872,312 | `5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe` |
| [Official AP](<../../unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so>) | 97,216,960 | `81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d` |

CP VA = file offset + `0x108000`. AP addresses below are ELF virtual addresses,
not the older report's Ghidra `+0x100000` display coordinates. AP's first PT_LOAD
has file offset equal to VA; its second has a `0x10000` difference.

The [CP IDA database](<../output/cpapp_ida.elf.i64>) mapped CP bytes were compared
against the **entire** official CP and matched exactly. However its original
analysis was not reliable:

* Default `metaarm` configuration decoded `41f22831` at `0xB2FDD4` as a two-byte
  pseudo `MOV LR`, not the actual four-byte Thumb-2 `MOVW R1,#0x1328`.
* `ARM_DEFAULT_ARCHITECTURE = "ARMv7-A"` repaired that decoder behavior.
* Stale interior T=0 ranges and bogus function chunks required bounded analysis
  repair. Some functions still have incomplete decompiler boundaries; a
  `JUMPOUT` is not proof of dead code or a true source-level function boundary.
* The generated ELF maps initialized mutable variables inside an RX `.text`
  segment. Hex-Rays folded `0xB2FC7C` to `return 0` until the analysis segment was
  marked writable. This is **analysis metadata**, not an executable-byte patch.
* Capstone 5.0.7 decoding and Unicorn 2.1.4 actual instruction execution were
  used to cross-check relevant paths. An arbitrary linear decode from the middle
  of a Thumb instruction is not accepted as a patch-site proof.

Observed disassembly/decompilation is retained locally in
[CP observations](<../output/a9m3-lens-unlock-research/cp-ida-observations.json>) and
[AP observations](<../output/a9m3-lens-unlock-research/ap-ida-observations.json>).
These local artifacts are not committed firmware. Small reproducible source
assertions and the address/byte ledger are committed instead.

## 2. Audit of the previous claims

All **24** original V2 expected sequences match official stock. Exact sites and
replacements are listed in the [legacy site ledger](<lens-burst-legacy-sites.md>).
This proves byte identity, **not** that their conditions are artificial vendor
restrictions.

| Legacy sites (ledger numbers) | Actual scope | Decision |
|---|---|---|
| 1–2, `B2FDE0`, `B2FE16` | Suppress cached ID classification globally; affect information filtering, command masking, and packet consumers | Withdraw as an unrestricted unlock; too broad |
| 3, `B288BA` | Remove upper ID bound in a compatibility/capability predicate, retaining other ID/field checks | Mechanism verified; consumer meaning is not proven to be a 15-fps clamp |
| 4, `B28820` | Skip command `0x3D` support, declared bits, and older-ID fallback | Reject capability fabrication |
| 5, `B2E8F4` | Force capability-conversion output `+0x1D=2` despite `lif+0x15C` bit 5 | Reject capability fabrication |
| 6–8, `B28A7E/B28B1C/B28B3E` | Bypass `lif+0x161` bit 5 and `B2EF0A` (`lif+0x52 & 0x60 == 0x60`) while constructing packet fields | Not a proven vendor-only frame-rate check |
| 9–12 | Force output byte 3 bits 2/3/4 and byte 4 bit 0 from declared extension fields | Reject capability fabrication |
| 13–17 | Force output byte 3 bits 5/6, byte 9 bit 7, byte A bits 1/2 | Reject capability fabrication |
| 18, `B28982` | Turn `lif+0x15D` bit 7 into constant 1, for Sony IDs too | Negative replay proves changed Sony-like low-capability behavior |
| 19, `B2F0BA` | Skip extension sign-bit/fallback predicate for lens categories 4/5 | **Category is not focus mode**; old `when_afc` name is unsupported |
| 20, `B2F0E8` | Replace `lif+0x161` bits 3–4 with tier 3 | Reject invented tier |
| 21, `45060E` | Remove requested-versus-declared **IS shift cycle** limit | Not AF drive frequency; preserve |
| 22, `B2892E` | Force `lif+0x16B` bit 6 result to 1 | Reject capability fabrication |
| 23–24, `B2E13C/B2E1DC` | Bypass `lif+0x51` bit 4 when setting/clearing cached `0x1BD128B` | Preserve until semantic/handshake proof exists |

The V2 test's `focus_mode=4` writes `0x1AAF31C`, which is returned by
`0xB2748E` as **lens category**. It did not establish AF-C versus AF-S/MF coverage.
Its labels `Sony_GM`, `Sigma_DG_DN`, `Tamron_G2`, and `Viltrox_LAB` were synthetic
IDs, not captured metadata or verified model identities. The replacement tests
explicitly avoid turning such labels into evidence.

### Corrections to the old AF report

The [older report](<../../af_doc/REPORT.md>) is a useful hypothesis inventory, not
current proof of safe patches. In particular:

* `0x4505C4` builds opcode **0x5B** (`IS_LENS_SHIFT_CYCLE_A`); `0x450674` builds
  **0x5F** (`LENS_DRIVE_FREQUENCY_A`). V2 mislabeled the former.
* There are direct Thumb tail-call references to `4505C4` at `B26F4E/B26F76`,
  and direct calls to `450674` at `4581C6/B48CB2`. The old “no callers” claim is
  contradicted. Missing calls in a misdecoded IDB do not imply dead code.
* ID classification is not the whole contiguous `0xC000..0xFFFE` interval:
  low 12 bits equal to `0xFFF` are excluded, including `CFFF/DFFF/EFFF/FFFF`.
* Report P4's file offset `0x3482A2` maps to VA `0x4502A2`, which begins
  `24f20eef` (`BLX 0x6750C0`), **not** the claimed `0420`. Reject it outright.
* P1/P2/P3/P5 are not justified by a causal stock instruction path to a vendor-only
  15-fps restriction. Command-enabling and invented frequency/table values are
  especially unsafe; none is emitted.
* AP `0x331C6C0` is a mapping **function**, not a data table.
* Historical “TOPPERS-only” descriptions must not override the supplied SOLID
  MMU/startup evidence or imply execution from eMMC.

### The four-byte cadence candidate is a stock restoration

At `554F9C/554FB6/554FD0/554FEA`, official bytes are respectively
`42e7/35e7/28e7/1be7`, all branches back to `554E24` (load selected FPS then
perform division). The historical input used `48e7/3be7/2ee7/21e7`, jumping to
`554E30` and skipping that division. The old script restored official bytes.

The [restoration regression](<../test_burst_cadence_candidate.py>) reconstructs
that historical mutation **in memory only**, then compares actual instructions.
It no longer depends on or promotes a live backup as stock.

## 3. Verified CP identification and metadata chain

### Cached ID predicate

`0xB2FDD4` initializes byte `0x1BD1328`:

```
flag = 0
if debug[0x17] == 1: flag = 1
elif debug[0x17] == 0:
    flag = (id >> 14 > 2) && ((id & 0xfff) != 0xfff)
```

Debug base is `0x14BA640`. `0xB2FE16` reads the cached byte. This is a
compatibility/ID-range classifier, not an observed manufacturer-name parser.
Every 16-bit ID is exercised in Unicorn. A range match is insufficient to identify
Sigma/Tamron/Viltrox model, motor generation, or 120-fps capability.

`0x4577C8` retrieves command-7 information through `B26E66`, constructs ID from
response bytes `+0x0A/+0x0B`, calls `B2FDD4`, then conditionally calls `B2FE22`.
The result is copied by native `6750C0` to `lif+0x21` and `lif+0x116`. Thus the
first cached lens ID resides at `lif+0x2B/+0x2C`. `lif` is the pointer at
`0x1AAF528`. Unknown protocol (`lif+0x22 & 3`) and firmware error (`lif+0x26`)
are evaluated afterwards. The replay covers unchanged normal/unknown/FIRMERR
results using synthetic command response/length boundaries and native copies.

Known cached-classifier consumers (direct calls recovered from stock Thumb
instructions, not a whole-program reachability proof):

`450A2E, 4512EA, 4513A2, 45382E, 456B00, 456D9E, 4577F4, 4578FA,
B1D49C, B1D614, B28B5C, B28CE8, B2FC96`.

### Multiple metadata-filtering layers

* `B2FE22`: command-7 response bit clearing/field replacement.
* `456B00 -> B2FE6E`: command-8 response filtering before copy to `lif+0x44`.
  This is extensive field replacement, not simply one FPS flag.
* `456D9E -> B3013E`: command-0x3D response filtering before copy to `lif+0x139`.
  Keeps a `0x0C01` mask at response `+0x21`, clears later extension bytes.
* `4578FA -> B3017E`: command-9 filtering.
* `B1D49C/B1D614 -> B301E0/B301B6`: additional packet transformations.
* `453820`: for active LIF state >=2, combines declared command mask at
  `lif+0x13A` with stock restriction mask at `45386C` when the ID flag is set.
* `B289F0`: generates a 17-byte capability packet and caches it at `1BD0FF8`;
  its input category/declared flags and classifier alter different bit fields.
  `B2B3F2 -> B289F0 -> 45242C` provides a real producer/dispatch path. The old
  “DSP 0x3B” name is **not independently established here**: the wrapper initializes
  byte 0 to `0x0A`, so protocol-layer identity must not be conflated.

The experiment leaves all of these paths and their input fields intact. It does
not promise that they cease limiting AF-C throughput.

### Declared tiers and older-ID fallback

`B28810`: null pointer => 0; if command `0x3D` exists and `lif+0x15C` bit 7 is
set, returns `lif+0x15F` bit 7. Otherwise it checks a bounded set of IDs (including
`0x8050..0x805B` with mask `0xC1D`, `0x8137..0x813C`, and `0x8024`). This is
not evidence that those IDs correspond to current GM models or to exactly 120 fps.

`B2887C`: admits IDs with high byte in `0x80..0xBF`, excluding low-12-bit `FFF`,
then conditions the result on `lif+0x5D` bits 5–7. Its callers in capability
conversion (`B2E7B8/B2E90E`) show another vendor-sensitive layer, but its final
camera meaning remains unresolved. It is not patched.

`B2F074/B2F0CC`: category 4/5, attachment/global state, extension word bit 31 or
fallback `B4A932`, then tier from `lif+0x161` bits 3–4 (or `0xFF`). Other helpers
consume `lif+0x15D` bit 7 and `lif+0x16B` bit 6. These are distinct from ID checks.

`436F64`: 53-row, 14-byte ID table at `14AA4AC`, bucket thresholds
`60/40/01` at `437060`, with a dynamic-profile alternative and global overrides.
`B2BF36` uses command `0x4B` declarations at `lif+0x1BC/+0x1BD`, preserved values,
and special IDs `813B/813C/8054`. A table miss is zero, not proven AF prohibition.
No fallback row is forced. The physical stock table has `0x8130..0x813E` with
non-sorted ordering; the old report's listed `0x813F` does not appear in these
53 rows, so its ID listing must not be used as authoritative table bytes.

## 4. Verified cadence chain: why 33 ms is not 66 ms

`0xB2FC7C` (stock span `[B2FC7C,B2FCD8)`, SHA-256
`2fa2579a300a5db4ed395a41a0a23f9db683e1c8ea99815f380c0ede1f09fddb`):

```
ok = global_13b7760 == 1 &&
     (category != 4 || cached_id_flag != 1 || lif_state < 1 || (lif[0x51] & 0x80))
if debug[0x18] == 1: ok = 0
if debug[0x18] == 2: ok = 1
```

Stage 2 traced `global_13b7760` initialization: `458050` reads backup ID
`0x1250003`; values 1/2 are stored at `45809A`, other values leave the prior value.
All twelve official second-region archives carry byte 01 for that ID. It is an
LIF configuration selector, **not a physical attach sensor**. Tests' historical
`present` argument supplies this selector and must not be interpreted as measured
attachment. `lif_state`, pointer validity and protocol bits are separate checks.

Stock callers at `4FA6B4` and `52DA44` invert the return value. The inversion is
passed via the stack into `BD18A2` / `BD193E`, which populate the cadence argument
byte `+0x31`. `BB2DF6` is another caller via `BD1884`. Both main wrapper chains
are executed in the replay, beginning at bounded caller windows rather than
claiming the entire capture task is simulated.

`554D54` uses:

| Cadence argument | Observed use |
|---|---|
| `+0x00` | custom-rate path enable |
| `+0x04` | index into stock mode classifier at `111249C` |
| `+0x08`, `+0x24` | alternate path selections |
| `+0x09`, `+0x0C` | boost-like override flag and requested rate |
| `+0x10` | four-way selector |
| `+0x18/+0x1C/+0x20/+0x14` | per-selector requested rates, respectively 0/1/2/3 |
| `+0x28/+0x2C` | table row/category indices |
| `+0x30` | independent 33-ms floor flag |
| `+0x31` | the inverted ID-sensitive predicate result, another 33-ms floor |

For the tested custom path:

1. Select fallback from tables `13C1260/13C1280/13C12A0/13C1240`.
2. If requested FPS is nonzero, replace candidate interval with integer
   `1000 / fps`. Boost-like path instead uses `+0x0C`.
3. Debug nibble at `1B030B7` may force 8 or 16 ms.
4. Clamp interval to the minimum from table `13C1240` (stock log at `555000`:
   `customFps is too fast. limited to %d [ms]`).
5. Each `+0x30/+0x31` flag independently imposes a **33-ms** minimum.

The mode labels can be joined for the secondary wrapper: `38FB40` compares
incoming fields with the same state read by `BD193E`; its stock diagnostics at
`121E7FB/121E83D/121E87B/121E8BA` explicitly name `customFps_Elec_HiPlus`,
`Hi`, `Mid`, and `Lo`. State bytes `+130/+131/+132/+133` become cadence fields
`+14/+18/+1C/+20`. Thus local selectors **3=Hi+, 0=Hi, 1=Mid, 2=Lo**.
The join to every UI entry and **AF-S/AF-C/MF focus-mode enum** is still incomplete.
The old tests' lens category assignment cannot fill that gap. Do not equate lens
category 4 with AF-C. Stage 2 also identifies the wrappers' third argument as
**ShutterType**, not focus mode: `52DA38` loads the same field passed to sibling
`5549F0`, whose stock diagnostic explicitly names `Invalid ShutterType`.
The replay fixture argument was renamed `shutter_selector` accordingly.

### Candidate retained for offline experiment only

At `B2FC9C`, replace `0ed1` (`BNE B2FCBC`) with `0ee0` (`B B2FCBC`). The physical
byte delta is **one byte**, VA `B2FC9D`; no out-of-line code is involved. It skips
only this consumer's ID-dependent rejection, while preserving the original
classifier and all its other consumers. The global disabled result and debug
force-zero/force-one behavior remain unchanged.

The experiment changes the result only where this predicate formerly rejected.
It is still a change to a compatibility constraint whose safety purpose has not
been disproven. It must not be marketed as safe or as a complete unlock.

Replay example with synthetic declared state and table floor 8 ms:

| Request | Stock ID flag 0 | Stock ID flag 1 | Experiment ID flag 1 |
|---:|---:|---:|---:|
| 15 | 66 | 66 | 66 |
| 30 | 33 | 33 | 33 |
| 60 | 16 | 33 | 16 |
| 120 | 8 | 33 | 8 |

With table floor **66 ms**, both stock and experiment remain at least **66 ms**.
This counterexample is asserted, not hidden. Intervals are internal integer
milliseconds, not measured frame rates or proof of focus tracking.

### Cadence-table provenance: second BK4 region recovered (round-1 correction)

The pointer tables select RAM at `1B77CBC..1B77CF6`. These are inside the
`1B77C2A` 256-byte parameter block. The descriptor at `13C053C`, ID table element
`13C0584` / `13C05C4`, and size element `13C0604` tie that block to backup ID
**`0x000300AF`**, size `0x100`. `50A7C8 -> 566D48 -> 5B20E8` is the bulk-read
path; the individual path includes `50AD22 -> 566C70 -> C83C08`. These paths are
parameter-storage reads, not proof of their current camera contents.

**Correction to checkpoint `7d52b51`: first-region absence was incorrectly
extended to the whole archive.** Each of the twelve files contains two BK4
regions. The first region has group 3 count zero; the second has count 2562 and
contains `0x300AF`. The original absence test remains useful only for the first
region; it does not prove a missing record in the file.

Stock startup `5B3D68` binds the first region using `5B4060`, validates/locates
an additional region using `C845F2/C84682`, then binds it with `5B40D8`.
The second offset is `align_up(header[0x18] + header[0x1C], 4096) = 0xF2000`.
`C84682` also adds the recorded leading base (`0x04000000` in these archives).
`5B40D8` publishes second-region roots at `1B2E9E4/E8/EC`, distinct from the
first-region roots at `1B2E9D8/DC/E0`.

The second-region reader `C83C48` uses `C84428` lookup, `C8454C` length,
`C844BC` data pointer, and native `6750C0` memcpy. The new
[archived cadence suite](<../tests/test_lens_archived_cadence.py>) executes those
instructions; only semaphore acquire/release are stubbed. All twelve regional
records have 256 bytes and SHA-256
`1af82f60b217e2756413ac44c9a5f0b2c90c2754d1199e878f4acf998508b112`.
Both columns of the first row give **Hi+ 8, Hi 33, Mid 66, Lo 200 ms**. Higher
auxiliary rows in this archived record are zero; do not generalize them to
runtime valid mode combinations.

The suite places the native reader output at `1B77C2A`, then executes the
original cadence function with those unmodified bytes: 512 runs across stock
and experimental CP, both columns, all four selectors, zero/nonzero requested
rates, Boost and the ID-floor flag. Nonzero requested FPS replaces the fallback;
the archived first-row Hi+ floor is 8 ms. **This 66-ms value is a Mid default,
not evidence of a third-party-only 15-fps clamp.**

The normal bulk-read path uses first-region `C83B4E`, whereas these defaults are
available through the distinct second-region reader. Copy/merge/default-restore
into the active first region, current camera NVRAM values and runtime table-row
selection are not yet established. Reading the second region does not close
those initialization and reachability obligations. The earlier local parameter
source audit is a historical first-region-only observation, not whole-file coverage.

## 5. AP: verified local mappings, no AP patch justified

| ELF VA | Verified fact |
|---|---|
| `331C6C0` | `set_spot_boost_fps_i`: enums 0..6 map to 120/60/30/20/15/10/5 in message byte +8 when product gate is 0; gate 1 writes 0 |
| `1901F0C` | reads `348C520[global_54D5500]` |
| `1901804` | `feature_manager::update_product_model` assigns `54D5500`; **product model**, not attached lens manufacturer |
| `450A560` | actual seven-entry switch jump table for `331C6C0` |
| `3327D10` | builds 12-byte Spot Boost message, invokes mapping, then sends via `33258D0`; header encodes type 5 and ID `0x4170` |
| `3307D9C` | lens-AF-possible notification conversion; explicit enum/boolean transformations, not an identity passthrough claim |
| `330E9BC` | larger lens-information converter; old cited `330FDF0` is an interior address |
| `2551EF4` | drive-mode/continuous-selector enum mapping |

The test executes unchanged AP mapping/getter and stock jump-table bytes for all
21 valid product indices and seven rates: **147 cases**. No lens identity input
is read in these local routines. This proves their local behavior, **not** that
no AP UI exclusion, availability table, other IPC producer or Pre-Capture gate
elsewhere depends on lens capability. No AP or partition-15 output is generated.

## 6. Synchronization and safety: preserved is not proven safe

`451E58` rejects invalid protocol, disabled communication, unsupported commands,
and certain busy states. `B26F28/B26F54` gate the IS shift-cycle operation via
`B2F992`, which checks mode/state, declared command availability, and additional
capability predicates before `4505C4`. `4505C4` clamps the encoded request to
`(lif[0x161] >> 1) & 3`. `450674` retains its 0x5F readiness/support/deduplication
conditions. `B24818` retains declared data/calibration/40000-bound calculations.

A further AP-to-CP join is now proven for the selected Boost payload: CP dispatch
record `13AAF58` contains `(0x4170, 0x38679D)`. Native handler `38679C` copies
message byte +8 to state `16B7BC8+136`. Record `13AAF6C` maps `0x416F` to
`386720`, which sets state +134/+135 (Boost enable/change flags). Native getter
`95B31A` returns `16B7BC8`, and `BD193E` reads +134/+136 into the cadence
argument. The regression passes the **actual AP-generated byte** through both
CP handlers and then the original cadence wrapper. Transport/scheduling and
key-button dispatch are still fixtures/unresolved; this is not a full C5 event
simulation.

These facts do **not** establish that the camera gracefully waits for all slow
third-party motors/apertures at 120 fps. A command support bitmap prevents some
unsupported opcodes; it does not prove a supported opcode is safe at an invented
rate or tier. Timing, acknowledgement deadlines, focus freshness, aperture
settling, and sustained frame scheduling remain separate obligations.

The one-byte artifact leaves all non-target code bytes identical and selected
negative-control executions identical. It does **not** prove “100% unchanged”
runtime behavior globally: changing cadence can change downstream timing even
when all downstream instructions are unmodified.

## 7. Verification and reproducibility

Use an existing Python with `unicorn==2.1.4`, `capstone==5.0.7`; no downloads are
needed. This session uses the existing sibling project's interpreter. Standard
`unittest` avoids requiring pytest or installing packages.

From the repository directory:

```powershell
& '..\a9m3-looks-port\.venv\Scripts\python.exe' tests/test_a9m3_lens_unlock.py
& '..\a9m3-looks-port\.venv\Scripts\python.exe' tests/test_lens_archived_cadence.py
& '..\a9m3-looks-port\.venv\Scripts\python.exe' test_burst_cadence_candidate.py
& '..\a9m3-looks-port\.venv\Scripts\python.exe' build_a9m3_lens_unlock.py `
  --profile experimental-id-cadence-only --acknowledge-experimental `
  --output output/a9m3-lens-unlock-offline-20261202
```

Output directory must be absent. Default profile is **stock**, experimental
selection requires acknowledgement, and modified/live CP inputs are rejected by
full-image size and SHA. Output to protected directories is rejected.

Coverage includes:

* All 65,536 16-bit IDs and classifier override controls.
* 3,510 paired predicate cases over IDs, category, state, attachment/global gate,
  declared bit, and debug override.
* 1,344 paired secondary caller-chain cases plus primary caller-chain controls.
* 5/10/15/20/30/60/120 requests, all four local selectors, boost flag, separate
  floor flags, fallback/zero rate, table floors 8/16/33/66, and debug nibble.
* Native command rejection and unchanged IS capability clamping.
* Native command-7 classifier/filter/copies/error outcomes with **explicitly
  stubbed response lookup, lengths, post-copy notifier, and logging**.
* Negative demonstrations that old V2 changes a Sony-like low-capability record.
* 147 AP product-gate/rate cases; 56 historical cadence-restoration cases.
* Exact byte delta, full stock identity refusal, bswap16 round trip, sector
  addresses, output hashes, no AP/partition image, overwrite refusal.

Strict instruction budgets and expected return/stop PC and SP are checked.
Mapped zero-filled RAM is a fixture, not a boot snapshot. Whole camera boot,
interrupt timing, UART, autofocus convergence, and real lens behavior are absent.

### Recorded checkpoint results (2026-12-02)

* Lens research suite: **16/16 unittest tests passed**.
* Round-1 archived cadence suite: **3/3 tests passed**: all twelve native
  second-region reads, 512 archived-table cadence runs, missing-item no-write
  control and undersized-buffer stop before the native error-formatting boundary.
  This corrects the earlier whole-archive absence conclusion.
* Historical cadence restoration: **1/1 test passed** (56 paired cases).
* Existing custom-sound script's normal entry point: **PASS**, using its existing
  AP/menu artifacts without rebuilding or modifying them.
* Extra opt-in `test_cpapp_unicorn()` from that unrelated script: **NOT RUN to
  completion** — its expected custom-sound CP output is absent. Invocation failed
  with `FileNotFoundError`; no placeholder or lens artifact was substituted.
  Therefore this checkpoint does **not** claim all repository functions pass.

The explicitly acknowledged offline build produced:

| Item | Result |
|---|---|
| Logical CP SHA-256 | `bcea437dfc0ff9a5415562be8702d6090ff8fd43835e991f13e43e11db3e5ddb` |
| Swapped payload SHA-256 | `191a1d96f3d1c55a2e60de2d172338c7db8aadbbc3135babcb32db3a8adf3c65` |
| Changed bytes | 1 |
| Dirty physical 4-KiB sectors vs stock | 1, sector index 3111, raw start `0xC27000` |
| Changed raw byte | `0xC27C9C` |
| Hardware readiness | **false** |

See the [build manifest](<../output/a9m3-lens-unlock-offline-20261202/build-manifest.json>).
The [logical CP](<../output/a9m3-lens-unlock-offline-20261202/cpapp-b.bin>) and
[swapped payload](<../output/a9m3-lens-unlock-offline-20261202/cpapp-b.ospi-bswap16.bin>)
are retained only as offline experimental outputs, not committed binaries.

## 8. Open obligations — required before an actual unlock claim

1. The archived second-region `0x300AF` defaults are now recovered and replayed.
   Still trace their copy/merge into the active first region, actual startup
   initialization and every cadence-table row-selection path.
2. Trace the surviving ID filters' declared-capability effects into the actual
   66-ms path, if any. Preserve unsupported-command and synchronization checks.
3. Join focus-mode enums and UI Hi+/Hi/Mid/Lo/Speed Boost/Pre-Capture to the exact
   replay argument fields, including entry/exit/error transitions.
4. Join complete AP notification/cache/availability/IPC producers with CP
   consumers; local mapping tests do not establish whole-AP absence of clamps.
5. Prove older Sony and 120-fps GM capability differences from known metadata,
   not invented brand labels or ID guesses.
6. Model motor/aperture busy, timeout and fault paths with native instructions;
   byte identity alone cannot establish safe cadence under load.
7. Any eventual hardware acceptance needs a **separate explicit authorization**,
   stock-matched physical NOR backup/recovery planning and controlled third-party
   lens measurements. This task grants none and performs none.

Do not flash the current experimental artifact as a claimed 15-fps unlock.

## 9. Stage 2 ongoing evidence (offline checkpoint)

### 9.1 Read-only historical dump search

The [read-only scanner](<../tests/scan_lens_bk4_dumps.py>) accepts explicit regular
files only, rejects channel-key paths, streams SHA-256, and reports only
structurally plausible contiguous BK4 regions plus `0x300AF` identity/cadence
bytes. It does not recursively read directories or expose unrelated records.

Ten explicitly selected historical files were scanned without modification:

| Source relative to workspace | SHA-256 prefix | Result |
|---|---|---|
| [Current backup](<../../a9m3-unbrick/backups/Backup_bin_current_20261025.bin>) | `9d691b1cd38e5b1f` | second region `F2000`, same 256-byte record as official |
| [Postfix backup](<../../a9m3-unbrick/backups/Backup_bin_postfix_20261025.bin>) | `834ad08a16cdc241` | same |
| [Partition 2](<../../a9m3-unbrick/backups/nflasha2.bin>) | `95919866758641eb` | four plausible record-bearing regions; three match official; older 815-group region differs elsewhere but same cadence slice |
| [Final partition 2](<../../a9m3-unbrick/backups/final_20261025/nflasha2.bin>) | `3f759037c2f3e146` | four record-bearing regions, all match official |
| [Partition 6](<../../a9m3-unbrick/backups/nflasha6.bin>) and [final copy](<../../a9m3-unbrick/backups/final_20261025/nflasha6.bin>) | `9511065b98f98b56` | no admitted contiguous BK4 candidates |
| [Archived live partition 7](<../output/live-backup/nflasha7_live.bin>) | `5faf3a063eb97155` | no admitted contiguous BK4 candidates |
| [Archived live partition 8](<../output/live-backup/nflasha8_live.bin>) | `3ca245920c003321` | same |
| [Archived live partition 5](<../output/live-backup/nflasha5_live.bin>) | `ef1655452c061e25` | same |
| [Archived live partition 15](<../output/live-backup/nflasha15_live.bin>) | `f03fbcd1c5b6e208` | same |

These are scoped search results, NOT exhaustive filesystem recovery or proof of
absence in compressed/fragmented files. Multiple occurrences in partition 2 may
be stale filesystem records; none is silently promoted to the active runtime
store. No recovered cadence slice establishes a vendor-specific 66-ms floor.

### 9.2 Exact numeric focus-message binding (named binding added in section 14)

AP `330ADF4` (`set_af_mode_i`) maps menu input `0/1/2/4/6` to message byte +8
`2/4/3/6/0` for shooting argument 0. For input 2 with shooting argument 1, output
is 1. Spot state 1 or 2 forces output zero. `af_mf_change` 0/1 writes byte +10.
AP producer `3334A88` uses message ID **4023**. CP descriptor `13A97AC` pairs
4023 with Thumb handler `386EF5`; its tail `386F8A..386FB2` stores byte +8 into
`16B7BC8+7D4`, and byte +10 into `+86C`.

The [Stage 2 boundary suite](<../tests/test_lens_stage2_boundaries.py>) executes
80 valid AP cases and the native CP store tail. It does not stub the mapping to
an expected value. Earlier CP focus-transition behavior is outside this bounded
window. AP name strings explicitly mention AF-S/AF-A/AF-C/DMF/MF, and remote
conversion `2CAA5D4` maps 0/2/4/6 to 0/1/2/3. However the observed string inventory
also contains HAITA-only labels interleaved with enum labels. **String-table
order alone is not sufficient proof of exact named enum values.** Do not reuse
the old category-4-is-AF-C shortcut. Section 14 subsequently resolves the named
UI values using explicit value/name records, not this interleaved string list.
The downstream cadence/state-selection join remains open.

### 9.3 Timeout boundary disproves an unconditional graceful-wait claim

Native block `45111A..45115A` tests pending state `1AAF30C+24` and armed state
`+3C`. If both are nonzero it invokes `450DA8(1)`, logs `LIF: [BL]SYNC TIMEOUT`,
clears +24, and when callback +40 exists invokes it with **0xF1**, then clears
+40. A bounded replay covers 16 stock/experimental combinations with explicit
cancel/log/callback stubs. The decision, state stores, and callback argument are
original instructions. Inactive combinations do not call the callback.

Alarm wrappers `B2D808/B2D82E` start/stop alarm 0xA for SYNC timeout;
`B2D84E/B2D874` use alarm 0xB for focus-drive wait. Both preserve native error
logging. A timeout callback is not proof of a hang, nor is it proof that frames
are safely stretched; it **does show that communication can enter an error path**
rather than always wait successfully. The relationship between these deadlines,
frame clocks and slow physical motor/aperture settling is unresolved.

### 9.4 Minimal runtime evidence specification — NOT executed

Only if later separately authorized, a read-only observation should capture a
known stock build and known lens/firmware, with monotonic timestamps and mode
labels, at these exact boundaries:

1. Raw command-7/8/3D replies **before** filtering, plus cached `lif` bytes
   +22/+26/+2B..2C/+51..52/+5C..5F/+13A..16C; record buffer lengths and ownership
   so stale replies are not confused with current attach data.
2. Cached ID flag `1BD1328`, `13B7760`, category `1AAF31C`, LIF state `1AAF30C`,
   and debug override bytes `14BA657/658`.
3. Actual 256-byte block at `1B77C2A`; both BK4 root triplets; parameter-read
   source and record length for 300AF. Do not collect unrelated NVRAM or keys.
4. Entry/return snapshots of `B2FC7C`, `BD18A2/BD193E`, and `554D54` (all defined
   argument fields, selected table pointer/value, returned interval), correlated
   to named AF/drive/Boost/PreCapture state and real exposure timestamps.
5. For each focus/aperture command: enqueue/send/ack timestamps and command ID,
   busy state, timeout alarm duration, `45111A` branch entry and callback result.
   Compare an older Sony lens, known fast Sony lens, and one identified third-party
   lens at identical settings. No capability bits or commands should be changed
   merely to collect this evidence.

This describes missing observations, not permission to attach, pause tasks,
install instrumentation, or access hardware. Any observation mechanism must
itself be assessed for real-time perturbation. Until that causal chain is
established, no additional 15-fps unlock profile is emitted.

## 10. Stage 2/3: ID-filtered command support reaches release waiting

Verification on the resumed source: **33/33 lens tests PASS** across six serial
suites (16 core + 3 archived + 4 AP/boundary + 6 wait-chain + 3 sensor + 1 historical).
Python compilation and `git diff --check` pass. The builder's patch profile and
firmware output bytes are unchanged; these results do not authorize deployment.

### Proven local causal chain (not yet a complete physical 15-fps proof)

The new [wait-chain suite](<../tests/test_lens_wait_chain.py>) joins actual stock
instructions across both previously separate layers:

```
B2FDD4 ID range -> cached 1BD1328 -> B2FE16
  -> 4509E8 command mask selection -> B271FE caches 17B0B28[command]
  -> B27A20 / B27236 command-support query
  -> AF70E4 selects AF4020 (0x4A) or AF4724 (0x34)
  -> B19B74 installs FocusWait object 13B759C, vtable 10902C8
  -> BB6B12 NextCapExclusion update
     -> ADB866 -> B0B09E -> B193CE
     -> B18C32 for legacy sequencer, or B1A44E for alternate path
     -> native vtable predicate B1A238 -> B2F860
        [command 0x4A supported AND B27D3A enabled]
     -> return whole waiting-cycle count; schedule timer / accumulate delay
```

`4509E8` intersects the declared command bitmap (`lif+1`, command index minus
one) with either the ID-flagged mask at `450A70` or a selected non-flagged mask
at `1233F18 + 32*byte_1BD0D95`. Command 1 is specially admitted. The flagged mask
allows commands 1..64 and 75/76 in the exercised all-declared fixture; importantly
**0x4A (74) is disabled even if the lens declares support**. This is a proven
body-side ID-based downgrade, not a guess about lens firmware.

`B2F860` checks command 0x4A plus `B27D3A`, whose two global conditions are
`byte_14AE248 != 0` and `byte_1AA41C4 == 0`. The FocusWait vtable's +0x0C entry
is `B1A238`, a tail jump to this predicate. Its state object identity is backed by
RTTI `Camera::Lens::BLSequencerState_FocusWait` at `D84620`.

Under the same supplied future focus request, native `B19B74 -> AF70E4` chooses:

| Fixture | Declares 0x4A | Effective 0x4A | Native send opcode | State after accepted send |
|---|---:|---:|---:|---|
| ID 8051 | yes | yes | 4A | FocusWait |
| ID 8051 | no | no | 34 | FocusWait |
| ID C123 | yes | no (body mask) | 34 | FocusWait |

Final send acceptance, clock/OS timer services, diagnostic sinks and the request's
completion callback are explicit test boundaries; packet creation, selection,
native state assignment and alarm-duration arithmetic execute stock instructions. No UART command is transmitted. The test does not identify 8051
as a measured GM model or C123 as a particular vendor model.

### Exact wait arithmetic and why it must not be bypassed

`BB6B12` queries flags, then calls the lens sequencer with exclusion margin and
period. `B193CE` selects the legacy wait function `B18C32` unless `1AA5184 > 2`;
the alternate `B1A44E` uses `max(B1E324(), AF6A3E(...))` instead.

For the tested legacy ready/deadline branch, with synthetic clock `now`, deadline
from state +18/+1C, margin `m`, and period `p` in fixed-point units:

```
remaining = deadline - (now + ((2000*m) >> 8)) - 10000
scaled = signed_truncate((remaining << 8) / 2000)
cycles = 0 when ready conditions hold and remaining <= 0
otherwise cycles is at least 1 for nonzero p, increased by ceil(scaled/p)
cycles = min(cycles, 6)
state bytes +14 and +15 can each force cycles to zero
```

The other branch can require at least one cycle while the FocusWait predicate is
false, even when the deadline has already passed. Returned reason bits identify
predicate/state/deadline causes. `BB6B12` multiplies the returned count by the
period, accumulates +18, increments +1C and invokes the native timer wrapper.
The wrapper converts to timer argument `(period * cycles * 125) >> 10`.
Timer-unit calibration and actual task wake-up latency are not measured here.

Native joined replay with **one supplied 33-ms period** and FocusWait selected:

* ID 8051 with declared 4A: no added wait when the supplied ready/deadline state
  permits completion.
* ID C123 with the same declarations: adds one 33-ms period due to the body mask.
* ID 8051 without declared 4A: also waits. This negative control proves that
  blindly forcing the wait predicate would bypass a real capability condition.
* No state-changing response: another callback can wait again. There is **no
  proven universal one-cycle-only behavior**; thus 33+33≈66 ms is a conditional
  mechanism, not proof of the camera's steady-state third-party rate.
* Native FocusWait event 7 transition is exercised, with explicit event delivery
  and elapsed-clock fixtures. `AF47AE` (0x34 response) and `436C40` (0x4A response)
  both lead to `B190C8`, which queues event handling rather than executing an
  instantaneous physical ACK.

The 0x34 response timing, current sequencer state, mode-dependent gates and exact
per-frame inputs are required to establish steady-state 15 fps. Waiting can
repeat, and separate timeout/error paths exist. **No safe patch to this chain is
justified yet**, especially not enabling 0x4A on a lens that does not implement it.
The existing one-byte nominal-cadence experiment leaves this entire chain intact.

### Distinguish raw declarations from body filtering

Command-8 filtering `B2FE6E` changes many fields but preserves bit 7 of response
byte +0D. After the native copy to `lif+44`, this becomes `lif+51` bit 7, used in
`B2FC7C`. An exhaustive 256-value replay proves `filtered_byte = raw_byte & D6`.
Therefore the tested nominal-cadence rejection cannot be described as this filter
clearing that bit. Actual raw replies of specific third-party lenses remain
unobserved. Command support **does** undergo the distinct proven body ID mask.

### Sensor/phase scheduling beyond 554D54

The [sensor cadence suite](<../tests/test_lens_sensor_cadence.py>) executes stock
constructor `A1195C`, native parameter generation `A1424E -> A14920 -> 3D8A70`
and its math helpers without helper stubs, using original ROM tables and enabled
Unicorn VFP. It constructs 50 sensor rows in RAM and reads selected 0x170-byte
rows through `A0F04A`/original virtual methods. Constructor defaults are not a
snapshot of the active camera exposure state.

`4F01D4` converts nominal intervals and sensor periods into counts stored at
capture state +A28/+A2C. `4FD458` computes `NextCapExclusion` timing, using sensor
phase durations and several preparation-time maxima. A native test varies these
inputs: **33 ms is not unconditionally doubled**. The result depends on the
sensor period and count; forcing a doubled interpretation would be another false
unlock proof. `4DFB4A` and `4DFD52` invoke the exclusion calculator on opposite
sides of the <=32-ms boundary, before/after different capture stages.

`4ED500` reads additional timing from a message pointer at state +5B9C/+24 and
stores converted values in +686C/+6870/+6874/+6878. These feed exclusion minima;
source ownership and full AF/aperture meaning still require tracing. The scheduler
also handles event flags and faults, so nominal FPS alone is not final cadence.

### Full 256-byte ledger and explicit coverage

The [stock inventory](<lens-burst-stock-inventory.md>) records all 256 archived
bytes, direct Thumb callers of the classifier/cadence/helpers, and bounded local
access candidates. The [audit script](<../tests/audit_lens_stock_inventory.py>)
scans the whole CP byte image for relevant direct Thumb calls and materialized
parameter addresses. Current output: 162 seeds, 273 local accesses, 78 bytes with
recovered direct/alias candidates. The cadence-pointer-table accesses are proved
separately. This is **not all semantics for 256 bytes**: code/data ambiguity,
indirect calls, memory-carried aliases, and conditional paths remain explicit.
No unknown byte is labeled padding or patched.

Four cadence rows start at parameter offsets 92/A2/B2/C2, stride 10 hex. Within
each row: byte +0/+1 = Hi+ or minimum, byte +2/+3 = Hi, halfwords +4/+6 = Mid,
halfwords +8/+A = Lo (only row zero has a non-null Lo pointer pair). The pointer
arrays are the authority, not assumed C packing. Other fields include tracing
flags, tuning values and index maps; they are not all rate caps. Exact native
wrapper assignments and scope limitations remain in sections 4 and 8.

### AP Pre-Capture findings

AP `331CBD4` consumes an explicit **timeshift-prohibited input**: for input
setting zero, prohibited zero emits 1 and prohibited one emits 0; setting one
emits 0. Producer `332792C` sends ID 4173. CP descriptor `13AAFA8` points to
`3868A8`, which queues state and invokes `BBA5A6`. This is a real AP exclusion
input, not proof that it is lens-driven or that AP has no restrictions.

AP `331C914` maps pre-shooting-duration enums to 5/10/20/.../100/200/.../1000 and
trigger enums to 1/2/3 after the product gate. CP ID 4172 maps to `386838`, which
stores fields at `16B7BC8+13C/+140`. Native AP replay covers all 60 valid
trigger/duration combinations and four enable/prohibited combinations.

### Decision at this stage

The causal graph now includes a proven ID-based command downgrade and a native
release-wait consequence. It still lacks the final binding from actual named
AF-C + Hi+ state, raw lens replies and ACK cadence to a stable 66.7-ms measured
period. It is not honest to call this an exhaustive proof of the claimed cap.
No new 15-fps unlock profile is emitted; the exact missing observations in section
9.4 are narrowed by this chain. Continue static tracing before asking for any
hardware activity, and never treat fixture timing as an observed lens response.

## 11. Response completion and timeout continuation (resumed investigation)

Resumed verification: **35/35 lens tests PASS** (16 core + 3 archived + 4
AP/boundary + 8 wait-chain + 3 sensor + 1 historical). No firmware patch or output
payload changed. Retained analysis output is evidence, not scratch to delete;
protected backup, channel and experimental directories remain untouched.

### Native completion is asynchronous, and timeout is not equivalent to ACK

The wait suite now runs `AF47AE` (command-34 result callback), original
`B190C8 -> B2D5D8` queue descriptor construction, and then the original deferred
callback `B190F0 -> B188AA -> FocusWait::event` at `B1A006`. Only packet lookup,
queue delivery, clock/OS services and diagnostic sinks are fixtures.

Observed stock behavior, unchanged under the experimental nominal-cadence patch:

| Callback input | Queued native callback | FocusWait consequence in the tested state |
|---|---|---|
| ordinary result with valid packet | `B190F1` (Thumb), event 7 | with state +10=5, writes +10=4 and returns to default object `13B7584` |
| ordinary result, packet lookup missing | also event 7 | same state transition, while completion callback status is separately an error |
| result F0 or F1 | no event-7 queue entry | no transition through this callback |
| focus-drive alarm | `B19245` (Thumb), event 13 | clears state byte +4D; FocusWait handler does **not** make the event-7 completion transition |

Queue descriptor construction itself does not finish the wait. The test verifies
state before and after explicit deferred delivery. It is not a real RTOS queue or
interrupt simulation. Missing-packet handling must not be mistaken for successful
motor settling: callback result and state transition are distinct observations.

The alarm route is `B2D94E -> [1AAFD8C] -> AF7352 -> B19226 -> B2D5D8`.
`AF7356` installs callback AF7353 and starts alarm 0xB through `B2D84E`, using
`(((requested_raw_duration >> 1) + 999) / 1000)` as the duration. This route differs
from communication timeout processing at `45111A`. Neither proves that all
missed ACKs recover harmlessly. Other tasks may recover or fault; they are outside
this bounded test, so this is not a global hang claim either.

### Alternate sequencer path must also be retained

When `1AA5184 > 2`, `B193CE` bypasses `B18C32` and calls `B1A44E`. Native replay
covers its actual helpers:

* `B1E324` returns `(byte_1BD0CB1 != 0) & byte_1BD0CB2`.
* `AF6A3E` checks pending flag `1BCB298`, compares clock delta to
  `(2000 * period) >> 8`, clears the flag after the threshold, and returns pending.
* `B1A44E` returns the maximum of the two, not the legacy 0..6-cycle calculation.

`B1E342` sets the changed/pending byte; a native writer at `B1F39C` reaches it
when a queued value differs and a field at `B0C21E()+38` is zero. This is a
separate pending-state source, not a proven vendor cap. Forty stock/experimental
replays cover flag combinations and exact threshold boundaries. A raw threshold
of 66000 for period `33*256` is **clock counts**, not independent evidence of a
66-ms frame interval. Do not equate numerically similar constants across units.

### What would discriminate the actual 15-fps explanation

No additional patch is emitted. A separately authorized read-only trace must
correlate one continuous sequence, not isolated snapshots:

1. Nominal interval from `554D54`, sensor phase period and `NextCapExclusion`
   fields +08/+0C/+18/+1C at each update.
2. The selected path (`1AA5184`), sequencer object/vtable, state +08/+0C/+10,
   gates +14/+15, deadline slots +18/+1C and active slot counter +20.
3. Effective command4A support, original declared bitmap, selected body mask,
   outgoing opcode34/4A, send acceptance, result status and response lookup state.
4. Queue admission and actual delivery timestamps for callback `B190F1` (event7),
   alarm callback `B19245` (event13), and actual exposure start timestamps.
5. For the alternate path: flags `1BD0CB1/CB2`, `1BCB298`, timestamp `1AA07FC`,
   and the clock's verified scale. Include named AF mode, drive/Boost/PreCapture
   and lens model/firmware, without collecting unrelated NVRAM or credentials.

This would distinguish a body-enforced nominal cap, an extra synchronization
cycle, slow physical ACK, and an unrelated sensor/aperture minimum. Existing
archived dumps contain no such time-correlated evidence. Their absence does not
make every remaining static question hardware-only: named AF-C binding, AP
prohibition producers and state-selection causality still need static work.

## 12. Nominal interval selects a different sequencer mode (goal round 2)

The original claim that the experiment leaves waiting unchanged must be scoped:
**waiting code bytes are unchanged, but runtime mode selection can change**.
The builder now includes `preservation_scope` and `indirect_effects` in new
manifests. CP payload bytes, one-byte delta and physical sector identity remain
unchanged; no new profile is introduced and hardware readiness remains false.

### Capture-init selector and deferred mode setter

In the verified window `4FAA14..4FAA5E`, capture state +BEC selects flow:

```
if flow == 4 and (1 <= nominal_interval <= 32 or debug_1B03048[C1] != 0):
    requested_mode = 2
else:
    requested_mode = 1
ADB972 -> B0B0DC -> B19342(requested_mode)
```

`B19342` only admits the request while current `1AA5184 == 0`. It constructs a
queue descriptor via `B2D608`: callback `B1A3B1` (Thumb), argument=requested mode.
Before queue delivery, current mode remains zero. After explicit test delivery,
original `B1A3B0` writes mode 1/2, runs native AF buffer resets, and calls `B1E310`,
which sets byte `1BD0CB1` iff mode is 2. The tests supply empty ring buffers and
execute the reset instructions; they do not stub the mode setter's answer.

42 combinations per image, 84 paired-image executions (interval 0/8/16/32/33/66/120, flows 0/3/4, override
0/1) are replayed. A request made after the mode is nonzero is not re-queued.
Mode 2 alone does **not** select the alternate wait: `B1A43A` tests `mode > 2`.

A joined test uses the real `B2FC7C -> BD18A2 -> 554D54` output, not a manually
selected interval. With otherwise identical fixture state and requested 120:

| Fixture | Stock nominal / queued mode | Existing experiment nominal / queued mode |
|---|---|---|
| ID 8051, bit7 clear | 8 / 2 | 8 / 2 |
| ID C123, bit7 clear | 33 / 1 | 8 / 2 |
| ID C123, bit7 set | 8 / 2 | 8 / 2 |

This proves a downstream control-policy consequence. It still does not establish
actual named AF-C state or frame timestamps for a physical lens.

### Mode 2 activation and a misleading zero return

`B19392`, called at `B1CD90/B1D404` under another state flag, queues callback
`B1A361` only when current mode is 2. Deferred `B1A360` resets the old sequencer,
writes mode 3, then calls `467EF4(1,0)`. Return 0 or 0x4F advances to mode 4;
other returns leave mode 3. Either 3 or 4 makes `B1A43A` select the alternate wait.

Crucially, `467EF4` has an actual **no-support/no-send return-zero path** at
`467F8E -> 468108`: checks include a separate state value (3/4/6), command 0x4F,
or command 0x63 with its additional capability predicate. Replaying a record with
both commands unsupported still advances `B1A360` to mode 4 without reaching
`B4C304`. Thus mode 4 and return zero cannot be reported as proof that a lens
accepted a high-speed command. Tests cover this original path with no send-result
stub, separately from the explicit result-boundary cases.

The causal chain is now tighter: the ID-based nominal cap can keep the system on
mode 1; lifting it can select mode 2, which can later activate modes 3/4 and the
alternate wait policy. The upstream flag that triggers activation, real lens
command responses and final cadence still require proof. This indirect effect
strengthens the reason **not to describe the existing experiment as safe**.

### Verification and next discriminator

The wait suite now contains eleven tests, adding the capture selector, joined
nominal-result consequence, and deferred activation/no-send control. Existing
lower-capability Sony-like controls remain intact. A future separately authorized
read-only trace must additionally record `4FAA14` inputs/output, mode request
queue admission/delivery, `B19392` activation, `467EF4` branch/return and whether
`B4C304` was actually invoked. Do not equate return codes with physical ACKs.

Round-2 verification: **38/38 lens tests PASS** across the six serial suites;
new per-span hashes pin the mode-selection instructions to official stock.

## 13. Activation call-site gates and cached category provenance (round 3)

The two direct `B19392` callers are not interchangeable. The native cache
producer at `B1B258..B1B274` calls `B21C72` and `B21C4A` and stores their results
at `1AA51B8/1AA51BC`. Under LIF configuration 1 these helpers call `B2748E`
(lens category) and `B2740C` (LIF state). A bounded native replay now initializes
these caches through the real getters, rather than inventing category meanings.

At `B1CD54`:

* When cached category >=4 AND cached state >=4, execution branches to B1CD78
  or B1CD98 according to `B1E8E2()==2`; it does **not** call B19392 in that window.
* Otherwise, flag `1BD0D53 == 1` reaches B1CD90/B19392; other values take a
  different branch. B19392 itself still requires sequencer mode 2 to queue.

At the independent `B1D3FC` site, `B1E8D6()==1` directly reaches B1D404/B19392
without repeating those category/state checks. The conditions needed to reach
B1D3FC in the containing task are still a separate obligation.

`B1CCAA` has three inputs, written by original setters to `1AA51D8`, `1BD0D53`
and `1BD0D54`. `B1E8D6` returns the second byte verbatim, but `B1E8E2` returns
zero whenever that byte is nonzero, masking the first field. Tests cover 0/1/2:
nonzero masks the getter, whereas only **exactly 1** activates B1D404. This means
a zero effective mode is not proof the stored mode was zero, and this flag is
not yet a proven AF-C enum.

Upstream call sites `37721E/377AD8` feed B1CCAA from capture-calculation inputs,
with category-5 and byte +10 branches; the first value can pass through `37E4C0`.
The large calculator's second argument is retained at stack +8C and is the
source of those byte fields. Its fully named AF/motor/aperture interpretation
remains unproven, so the new tests deliberately use numeric state inputs.

Verification adds two tests: 108 category/state/mode/flag executions across
stock and patched images, each through two activation windows (216 window
executions), plus setter/getter masking controls. Branch
windows stop at explicit endpoints before unmodeled containing-task work.
No device access, new patch or change to firmware payload is involved.
Round-3 verification: all six lens suites pass, **40/40 tests** in total.

## 14. Explicit AF names, message values and downstream snapshot override (round 4)

### Named enum binding is now stock-proven

AP ELF VA `0x5001948` contains seven 16-byte descriptors `{u32 value, u32
metadata_length, u64 name_pointer}`. These contain explicit values, not just
ordered names. Registration stores count 7 and table pointer at `5A1C4C0/C8`;
type-registration instructions `1886B18..1886B44` associate the adjacent record
with `model::setting_focus_mode_menu_dial_t`. The 112 table bytes have SHA-256
`a182f8431aa9dcaad8577415ab61df324e6bb92afda4047f4f02a1888ed5147c` and match the
stock AP file at offset `4FF1948` (second PT_LOAD has VA/file delta 10000 hex).

| Explicit AP value | Stock name | CP message +8, still | CP message +8, movie |
|---:|---|---:|---:|
| 0 | AF-S | 2 | 2 |
| 1 | AF-A | 4 | 4 |
| 2 | AF-C | 3 | 1 |
| 3 | PF | not accepted by this wrapper | not accepted by this wrapper |
| 4 | DMF | 6 | 6 |
| 5 | SEMI_MANUAL | not accepted by this wrapper | not accepted by this wrapper |
| 6 | MF | 0 | 0 |

Still/movie values 0/1 are independently backed by the two explicit descriptors
at `4FEA248`; type registration references `model::general_shooting_mode_t`.
The [AP boundary suite](<../tests/test_lens_stage2_boundaries.py>) parses ELF
PT_LOAD mappings, checks exact name pointers, executes `330ADF4`, and delivers
its produced byte to the native `386F8A..386FB2` store tail. Thus **still AF-C
maps to CP state `16B7BC8+7D4 == 3`**, with the already observed spot-state
1/2 override to zero. This does not rename lens category 4, ShutterType 4, or
sequencer mode 3 as AF-C; those are different domains.

### Requested AF-C can change in a copied CP snapshot

`95AE22`, called at `52CACA`, copies `0xEF4` bytes from `16B7BC8` to a supplied
destination after acquiring service 52. After the copy it calls `B2F286`, whose
stock instructions are `movs r0,#0; bx lr`. When destination +25C equals 3 and
its AF-mode field +7D4 is 3 or 4, it rewrites **the destination** AF mode to 2.
The source request remains unchanged. This is a real additional local override;
+25C's semantic binding is not yet proven, so it is not labeled a vendor check.

Native tests cover all five accepted focus inputs and +25C values 0..4, including
actual stock memcpy. Only lock acquisition/release are fixtures. Still AF-C and
AF-A change to CP value 2 under +25C=3; AF-S/DMF/MF remain as received. Therefore
observing the AP request alone cannot establish the AF state consumed by every
subsequent capture-calculation snapshot.

The named-input gap is closed; the causal join from this snapshot and its +25C
selector to the lens-wait activation inputs remains open. No patch changes are
introduced. A later authorized read-only observation should distinguish source
request +7D4 from destination snapshot +7D4 and record +25C at the same time.

Round-4 verification: all six serial lens suites pass, **42/42 tests**. The two
new tests pin the named descriptor mapping and execute 25 native snapshot
combinations. Firmware output bytes and patch profiles are unchanged.

## 15. Read-only SSH observation: partial capture, not a lens handshake

Observation date: **2026-12-02**, local timezone Asia/Hong_Kong. Work started
from `exp/lens-unlock` at `bf24a52`. Key authentication on port **2222** succeeded.
The client passed the configured key pathname to OpenSSH; private-key contents
were never printed or copied. This differs from the earlier unsuccessful port-22
attempts. The forced shell requires commands on standard input, as documented in
[SSH persistence](<04-ssh-persistence.md#L92-L109>).

### Observed facts and capture limits

* Kernel identification: Linux `4.9.337-scel`, aarch64. The process list contained
  `im.elf`, PID **522**. A remote search for `appFw.so` selected that process's
  maps, but the subsequent bounded read returned only a prefix. **No appFw mapping
  row is present in the retained output**, so no ASLR base was established.
* The returned prefix included the executable mapping and mappings of device
  files. Reading the maps text does **not** make those device-backed ranges safe
  to read. No process memory or device contents were read.
* Linux iomem reported **`0x400000000..0x4FFFFFFFF` (inclusive) as System RAM**,
  with kernel code/data subranges. It also listed PCI/peripheral resources and
  `ctrlreg` ranges. This does **not** locate Cetus/CP DRAM or establish any mapping
  from CP virtual addresses into Linux physical memory. No `/dev/mem` access was
  attempted. The CP analysis load base `0x108000` is not a Linux physical address.
* Directory inventories were captured, but executable/device names are not proof
  of safe reader semantics. No unreviewed `pcat`, `ulog`, or memory helper was run.
* The requested dmesg suffix failed because `tail` was unavailable. The selected
  regular-log patterns yielded no log records; this is not evidence that no logs
  exist. A device/ring-buffer reader was not substituted without checking its
  behavior. The final shell `exit` line also produced an error; overall SSH exit
  status was **127**, despite useful preceding output and an end marker.
* A focused follow-up intended to recover the exact appFw map rows and a bounded
  kernel-log prefix timed out before authentication. No targeted memory reads
  followed. These are **non-atomic, incomplete diagnostics**, not a successful
  handshake or a verified sub-ten-second measurement of all requested fields.

Raw output and test logs remain local under the untracked capture directory;
none are committed. The only copied live excerpt is the small, sanitized fixture
in [the capture regression](<../tests/test_lens_live_capture.py>), which contains
mapping/diagnostic rows but no serial numbers, credentials, or raw log payloads.

### Offline cross-reference and fail-closed regression

Reopened the existing CP IDA database without patching it. The original CP file's
SHA-256 matched the stock commitment, and 32 entry bytes at each of `B2FC7C`,
`4509E8`, and `B2F860` matched the file at `VA - 0x108000`. This entry comparison
is not a whole-database identity check or an executing-camera-image check.
`B2F860` decompiled as command-74 (`0x4A`) support AND `B27D3A`. The recovered
pseudocode for `B2FC7C` and `4509E8` was inconsistent with the known Thumb routines
(uninitialized locals / a tiny indirect-call fragment); it was **not accepted as
new semantic evidence**. The database lease was closed without applying repairs.
The hash-pinned stock-instruction Unicorn regressions remain the behavioral
reference, not these unreliable decompiler renderings.

The new [offline capture summarizer](<../tests/lens_live_capture.py>) projects only
allowlisted typed facts. It performs no SSH, command execution, device access, or
memory reads. It deliberately does not resolve a load bias or CP translation,
and always marks this diagnostic-only format as insufficient for lens replay.
Six deterministic tests cover the observed partial maps, Linux-RAM/CP distinction,
synthetic mapping rows without an ELF join, log text masquerading as evidence,
empty/failed captures, and CRLF/exit errors. An end marker never means every
command succeeded. **These tests are not a measured-lens regression.**

Fresh serial verification: **48/48 tests PASS**, zero failures, across all seven
lens suites: core 16, archived cadence 3, AP/stage-2 6, wait-chain 13, sensor 3,
historical restoration 1, and partial-live-capture 6. The existing 42 native/model
tests remain unchanged. No unrelated hardware test or flashing script was run.

### Still unknown; no firmware candidate justified

Mounted lens name, raw 16-bit ID, lens firmware, declared/effective capability
bitmaps, outgoing `0x34`/`0x4A`, send result, response/event timing, AF/Drive/Speed
Boost/Pre-Capture settings, `timeshift_prohibited`, snapshot +25C, cadence parameter
`0x300AF`, and FocusWait flags/timestamps were **not observed**. In particular,
synthetic `0x8051`/`0xC123` fixtures must not be relabeled as the attached lens.
No observed-lens replay, causal performance conclusion, safe-patch claim, or new
firmware candidate is supported. The builder and patch profiles are unchanged.

A future authorized capture should first retain the exact appFw mapping rows
(rather than assume a bounded maps prefix contains them), join the verified ELF
PT_LOAD layout and live mappings, then read only independently justified ordinary
RAM fields. Use LF-only shell input, avoid unavailable `tail`/`id`, preserve each
command's status and length, and enforce a host-side deadline. Ring-buffer helpers
need a side-effect and blocking review before invocation. Never infer CP physical
addresses from the Linux System RAM declaration alone. The live lens-handshake
objective remains incomplete; this commit records the boundary, not a workaround.

## 16. Shot 2: exact live maps, successful header read, non-stock identity

Observation date: **2026-12-03**, Asia/Hong_Kong; starting branch
`exp/lens-unlock`, commit `cf97362`. Two SSH connections only; no retry loop.
The initial LF-only batch completed in **1.58 seconds**, SSH exit 0, with
**156,550 bytes** and the `SHOT2_DONE` marker. The requested metadata commands
were sent before reading repository files. A separate follow-up used an
8-second host deadline and returned SSH exit 0 with exactly **4,096 bytes**.
Raw captures remain untracked and are not included in this commit.

### Live observed facts

The process search selected PID **522**. The complete returned set of matching
appFw map rows was retained without truncating a maps prefix:

| Start (inclusive) | End (exclusive) | Permissions | File offset |
|---|---|---|---|
| `7F73AD1000` | `7F7844A000` | `r-xp` | `00000000` |
| `7F7844A000` | `7F7845A000` | `---p` | `04979000` |
| `7F7845A000` | `7F78FA4000` | `r--p` | `04979000` |
| `7F78FA4000` | `7F79798000` | `rw-p` | `054C3000` |
| `7F7D045000` | `7F7D051000` | `---p` | `09574000` |
| `7F7D051000` | `7F7D071000` | `r-xp` | `05CC0000` |
| `7F7D071000` | `7F7D081000` | `rw-p` | `05CE0000` |
| `7F7D081000` | `7F7D0B1000` | `r-xp` | `05CF0000` |
| `7F7D0B1000` | `7F7D0C1000` | `rw-p` | `05D20000` |

All rows name the same camera library path. This is not a full process-map
capture: anonymous BSS rows were not selected by the appFw-path grep.

Before the header read, the follow-up rechecked the exact first map row. It then
used `dd if=/proc/522/mem bs=1 skip=547401568256 count=4096`, with no output file
on camera. The captured bytes start with `7F 45 4C 46`; stderr reports
`4096+0 records in` and `4096+0 records out`. This demonstrates a successful large
seek at this address, not support for every offset or a general memory reader.
Only this explicitly requested ELF-header identity probe was read; no mutable
lens globals, device contents, MMIO, or CP memory were read.

The FD inventory includes device handles, sockets/eventfds and ordinary log
paths. Their presence does not establish a safe, nonblocking reader. The binary
inventory includes diagnostic/log helpers, but none were invoked. No verified
regular shared-memory buffer was identified. The runtime listing returned `/tmp`
and `/var`, but no `/dev/shm` or `/run` listing and no recursive `find` records.
Those commands suppressed stderr and lacked individual status markers: **do not
claim successful complete runtime-directory discovery or absence of buffers**.
Likewise, the final marker/SSH status does not establish every metadata command
succeeded. The two dmesg streams were bounded prefixes, not a full log history.
`ulogio` filter-open warnings are kernel diagnostics, not decoded lens packets;
a hexadecimal `0x4A` in unrelated network-address text is not lens command 74.
No CP-to-AP lens handshake or FocusWait event was identified.

### Stock correlation: the identity gate failed

The full local official [AP library](<../../unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so>) was rehashed to
`81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d`.
Its ELF64 little-endian AArch64 ET_DYN load segments are:

| Flags | File offset | ELF VA | File bytes | Memory bytes |
|---|---|---|---|---|
| R-X | `0` | `0` | `4978D7D` | `4978D7D` |
| RW- | `4979158` | `4989158` | `133D078` | `4BEA3A8` |

The second PT_LOAD has a **`0x10000` VA/file-offset delta**. Joining its
page-aligned file offsets with the first live mappings suggests base
`0x7F73AD1000`; this is only a stock-layout candidate, not an authorized address
for a live named global. Extra live mapping rows already caution against assuming
an unchanged stock image.

The 4-KiB header comparison provides a direct contradiction:

| Field | Verified stock window | Captured live window |
|---|---|---|
| `e_phoff` | `0x40` | `0x5CD8000` |
| `e_phnum` | 6 | 10 |
| `e_phentsize` | 56 | 56 |
| Program-header table inside window | Yes | **No** |
| Window SHA-256 | `0dd50c6dddc7ed07e481abdb2d52ac789f39b6898192f56c442305bfc33f0167` | `8d6f878fe806258928d8c3f97f7805c5c454774ce6070ac027f30b7c30eb8283` |

Only five window bytes differ, at offsets `0x20..0x23` and `0x38`. ELF magic and
matching original-looking mappings therefore **do not prove stock identity**.
The relocated live program-header table was not captured. The digest identifies
only this window, not the whole running image; this observation does not identify
who changed the header or establish which other code/data changed. No attempt
was made to bypass the mismatch by following guessed globals or invoking helpers.
Even an equal 4-KiB header would not cryptographically verify the complete image.

### Regression and remaining unknowns

The [offline summarizer](<../tests/lens_live_capture.py>) now accepts the shot-2
markers and compares ELF header windows without granting memory-read authority.
The [sanitized regression suite](<../tests/test_lens_live_capture.py>) adds six
tests: exact observed map rows; unrelated/log-forged identifiers; reconstruction
of the observed header window from stock plus the two observed fields, pinned to
its captured digest; equal-header insufficiency; truncated/unsupported headers;
and malformed/extended program-header layouts. No raw logs, credentials, personal
serials, or full memory captures are committed. The reconstructed header fixture
is not a reconstruction of the live image.

Serial verification: **54/54 tests PASS**, across all seven suites: core 16,
archived cadence 3, AP/stage-2 6, wait-chain 13, sensor 3, historical restoration 1,
and live-capture 12. The stock-hash-pinned native replays remain the reference for
`B2FC7C`, `4509E8`, `AF70E4`, FocusWait and NextCapExclusion, including existing
low-capability controls. They use model fixtures, **not the attached lens**.

The actual 16-bit lens ID, model/name, firmware, Sony/third-party/no-lens state,
declared/effective capability bytes, AF/Drive/Speed Boost/Pre-Capture settings,
`timeshift_prohibited`, and command/wait chronology remain **unknown**. Thus no
actual-lens replay or new minimal ID-filter candidate is justified. The
[builder](<../build_a9m3_lens_unlock.py>) and firmware payloads are unchanged.
There was no flashing, camera file/settings write, memory write, or device-memory
read. A future acquisition needs a separately reviewed identity/layout plan for
the actual running image and independently proven ordinary-RAM field provenance;
the stock layout alone cannot satisfy that prerequisite.

## 15. AP RAM cache proof and one-shot Phase B (2026-12-03)

### Offline identity and bounded cache provenance

The [read-only planner/decoder](<../tests/lens_ram_readonly.py>) and
[proof ledger](<../tests/lens_ram_readonly_evidence.json>) verify the complete stock
AP SHA-256 above and the complete local Custom-LUT AP SHA-256
`0fe68e79d305cc7b29562a728eb6fbea6d35cff40a894a9f956e48caf46d83e7`.
The Custom-LUT ELF has ten program headers at `0x5CD8000`; its original
`PT_LOAD[0..1]` entries match stock exactly. All **91** scoped instruction,
registration, enum-table and string ranges are byte-identical between the two
pinned files and match the ledger digests. This is scoped offline equivalence,
not whole-file equivalence or proof of a running image's identity.

Each named registration is joined by property ID and name to a reviewed
`ADRP X0; ADD X0,X0` (three immediate adds) `; RET` getter. The getter returns
ordinary AP BSS storage, not a registration-table address to read as lens data.
Setter and lens-response instruction assertions cover the corresponding cache
writes and the bounded name copy. Enum descriptors, numeric entries and label
strings are checked against stock bytes; no enum is guessed from a scalar value.
Addresses below are **ELF-relative virtual addresses**, not live absolute pointers.

| AP cache | ELF VA | Read size | Decoding / limitation |
|---|---:|---:|---|
| `current_lens_id` | `0x7C0FBA0` | 4 | Unsigned LE scalar; a 16-bit ID candidate only when <= 65535 |
| `current_lens_name` | `0x7C4AD18` | 65 | Fixed bounded NUL-terminated buffer; no pointer chasing |
| `lens_version` | `0x7BA9290` | 4 | Raw scalar; presentation/encoding unverified |
| `setting_focus_mode_menu_dial` | `0x7B92580` | 4 | Enum 2 = `FOCUS_MODE_MENU_DIAL_AF_C` |
| `setting_menu_drive_mode` | `0x7B90D18` | 4 | Enum 1 = `DRIVE_MODE_CONT_SHOOTING`; not Hi/Hi+/Mid/Lo speed |
| `setting_time_shift` | `0x7B90E10` | 4 | 0 = `TIME_SHIFT_ON`, 1 = `TIME_SHIFT_OFF` |
| `spot_boost_shooting_mode` | `0x7C17530` | 4 | 0 = OFF, 1 = ON |
| `timeshift_prohibited_status` | `0x7C175B0` | 4 | 0 = NOT_PROHIBITED, 1 = PROHIBITED |
| `lens_information_pro_lens_type` | `0x7C1C5E8` | 4 | 0 = EMOUNT, 1 = AMOUNT, 2 = ARRI, 3 = COOKE, 4 = NONE, 5 = INVALID; not manufacturer proof |

Unknown enum values remain numeric with no label. The complete nine-field plan
is **97 bytes**. It requires fresh complete process maps, a unique consistent
Custom-LUT load bias and file identity, and cache coverage entirely within
ordinary private anonymous `rw-p` BSS (`00:00`, inode/offset zero). File-backed,
shared, device, named, out-of-BSS, malformed, missing or overlapping maps fail
closed. The earlier nine file-backed rows alone cannot authorize cache reads.

### Local single-shot protocol and exact outcome

The untracked [builder](<../tmp/live_lens_probe/make_probe.py>) generated the
[self-contained probe](<../tmp/live_lens_probe/probe_lens_oneshot.py>) from the
reviewed helper, ledger and [runtime](<../tmp/live_lens_probe/probe_runtime.py>).
The offline self-test verified all 91 ranges without opening SSH. Protocol tests
use a fake subprocess, not a camera. Neither temporary scripts nor raw/private
captures are committed.

The runtime permits one SSH launch, `ConnectTimeout=5`, and a **25-second total
host deadline**, including the complete installed regular-file hash. Before any
RAM read it checks process identity, complete maps, installed file SHA-256,
header and relocated PHT; the pinned image has no GNU build-ID note. Loaded header
and scoped executable proof bytes are compared before cache acquisition. This
still does not hash the entire loaded memory image. Exactly one process-start/
maps check precedes the entire nine-field batch and one follows it; start time
must remain unchanged and final maps must equal the pre-batch maps. There are
four total maps acquisitions across all protocol phases, not one per field.
These checks reduce identity/mapping races, **not** make changing cache values
atomic or prove lens continuity/freshness.

The single authorized Phase B launch returned:

- **`connection_timed_out_no_retry`**, after **5.047 seconds**.
- `ssh_attempts = 1`, `retry_allowed = false`, `camera_writes = false`.
- Captured stdout: **0 bytes**; SHA-256
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
- `full_live_image_identity_verified = false`; no live file hash, maps,
  instruction or cache validation completed in this attempt.

SSH work stopped immediately; **zero retries** were made. A timeout does not
establish that the camera was asleep. The generated probe is built and
self-tested for a future separately authorized attempt after wake-up; the
consumed exclusive attempt lock is deliberately retained. This is not permission
to reset the lock or rerun the current attempt.

### Observed, inferred, and still unknown

**Live observation:** connection timeout only; none of the nine AP values was
obtained. **Offline proof:** local stock/Custom-LUT layout and scoped-byte
identity, getter-derived BSS cache addresses, enum tables, bounded read planning
and fail-closed mocked protocol. **Stock CP inference:** existing fixture-based
Unicorn replays at `0xB2FC7C` (33-ms floor), `0x4509E8` (restriction masking,
including `0x4A`) and `0xAF70E4` (FocusWait/NextCapExclusion) remain model results,
not behavior measured for the attached lens.

The actual lens ID/name/version, current focus/drive/time-shift/boost state,
cache freshness, raw CP capability vector and effective burst limit all remain
**unknown**. No real-lens regression or minimal ID-filter candidate is warranted.
The [firmware builder](<../build_a9m3_lens_unlock.py>) is unchanged. No flashing,
camera file/partition/OSPI-NOR/settings/memory writes, `/dev/mem`, device-backed
MMIO reads, helper invocation or firmware deployment occurred.

The [RAM regression suite](<../tests/test_lens_ram_readonly.py>) reads the optional
extracted Custom-LUT ELF when present, otherwise reads only `/lib/appFw.so` from
the existing [Custom-LUT image](<../output/photo-look-experimental/0fb1801/nflasha15_photo_look.bin>)
through the existing offline ext2 parser. It never writes that image/directory.
Custom-LUT-dependent tests skip when optional assets are absent; protocol tests
skip when the untracked generated probe is absent. Asset-independent checks
continue. Missing optional assets are not treated as successful verification.

Final serial verification: **73/73 tests PASS, no skips**, across all eight
suites: core 16, archived cadence 3, AP/stage-2 6, wait-chain 13, sensor 3,
historical restoration 1, live-capture 12, RAM/protocol 19. The initial command
used the wrong directory for the root-level historical restoration suite; after
correcting that invocation, all eight suites were rerun serially and passed.
The read-only ext2 fallback was separately exercised and verified against both
pinned image hashes and all 91 proof ranges. A missing-assets simulation also
checks graceful optional skips without disabling independent checks.

## 17. Real lens C932: saved AP facts and offline CP regression

### Live observed facts — read-only one-shot AP RAM capture

This section records the later successful acquisition supplied to this offline
Stage 2, superseding the earlier timeout-only status and unknown lens identity
above. **No camera connection or acquisition was performed during this stage.**
The [sanitized snapshot](<../tests/lens_c932_snapshot.json>) records **1.516 s**,
`ssh_attempts=1`, `retry_allowed=false`, `camera_writes=false`, and
`snapshot_atomic=false`. These are saved observations, not a new live check.

| AP cache | ELF VA (before load bias) | Raw LE hex | Decoded value |
|---|---:|---|---|
| `current_lens_id` | `0x7C0FBA0` | `32c90000` | 51506 / `0xC932` |
| `current_lens_name` | `0x7C4AD18` | `53414d59414e472041462033356d6d2046322e38000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` | `SAMYANG AF 35mm F2.8` (65-byte NUL-padded cache) |
| `lens_version` | `0x7BA9290` | `03000900` | 589827 / `0x00090003` |
| `setting_focus_mode_menu_dial` | `0x7B92580` | `06000000` | 6 / `FOCUS_MODE_MENU_DIAL_MF` |
| `setting_menu_drive_mode` | `0x7B90D18` | `00000000` | 0 / `DRIVE_MODE_1_IMAGE_SHOOTING` |
| `setting_time_shift` | `0x7B90E10` | `01000000` | 1 / `TIME_SHIFT_OFF` (Pre-Capture OFF) |
| `spot_boost_shooting_mode` | `0x7C17530` | `00000000` | 0 / `SPOT_BOOST_SHOOTING_MODE_OFF` |
| `timeshift_prohibited_status` | `0x7C175B0` | `00000000` | 0 / `TIMESHIFT_PROHIBITED_STATUS_NOT_PROHIBITED` |
| `lens_information_pro_lens_type` | `0x7C1C5E8` | `05000000` | 5 / `LENS_INFORMATION_PRO_LENS_TYPE_INVALID` |

The recorded camera shell lacked `readlink`, `sha256sum`, `sha1sum`, `md5sum`,
`wc`, and `stat`. The protocol instead used an `ls -l /proc/$pid/exe` suffix
check, file size, ELF header, program-header table (PHT), and **70 loaded
executable scoped proof ranges**, backed by **91 offline proof ranges**. These
checks do not establish whole-file or whole-live-image identity:

- `loaded_scoped_instruction_identity_verified=true`;
- `full_live_image_identity_verified=false`;
- `installed_regular_file_identity_verified=false`;
- `cache_freshness_verified=false`, `cp_capability_vector=null`,
  `effective_burst_limit=null`.

The saved raw capture SHA-256 is
`d0db4cce3737b32f4be914c8a3f66b6f899d86ef1e778d158b39edb6e6c7728e`.
This identifies the historical raw capture; only its sanitized projection is
committed. The [protocol regression model](<../tests/lens_probe_protocol_fixture.py>)
requires an injected test transport and contains no executable SSH transport,
credentials or endpoint. The [RAM tests](<../tests/test_lens_ram_readonly.py>) now
construct a synthetic layout from stock AP bytes and sanitized metadata, without
private probes, backup images or optional-asset skips. The synthetic image is
explicitly not the real Custom-LUT image or proof of its full identity.

### Offline stock CP model inferences for C932 — not observed CP capabilities

The [real-ID suite](<../tests/test_lens_real_id_c932.py>) reruns the
[Unicorn model](<../tests/lens_c932_replay.py>) against pinned stock CP instructions
and native BK4 data. CP state, declared capability vectors, clock, OS, send and
timer service boundaries are synthetic. These results are **offline model
inferences**, not measured lens acknowledgements, AF-C rates or live CP values.

`0xB2FDD4` classification and the `0xB2FC7C` cadence predicate are orthogonal to
the `0x4509E8` command mask. Native archive `CX89601_CN2.bin`, parameter `0x300AF`,
feeds the cadence path; `0x4FAA14` selects `queued_sequencer_mode`:

| CP image/model | Classifier flag | Cadence predicate | Hi+ ms / queued mode | Hi ms / mode | Mid ms / mode | Lo ms / mode |
|---|---:|---:|---:|---:|---:|---:|
| Stock C932 | 1 | 0 | 33 / 1 | 33 / 1 | 66 / 1 | 200 / 1 |
| One-byte `cadence_only` | 1 | 1 | 8 / 2 | 33 / 1 | 66 / 1 | 200 / 1 |
| In-memory `mask_bypass_diagnostic` | 1 | 0 | 33 / 1 | 33 / 1 | 66 / 1 | 200 / 1 |

Archive defaults are not current camera NVRAM; synthetic category 4 is not an
AF-C enum, and queued mode 2 is not a measured physical burst rate.

With selector 0 and a full synthetic declaration vector, `0x4509E8` admits:

| Mask | Exact 32-byte hex | Admitted commands |
|---|---|---|
| Flagged, `0x450A70` | `ffffffffffffffff000c00000000000000000000000000000000000000000000` | 66: `1..64, 75, 76` |
| Non-flagged, `0x1233F18` | `ffffffffffffffffffefffff0704000000000000000000000000000000000000` | 99: `1..76, 78..99, 107` |

The exact **33 stripped commands** are **`65..74 (0x41..0x4A)`,
`78..99 (0x4E..0x63)`, and `107 (0x6B)`**, including **`0x4A` / 74**.
`cadence_only` retains the exact stock 66-command inventory. The in-memory
`0x450A3E: 10b1 -> 02e0` diagnostic admits the same 99 commands as Sony `0x1F73`
under this synthetic vector; it leaves `0xB2FDD4`, `0xB2FC7C`, `0xB2FE22` and
`0xB2FE6E` untouched and does not invent an undeclared command.

The modeled downstream chain is `0xB19B74 -> 0xAF70E4 ->
BLSequencerState_FocusWait (0x13B759C) -> 0xBB6B12 NextCapExclusion ->
0xB193CE -> 0xB18C32 -> 0xB1A238 -> 0xB2F860`:

| Declared capability hypothesis / control | Image | supported_4a | Opcode | exclusion_q8 | timer_arm | accepted_callbacks |
|---|---|---:|---|---:|---|---|
| A: C932 declares `0x4A` | Stock or `cadence_only` | 0 | `0x34` (52) | 8448 | `[[3, 1031, 12283263, 1]]` | `[]` |
| A: C932 declares `0x4A` | `mask_bypass_diagnostic` | 1 | `0x4A` (74) | 0 | `[]` | `[0]` |
| B: C932 does not declare `0x4A` | All three | 0 | `0x34` (52) | 8448 | `[[3, 1031, 12283263, 1]]` | `[]` |
| Low-capability Sony `0x1F73`, no `0x4A` | Stock safety control | 0 | `0x34` (52) | 8448 | `[[3, 1031, 12283263, 1]]` | `[]` |

Hypothesis B matches the low-capability Sony control across all returned wait
observations apart from lens ID. The filters at `0xB2FE22` and `0xB2FE6E` return
identical outputs across all three C932 images. Preserving these filters and
modeled fallback does **not** establish physical safety of bypassing a mask.

The [builder](<../build_a9m3_lens_unlock.py>) remains byte-for-byte unchanged,
`hardware_ready=false`, with stock default and only the acknowledged single-byte
`0xB2FC9C` cadence experiment (`0ed1 -> 0ee0`; changed byte at `0xB2FC9D`).
`mask_bypass_diagnostic` is not a builder profile and emits no firmware. **No
flashing, hardware promotion or unlock claim is warranted.**

### Explicit unknowns and recommended read-only next steps

- AP cache freshness is unverified; the saved cache batch is non-atomic and
  reflects MF/single-shot, not an AF-C/Hi+ workload.
- The raw CP-side E-mount UART declared capability bitmap has not been observed.
  In particular, whether this SAMYANG lens actually advertises `0x4A` is unknown;
  neither hypothesis is selected by the AP lens ID or name.
- Live CP `FocusWait`, `byte_1BD0D95`, `0x14AE248` and `0x1AA41C4` runtime values
  are unobserved, as are physical timing and effective burst limits.
- In a separately authorized future session, have the operator select AF-C and
  Hi+ and recapture the same bounded AP caches read-only, retaining raw bytes,
  scope/identity checks and non-atomic/freshness caveats. This offline stage does
  not change camera settings or authorize a new connection.
- Investigate existing read-only CP capability/log observation channels and
  passive UART evidence that can distinguish declared `0x4A` from masked support,
  without injecting commands, patching memory or deploying firmware. Correlate
  any future capability evidence with FocusWait and exclusion observations before
  considering a new candidate.

### Stage 2 final serial verification

**84 tests PASS, 0 failures, 0 errors, 0 skips**, run serially offline with the
existing adjacent `a9m3-looks-port` Python environment. The initial real-ID test
incorrectly assumed a 64-byte lens-name cache; the getter evidence specifies
65 bytes. After correcting that assertion and table annotation, all nine suites
were rerun from the beginning and passed:

| Suite | Tests |
|---|---:|
| [Core unlock](<../tests/test_a9m3_lens_unlock.py>) | 16 |
| [Historical cadence restoration](<../test_burst_cadence_candidate.py>) | 1 |
| [Archived cadence](<../tests/test_lens_archived_cadence.py>) | 3 |
| [Live capture](<../tests/test_lens_live_capture.py>) | 12 |
| [RAM/protocol](<../tests/test_lens_ram_readonly.py>) | 22 |
| [Real C932 ID](<../tests/test_lens_real_id_c932.py>) | 8 |
| [Sensor cadence](<../tests/test_lens_sensor_cadence.py>) | 3 |
| [Stage 2 boundaries](<../tests/test_lens_stage2_boundaries.py>) | 6 |
| [Wait chain](<../tests/test_lens_wait_chain.py>) | 13 |
