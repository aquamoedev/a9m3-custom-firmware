# CP gates, cadence, and AP-to-CP AF mode mapping

[Executive index](<../lens-burst-unlock-analysis.md>)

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
| [Official CP](<../../../unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin>) | 20,872,312 | `5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe` |
| [Official AP](<../../../unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so>) | 97,216,960 | `81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d` |

CP VA = file offset + `0x108000`. AP addresses below are ELF virtual addresses,
not the older report's Ghidra `+0x100000` display coordinates. AP's first PT_LOAD
has file offset equal to VA; its second has a `0x10000` difference.

The [CP IDA database](<../../output/cpapp_ida.elf.i64>) mapped CP bytes were compared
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
[CP observations](<../../output/a9m3-lens-unlock-research/cp-ida-observations.json>) and
[AP observations](<../../output/a9m3-lens-unlock-research/ap-ida-observations.json>).
These local artifacts are not committed firmware. Small reproducible source
assertions and the address/byte ledger are committed instead.

## 2. Audit of the previous claims

All **24** original V2 expected sequences match official stock. Exact sites and
replacements are listed in the [legacy site ledger](<../lens-burst-legacy-sites.md>).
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

The [older report](<../../../af_doc/REPORT.md>) is a useful hypothesis inventory, not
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

The [restoration regression](<../../test_burst_cadence_candidate.py>) reconstructs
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
[archived cadence suite](<../../tests/test_lens_archived_cadence.py>) executes those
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

See the [build manifest](<../../output/a9m3-lens-unlock-offline-20261202/build-manifest.json>).
The [logical CP](<../../output/a9m3-lens-unlock-offline-20261202/cpapp-b.bin>) and
[swapped payload](<../../output/a9m3-lens-unlock-offline-20261202/cpapp-b.ospi-bswap16.bin>)
are retained only as offline experimental outputs, not committed binaries.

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
The [AP boundary suite](<../../tests/test_lens_stage2_boundaries.py>) parses ELF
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

[Back to executive index](<../lens-burst-unlock-analysis.md>)
