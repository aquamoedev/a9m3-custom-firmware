# Historical read-only AP probes and the real C932 snapshot

[Executive index](<../lens-burst-unlock-analysis.md>)

## 15. Read-only SSH observation: partial capture, not a lens handshake

Observation date: **2026-12-02**, local timezone Asia/Hong_Kong. Work started
from `exp/lens-unlock` at `bf24a52`. Key authentication on port **2222** succeeded.
The client passed the configured key pathname to OpenSSH; private-key contents
were never printed or copied. This differs from the earlier unsuccessful port-22
attempts. The forced shell requires commands on standard input, as documented in
[SSH persistence](<../04-ssh-persistence.md#L92-L109>).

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
in [the capture regression](<../../tests/test_lens_live_capture.py>), which contains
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

The new [offline capture summarizer](<../../tests/lens_live_capture.py>) projects only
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

The full local official [AP library](<../../../unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/appFw.so>) was rehashed to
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

The [offline summarizer](<../../tests/lens_live_capture.py>) now accepts the shot-2
markers and compares ELF header windows without granting memory-read authority.
The [sanitized regression suite](<../../tests/test_lens_live_capture.py>) adds six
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
[builder](<../../build_a9m3_lens_unlock.py>) and firmware payloads are unchanged.
There was no flashing, camera file/settings write, memory write, or device-memory
read. A future acquisition needs a separately reviewed identity/layout plan for
the actual running image and independently proven ordinary-RAM field provenance;
the stock layout alone cannot satisfy that prerequisite.

## 15. AP RAM cache proof and one-shot Phase B (2026-12-03)

### Offline identity and bounded cache provenance

The [read-only planner/decoder](<../../tests/lens_ram_readonly.py>) and
[proof ledger](<../../tests/lens_ram_readonly_evidence.json>) verify the complete stock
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

The untracked [builder](<../../tmp/live_lens_probe/make_probe.py>) generated the
[self-contained probe](<../../tmp/live_lens_probe/probe_lens_oneshot.py>) from the
reviewed helper, ledger and [runtime](<../../tmp/live_lens_probe/probe_runtime.py>).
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
The [firmware builder](<../../build_a9m3_lens_unlock.py>) is unchanged. No flashing,
camera file/partition/OSPI-NOR/settings/memory writes, `/dev/mem`, device-backed
MMIO reads, helper invocation or firmware deployment occurred.

The [RAM regression suite](<../../tests/test_lens_ram_readonly.py>) reads the optional
extracted Custom-LUT ELF when present, otherwise reads only `/lib/appFw.so` from
the existing [Custom-LUT image](<../../output/photo-look-experimental/0fb1801/nflasha15_photo_look.bin>)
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
The [sanitized snapshot](<../../tests/lens_c932_snapshot.json>) records **1.516 s**,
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
committed. The [protocol regression model](<../../tests/lens_probe_protocol_fixture.py>)
requires an injected test transport and contains no executable SSH transport,
credentials or endpoint. The [RAM tests](<../../tests/test_lens_ram_readonly.py>) now
construct a synthetic layout from stock AP bytes and sanitized metadata, without
private probes, backup images or optional-asset skips. The synthetic image is
explicitly not the real Custom-LUT image or proof of its full identity.

### Offline stock CP model inferences for C932 — not observed CP capabilities

The [real-ID suite](<../../tests/test_lens_real_id_c932.py>) reruns the
[Unicorn model](<../../tests/lens_c932_replay.py>) against pinned stock CP instructions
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

The [builder](<../../build_a9m3_lens_unlock.py>) remains byte-for-byte unchanged,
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
| [Core unlock](<../../tests/test_a9m3_lens_unlock.py>) | 16 |
| [Historical cadence restoration](<../../test_burst_cadence_candidate.py>) | 1 |
| [Archived cadence](<../../tests/test_lens_archived_cadence.py>) | 3 |
| [Live capture](<../../tests/test_lens_live_capture.py>) | 12 |
| [RAM/protocol](<../../tests/test_lens_ram_readonly.py>) | 22 |
| [Real C932 ID](<../../tests/test_lens_real_id_c932.py>) | 8 |
| [Sensor cadence](<../../tests/test_lens_sensor_cadence.py>) | 3 |
| [Stage 2 boundaries](<../../tests/test_lens_stage2_boundaries.py>) | 6 |
| [Wait chain](<../../tests/test_lens_wait_chain.py>) | 13 |

### Second saved C932 capture: AF-C and continuous drive (offline Session 2)

The already-completed second read-only capture returned `status=captured` in
**1.719 s**, with `ssh_attempts=1`, `retry_allowed=false`, and `camera_writes=false`.
This session made **no connection or new acquisition**. The operator reported
**AF-C + Hi+**; the AP cache independently records AF-C and continuous drive,
not the Hi+ speed tier. The [sanitized AF-C/continuous fixture](<../../tests/lens_c932_afc_cont_snapshot.json>)
was exported offline after checking the saved raw capture SHA-256:

`a09332e2050c457d0bb035dedf91e03dd5a8d9f203403e2bfeb7edc198899346`

All nine `END_CACHE_0..8` framed values were extracted from those exact bytes and
re-decoded with the evidence-backed decoder; the result equals the saved private
report. Only allowlisted facts are exported, not private transport metadata.
The captured ELF header/program-header table also matches the sanitized layout.

| AP cache | Exact raw little-endian hex / bytes | Decoded value | Versus MF/single-shot |
|---|---|---|---|
| `current_lens_id` | `32c90000` | 51506 / `0xC932` | Unchanged |
| `current_lens_name` | ASCII `SAMYANG AF 35mm F2.8` + 45 NUL bytes (65 bytes total) | `SAMYANG AF 35mm F2.8` | Unchanged |
| `lens_version` | `03000900` | 589827 / `0x00090003` | Unchanged |
| `setting_focus_mode_menu_dial` | `02000000` | 2 / `FOCUS_MODE_MENU_DIAL_AF_C` | `06000000`, 6 / `FOCUS_MODE_MENU_DIAL_MF` -> 2 |
| `setting_menu_drive_mode` | `01000000` | 1 / `DRIVE_MODE_CONT_SHOOTING` | `00000000`, 0 / `DRIVE_MODE_1_IMAGE_SHOOTING` -> 1 |
| `setting_time_shift` | `01000000` | 1 / `TIME_SHIFT_OFF` | Unchanged |
| `spot_boost_shooting_mode` | `00000000` | 0 / `SPOT_BOOST_SHOOTING_MODE_OFF` | Unchanged |
| `timeshift_prohibited_status` | `00000000` | 0 / `TIMESHIFT_PROHIBITED_STATUS_NOT_PROHIBITED` | Unchanged |
| `lens_information_pro_lens_type` | `05000000` | 5 / `LENS_INFORMATION_PRO_LENS_TYPE_INVALID` | Unchanged |

Compared with the [first sanitized capture](<../../tests/lens_c932_snapshot.json>),
**only focus and drive changed**; the other seven raw fields are byte-for-byte
identical. This establishes that those two caches updated between captures,
not that the seven unchanged fields are fresh or that either batch was atomic.
The earlier MF/single-shot-only limitation above is historical, not the current
inventory of saved observations.

The [C932 regressions](<../../tests/test_lens_real_id_c932.py>) feed each decoded
focus enum into the existing stock-hash-pinned `FocusAP` Unicorn helper in the
[stage-2 suite](<../../tests/test_lens_stage2_boundaries.py>). Stock AP instructions
at `0x330ADF4` produce still-focus message byte 8 as **AP 2 -> CP still AF mode 3**,
versus **AP 6 -> CP 0** for the earlier MF capture. Still shooting, change=0 and
spot=0 are controlled replay inputs. This is **offline stock-AP instruction
replay of observed AP enums**, not observation of a live CP message or CP state.

Evidence boundaries remain explicit:

- `DRIVE_MODE_CONT_SHOOTING=1` does **not** independently distinguish **Hi+ from
  Hi/Mid/Lo**. `operator_reported_mode="AF-C + Hi+"` is separate from AP evidence;
  `ap_cache_distinguishes_hiplus_tier=false`.
- `snapshot_atomic=false` and `cache_freshness_verified=false`; freshness of the
  seven unchanged caches remains unverified.
- `loaded_scoped_instruction_identity_verified=true` covers 70 executable ranges
  from 91 offline proof ranges. `full_live_image_identity_verified=false` and
  `installed_regular_file_identity_verified=false` remain unchanged.
- `cp_capability_vector=null`, including whether C932 declares `0x4A`, and
  `effective_burst_limit=null`. No physical burst rate, CP response or safety
  conclusion follows from this differential observation.
- The builder is untouched and `hardware_ready=false`; this session creates no
  firmware and authorizes no live follow-up.

Session 2 adds three C932 tests (11 total); the current ten-suite serial result
is recorded in the [lean index](<../lens-burst-unlock-analysis.md>). Historical
verification totals above remain unchanged.

### Third saved C932 capture: AF-C + H (Hi), expanded AP caches

The [self-contained RAM evidence](<../../tests/lens_ram_readonly_evidence.json>)
extends the read-only probe from **9 caches / 97 bytes / 91 proof ranges** to
**15 caches / 121 bytes / 162 stock==Custom-LUT proof ranges**. The expanded
probe's recorded offline self-tests passed **9/9**; this is separate from the
repository regression totals below. Six newly proved caches are each **4 bytes**:

| AP cache | Property ID | Getter / RAM address | Capture #3 value |
|---|---|---|---|
| `setting_drive_mode_cont_shooting` | `0x851` | `0x28579BC` / `0x7B96CD0` | 1 / `HI` |
| `setting_drive_mode_cont_shooting_limited` | `0x852` | `0x28579E4` / `0x7B96CF8` | 2 / `LOW` |
| `setting_drive_mode_dial_hi_plus_in_electric_shutter` | `0x596` | Evidence-backed 4-byte cache | 0 / 120 fps setting |
| `setting_drive_mode_dial_hi_in_electric_shutter` | `0x597` | Evidence-backed 4-byte cache | 0 / 30 fps setting |
| `setting_drive_mode_dial_mid_in_electric_shutter` | `0x598` | Evidence-backed 4-byte cache | 2 / 15 fps setting |
| `setting_drive_mode_dial_lo_in_electric_shutter` | `0x599` | Evidence-backed 4-byte cache | 4 / 5 fps setting |

The already-completed third live read-only capture, operator-reported **AF-C +
H (Hi)**, is preserved in the [sanitized Hi fixture](<../../tests/lens_c932_afc_hi_snapshot.json>).
It completed in **2.141 s**, with `ssh_attempts=1`, `retry_allowed=false`,
`camera_writes=false`, and raw SHA-256 (`raw_capture_sha256` in the fixture):

`c1017bd846184c6e01805f64c3a38477fbdd844718a6c49016fad20869e57259`

All **nine original caches match capture #2 (AF-C + Hi+) verbatim**. Against
capture #1 (MF + single), exactly the same two caches differ:
`setting_focus_mode_menu_dial` is 2 / `FOCUS_MODE_MENU_DIAL_AF_C`, and
`setting_menu_drive_mode` is 1 / `DRIVE_MODE_CONT_SHOOTING`. The seven other
original raw fields remain identical. The new continuous-shooting cache records
`HI`; unlike the generic drive cache, it distinguishes the configured tier.

Boundaries remain strict:

- Captures #1 and #2 **did not probe the six new caches**. There is therefore
  **no live Hi+ -> Hi differential** for those caches, including the limited cache.
- The limited and four electronic-shutter dial caches are **AP settings**, not
  measured physical sensor cadence, not proof of a lens-dependent effective FPS
  cap, and not CP capability observations. Enum fps labels are settings only.
- `loaded_scoped_instruction_identity_verified=true` covers **123 loaded
  instruction ranges** from 162 offline proofs; `full_live_image_identity_verified=false`
  and `installed_regular_file_identity_verified=false` remain explicit.
- `snapshot_atomic=false`, `cache_freshness_verified=false`,
  `cp_capability_vector=null`, and `effective_burst_limit=null`; unchanged cache
  bytes do not establish freshness or an atomic camera state.
- This documentation/verification session is **entirely offline**, with no SSH,
  camera access, network operations, or new acquisition. Transport counts above
  describe saved historical evidence only. The builder remains unchanged with
  `hardware_ready=false`; no firmware is produced or live follow-up authorized.

The updated RAM/protocol and C932 suites contain **26** and **14** tests. All ten
suites were rerun serially after documentation edits: **106/106 PASS, 0 failures,
0 errors, 0 skips**. Historical checkpoints above retain their original totals.


### Fourth saved C932 capture: AF-C + Hi+ (15-cache differential)

For operator-reported **AF-C + Hi+**, the saved authoritative probe
report recorded `status=captured`, **2.234 s**, **15 caches / 121 bytes**, and
**162 stock==Custom-LUT proof ranges** (123 loaded scoped instruction ranges).
The later summary's `status=error` / `AssertionError` is a post-processing error,
not the probe outcome. Its raw cache bytes decode to the successful report's
values. The [sanitized fourth fixture](<../../tests/lens_c932_afc_hiplus_15cache_snapshot.json>)
uses the same schema as capture #3: `raw_fields_hex` holds all 15 exact raw values,
`decoded` holds the reported `cached_values`, and `raw_capture_sha256` stores
this recorded raw digest (`raw_sha256` in the source report):

`e79bcc482e280777876f1d2c27e9c1144ed06b455d70b7c147831f5a88500851`

Against [capture #3, AF-C + Hi](<../../tests/lens_c932_afc_hi_snapshot.json>),
**exactly 1 of 15 caches changed**:

| AP cache (count) | Capture #3: Hi | Capture #4: Hi+ | Differential |
|---|---|---|---|
| `setting_drive_mode_cont_shooting` (1), ID `0x851`, RAM VA `0x7B96CD0` | `01000000`, 1 / `DRIVE_MODE_CONT_SHOOTING_OPTION_HI` | `00000000`, 0 / `DRIVE_MODE_CONT_SHOOTING_OPTION_HI_PLUS` | Only changed cache |
| `setting_drive_mode_cont_shooting_limited` (1) | `02000000`, 2 / LOW | Identical | Unchanged |
| `setting_drive_mode_dial_hi_plus_in_electric_shutter` (1) | `00000000`, 0 / 120 shots/sec | Identical | Unchanged |
| `setting_drive_mode_dial_hi_in_electric_shutter` (1) | `00000000`, 0 / 30 shots/sec | Identical | Unchanged |
| `setting_drive_mode_dial_mid_in_electric_shutter` (1) | `02000000`, 2 / 15 shots/sec | Identical | Unchanged |
| `setting_drive_mode_dial_lo_in_electric_shutter` (1) | `04000000`, 4 / 5 shots/sec | Identical | Unchanged |
| Original lens ID/name/version, focus, drive, time-shift, boost, prohibited status, pro-lens type (9) | Capture #2 bytes | Identical to captures #2 and #3 | All nine unchanged |

**Evidence boundaries:** this is a live AP tier-setting differential, not measured
physical sensor cadence, a lens-dependent effective burst cap, or a CP capability
vector. The four shots/sec values are setting enum labels, not measured rates.
Limited LOW remaining unchanged in both Hi and Hi+ does **not** by itself prove
whether limited mode is active or lens-driven. `cache_freshness_verified=false`,
`snapshot_atomic=false`, `cp_capability_vector=null`, and `effective_burst_limit=null`.
`loaded_scoped_instruction_identity_verified=true` does not extend to whole-image
or installed-file identity: both corresponding verification flags remain false.

Historical transport metadata is `ssh_attempts=1`, `retry_allowed=false`,
`camera_writes=false`; this task made **zero SSH, camera, or network accesses**.
Only sanitized allowlisted facts are committed: no IP/MAC addresses, private host
paths, serials, keys, or raw ASLR load bias. The builder is unchanged and remains
`hardware_ready=false`; no new live authorization or deployment is implied.

Four additional C932 regressions pin the metadata, exact 1-of-15 raw/decoded
change, nine-field equality with capture #2, and evidence boundaries. Fixture
hygiene also covers capture #4. The C932 suite now has **18 tests**; all ten suites
pass serially: **110/110 PASS, 0 failures, 0 errors, 0 skips**. Prior checkpoints
above retain their historical totals.
