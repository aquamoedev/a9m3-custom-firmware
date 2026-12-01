# Milestone 1 — SOLID MMU retention baseline

## Scope

Preserve the user's RTOS mapping fix and relocated first-page boot wrapper. No new EVF/photo consumers or research inline protocol are installed. No camera, SSH, flash tool, physical NOR write or live readback is used during this build/validation.

- SLACK: `0x00108F20..0x00109000`, 224-byte capacity, current linked use 152 bytes.
- CLUT_RW: VA/PA `0x0010A000`, six 4 KiB pages, native flags 12 (XN).
- CLUT_RX: VA `0x00110000`, 24 pages, native flags 15 (executable); PA `0x00110000` in DRAM mode and `0xD0208000` in XIP mode selected by byte `0x03E42000`.
- `0x00670AAC/0x00670AC0`: change SOLID unmap upper bound from `0x00128000` to `0x0010A000`.
- `0x0115114C`: BOOT size changes from `0x20000` to `0x2000`, retaining original BOOT VA/PA and avoiding remapping the CLUT RX/RW pages.
- Patcher verifies original bytes before replacing all three four-byte fields; component build ID covers the rendered CP image including these changes.

## Verification boundaries

The page-table test executes original early table construction, the installed post-MMU init hook, selected SOLID MMU initialization and heap mapping code. It explicitly supplies BSS clearing and L1/L2 alias copies and skips physical MMU enable/cache behavior and intermediate startup functions. It is not a continuous hardware boot simulation.

An immutable snapshot captures the early page tables. Both DRAM and XIP modes must retain all six RW and 24 executable RX descriptors after the selected SOLID and heap stages. The test also reverts only the twelve retention-patch bytes in memory: all 24 RX pages must become XN after SOLID in that negative control. This establishes the observed mapping regression, not independent proof that it was the sole cause of either historical red-LED incident.

Loader coverage replays the archived EXBL item-5 read requests without hardware access. CP tests explicitly cover both mode-byte values and enforce the new 224-byte SLACK limit while permitting archived ELFs at the former address. Selector tests derive the displayed identity from the actual paired CP rather than the old hard-coded prefix.

The combined suite previously used obsolete inline synchronous replies. Its test-only transport now executes the built CP and delivers its real response via the AP asynchronous receiver. Native refresh, OSAL queue/source/length and scheduling remain fixtures. MENU restore and save-receipt scenarios are updated to the existing queued restoration contract; selected slot/strength are independently read from CP. No product UI or IPC behavior is changed to satisfy these tests.

## Release procedure

Build from the committed source using `build_a9m3_combined.build_all(..., source_commit=...)`; run the six requested suites; use the existing offline filesystem packager. AP must be paired with the new CP ID. `cp/cpapp-b.bin` is the CP component for an externally approved physical OSPI-NOR procedure. A packaged partition-8 file is FAT staging only and is not equivalent to that procedure.

Actual cold boot, EVF pixels, capture, JPEG write and gallery require separate camera acceptance. The output remains experimental until that acceptance; do not describe these offline passes as a verified physical boot.
