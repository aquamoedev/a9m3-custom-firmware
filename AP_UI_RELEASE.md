# AP-only LUT UI correction (ILCE-9M3 4.00)

Base: `19916d6` on `research/photo-look-apply`. Offline work only: no camera access, fastboot, flashing, or lens-unlock. `native/a9clut/cp` and `native/a9csnd` are unchanged.

## Root causes and fixes

1. **scr7246 manager/file scrolling:** native presenters `0x23EA13C` / `0x23E6B78` use absolute row indices into 0x990-byte records. Six is the viewport height, not a sliding row buffer. Populate all 16 LUT rows / all bounded SD candidates, retain the absolute cursor, keep viewport six, and clear unused visible file rows. This prevents native `User7` and subsequent stock labels from leaking after scrolling.
2. **C6 ST icons:** No4 builder `0x1C87650` takes the icon path whenever the first option icon is valid. Both option icon words are now `0xFFFFFFFF`, selecting the native label path. Off uses the existing localized `0x0200A00F`; slot labels are `1` through `16`. Native row inhibit/highlight remain intact.
3. **C7 stale editor and layout:** private controls changed without repainting the actual native presenter/view; A7M4 hitbox names were also confused with A9M3 view-entry indices. Use A9 view indices, update the native eight-value widget, move those eight landscape cells left and Strength to the far right, and flush the bound live view after each input. Native parameter names remain localized. Reset restores authored defaults (zero deltas) and 100% Strength; OK retains the existing asynchronous save path; Back/MENU restore the entry snapshot and queue preview. C6 receives the eight-value summary.

## Stock ABI findings

- **Five, not six, presenter pointers:** `0x1F34D04` initializes exactly five contiguous entries at `0x7358DA0..0x7358DC0`. `0x1E2D0C4` loads with `LDR [base,Wslot,SXTW#3]`. Controllers use `0x7358DC8 + slot*0x5000` (`0x1E292D4`). The former six-slot bound incorrectly admitted the first controller vtable as presenter slot 5. This is not a per-slot `ctrl-0x28` field. Reject slot 5 and misaligned/out-of-range addresses.
- Common widget geometry is **x/y/w/h at +0x18/+0x1C/+0x20/+0x24**, verified by `0x1944A9C` and `0x19873B8`, not the previously assumed +0x1C onward. Store and restore original geometry for reuse of the same view in stock Creative Look.
- `view_gauge_vertical` parameter begins at object+472. Native ruler/marker methods are `0x1944EFC`, `0x1944FB8`, `0x194516C`. Keep mode 2's native 0..9 range for ten Strength steps. A scoped ruler-image call hook crops off its numeric legend and draws two native `view_string` children, `100%` and `10%`. The shared four-mode gauge table and other gauges are not modified. Child widgets are released before the native gauge destructor. Allocation failure falls back to the stock ruler.
- Native image source offsets are parameter +0x34/+0x36; +0x30/+0x32 are sprite-local coordinates. Native string construction/initialization/render/destruction use `0x19869E8`, `0x198669C`, `0x19873B8`, `0x1987328`; parameter initialization uses `0x192E658`.
- Three C7-only option lookup calls use a safe ST background index while the private editor is active; LUT row16 must never index Sony's fixed native style arrays. Inactive pages use the original lookup.
- The separately shipped `A9CLUT_NATIVE_SCALARS` profile retains its legacy textual presenter and key layout.

## Verification

Run serially with the Python environment containing Unicorn/pyelftools:

```text
python -B tests/run_ap_ui_release.py output/research/photo-look-components/<commit>
```

The runner captures logs and a JSON summary and stops on any failure. It covers:

- actual stock list, C6 builder, C7 controller/presenter instructions;
- five distinct presenter/view slots and rejection of slot5/misalignment;
- geometry decoded from stock C7 layout records, far-right Strength, same-view stock restoration;
- nine values/highlights, range endpoints/arrows, +/- event deduplication, Reset, Back/MENU restoration, C6 summary;
- native ruler/marker math at all ten strengths, percentage text parameters, portrait reverse-axis math, non-C7 isolation and widget lifecycle;
- AP, combined/a9csnd, slot manager, selector identity/OK-back, authored EVF and ten-step EVF, unified EVF/photo, boot MMU, host/CP/UXC/native-storage/loader coverage, and legacy native-controls compatibility.

**Scope:** Unicorn executes stock instructions with explicit model/resource/graphics boundaries. These tests are not a full UXEngine raster render or a camera screenshot comparison. No hardware validation of this UI release is claimed.

## CP invariant and packaging

The CP member must be byte-identical to `a0eb855`:

- SHA-256: `32d4395e125b421913316fadd834719fbc13016cc2bdbd9e0c15f32790b55a1c`
- BUILD_ID: `8297acd13001a7bcc79b83b643d14a11`

The AP identity audit checks the matching embedded ID. The packager verifies the actual prior and new CP bytes, not just their manifest IDs. For an already installed matching CP, package **only nflasha15**:

```text
python3 -B tools/package_selector_ap.py <full-commit> --reuse-cp a0eb855
```

This works on ordinary offline files through libext2fs/debugfs. It validates all 68 resource readbacks, appFw readback, preserved partition suffix and final length, then runs `e2fsck -fn` on the final full-partition file. Output includes `images.json`, `component-manifest.json`, `SHA256SUMS.txt`, and `e2fsck-fn.log`. No physical NOR or CP staging image is required in this AP-only release. Existing `a0eb855`, `54c2fb1`, live/pre-CLUT backups remain untouched.
