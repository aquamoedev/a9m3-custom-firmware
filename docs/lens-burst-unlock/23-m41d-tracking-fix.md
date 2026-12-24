# M4-1D tracking-preserving fix

## Observed failure

The previous `route2-l1-e1-c5r-p1-m41d` image sent AF-C priority Balanced (`Sync+0x848 == 2`) into native M=4. That path emits the M4 command chain, but it does not enter the ordinary `0x34` tracking producer. The lens can receive movement work while the native AF producer does not publish fresh focus-slot metadata. This matches a burst whose focus marks stay at one position.

## Fixed routing

The new builder is `tools/build_lens_afc_route2_m41d_fix.py`.

- AF priority `0` keeps Mode 1, E1, C5R and the native `0x34` tracking path.
- Balanced priority `2` also keeps Mode 1 and the native `0x34` tracking path.
- Release priority `1` alone enters the M4-1D fast branch.
- AF and Balanced receive the narrow P1H HOLD shortcut only for a fresh zero-step request with empty in-flight state, invalid Q slots and a 4,000 to 33,484 tick window.
- The M4-1D guard now accepts only cadence values `8` and `16`, corresponding to the 120 and 60 paths used by this image.

The M4-1D stubs moved to the blank RX tail after the HOLD block. The old P1/M4-1D image stays unchanged.

## Offline artifact

The assembled verification package is under `build/af23-m41d-fix/90632c7-m41d-fix`.

- Overlay SHA-256 `6955426abb889ca2d527cc74c2d83e0cef39cdd66caca28021287bdf4b4c6c34`
- Image size `20,872,312` bytes
- Differences from C5R in OSPI sectors `0x00211000`, `0x00B8A000` and `0x00BEE000`
- Rollback sectors for C5R, E1, L1, Route 2 and 90632c7 are included beside the image

## Verification

`tests/test_lens_afc_route2_m41d_fix.py` passes 4/4. It checks deterministic bytes and hash, Mode 1 selection for AF and Balanced, the Release-only M4 branch, cadence rejection, and the fixed-sector set.

The artifact remains an offline candidate. No physical exposure-rate, lens MCU acknowledgement, mechanical response or image sharpness measurement is included in this repository result.
