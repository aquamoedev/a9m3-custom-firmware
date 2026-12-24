# Legacy V2 patch audit (official ILCE-9M3 4.00)

Stock CP SHA-256: `5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe`.

All 24 expected byte sequences match stock. Matching bytes alone do not prove safety.
These are **withdrawn historical replacements**, not a recommended patch recipe.
See the [mechanism and risk audit](<lens-burst-unlock-analysis.md>).
IDA also decoded every site after correcting ARM architecture metadata; its
8-byte MOVW/MOVT macro at rows 1–2 combines two real 4-byte instructions. The
instruction-boundary column here uses Capstone's actual Thumb-2 instructions,
not the size of that IDA display macro.

| # | VA | Stock bytes | Legacy replacement | Stock instruction(s) |
|---|---|---|---|---|
| 1 | `0x00b2fde0` | `4af24062` | `704700bf` | `movw r2, #0xa640` |
| 2 | `0x00b2fe16` | `41f22830` | `00207047` | `movw r0, #0x1328` |
| 3 | `0x00b288ba` | `38bf` | `00bf` | `it lo` |
| 4 | `0x00b28820` | `3d20` | `2ae0` | `movs r0, #0x3d` |
| 5 | `0x00b2e8f4` | `48bf` | `00bf` | `it mi` |
| 6 | `0x00b28a7e` | `43d4` | `43e0` | `bmi #0xb28b08` |
| 7 | `0x00b28b1c` | `16d1` | `00bf` | `bne #0xb28b4c` |
| 8 | `0x00b28b3e` | `18bf082118bf201d` | `00bf082100bf201d` | `it ne; movne r1, #8; it ne; addne r0, r4, #4` |
| 9 | `0x00b28b8a` | `0ed1` | `0ee0` | `bne #0xb28baa` |
| 10 | `0x00b28bf0` | `21d5` | `00bf` | `bpl #0xb28c36` |
| 11 | `0x00b28c38` | `13d5` | `00bf` | `bpl #0xb28c62` |
| 12 | `0x00b28c64` | `03d5` | `00bf` | `bpl #0xb28c6e` |
| 13 | `0x00b28c7c` | `48bf` | `00bf` | `it mi` |
| 14 | `0x00b28ca8` | `02dc` | `00bf` | `bgt #0xb28cb0` |
| 15 | `0x00b28cda` | `05d5` | `00bf` | `bpl #0xb28ce8` |
| 16 | `0x00b28d2c` | `0dd0` | `00bf` | `beq #0xb28d4a` |
| 17 | `0x00b28d4c` | `03d5` | `00bf` | `bpl #0xb28d56` |
| 18 | `0x00b28982` | `c0f3c010` | `01207047` | `ubfx r0, r0, #7, #1` |
| 19 | `0x00b2f0ba` | `03db` | `03e0` | `blt #0xb2f0c4` |
| 20 | `0x00b2f0e8` | `c0f3c100` | `032080bd` | `ubfx r0, r0, #3, #2` |
| 21 | `0x0045060e` | `b8bf1946` | `00bf00bf` | `it lt; movlt r1, r3` |
| 22 | `0x00b2892e` | `90f86b01` | `01207047` | `ldrb.w r0, [r0, #0x16b]` |
| 23 | `0x00b2e13c` | `c80604d5` | `00bf00bf` | `lsls r0, r1, #0x1b; bpl #0xb2e14a` |
| 24 | `0x00b2e1dc` | `c80605d4` | `00bf05e0` | `lsls r0, r1, #0x1b; bmi #0xb2e1ec` |
