#ifndef A9CLUT_ABI_H
#define A9CLUT_ABI_H

#include <stdint.h>

/* ============================================================================
 * Sony A9M3 (ILCE-9M3, Official Firmware 4.00) Unified Custom-LUT ABI Map
 * Verified via IDA MCP + Capstone against stock appFw.so & cpapp-b.bin.
 * Coexists cleanly with a9csnd (custom shutter sounds); exp/lens-unlock excluded.
 * ============================================================================ */

/* ---------- 1. AP (appFw.so, AArch64 PIE) Virtual & File Layout ---------- */
/* a9csnd owns 0x09580000..0x095B0000 (RX 0x09580000, rela 0x09590000,
 * PHDR 0x09598000, RW 0x095A0000..0x095B0000). a9clut sits directly above. */
#define A9CLUT_AP_RX_VADDR          0x095B0000ULL
#define A9CLUT_AP_RX_SIZE           0x00030000ULL /* 192 KiB */
#define A9CLUT_AP_RX_FOFF           0x05CF0000ULL
#define A9CLUT_AP_RW_VADDR          0x095E0000ULL
#define A9CLUT_AP_RW_SIZE           0x00010000ULL /* 64 KiB */
#define A9CLUT_AP_RW_FOFF           0x05D20000ULL

/* AP Color/Tone menu table (Color/Tone screen rows 0..6 stock, row 7+ zero) */
#define A9CLUT_AP_COLOR_SCREEN_TBL  0x049B4EE0ULL
#define A9CLUT_AP_COLOR_ROW7_ADDR   0x049B4F98ULL
#define A9CLUT_AP_MENU_MAX_CMP      0x01C9C864ULL /* cmp w1, #0x2EA (stock) */
#define A9CLUT_AP_CL_MENU_DESC      0x0532F770ULL /* stock Creative Look desc */

/* AP Menu IDs (strictly after a9csnd 0x59E..0x5A2; cmp w1, #0x5A6) */
#define A9CLUT_MENU_SUBPAGE         0x5A3u /* Custom Photo Look subpage (Color/Tone Row 7) */
#define A9CLUT_MENU_SELECT_LOOK     0x5A4u /* Select / Adjust Custom Look (0xC6 -> 0xC7) */
#define A9CLUT_MENU_IMPORT_EDIT     0x5A5u /* Import / Manage Custom Looks (0x156 16 slots) */
#define A9CLUT_MENU_DELETE_ALL      0x5A6u /* Delete All Custom Looks (0x161 confirm) */
#define A9CLUT_COLOR_T5_GROUP       0x389u /* Verified T5 value for Color/Tone (0x1c2..0x1ca) */
#define A9CLUT_COLOR_T7_SCREEN      0x014u /* Verified T7 screen index (20) for 0x049B4EE0 */

/* AP UXC text IDs (strictly after a9csnd 0x0200AB44..0x0200AB5D; keep even count!) */
#define A9CLUT_TXT_BASE             0x0200AB5Eu
#define A9CLUT_TXT_SUBPAGE_TITLE    0x0200AB5Eu /* Custom Photo LUT / 自定义照片色彩 */
#define A9CLUT_TXT_SUBPAGE_DESC     0x0200AB5Fu
#define A9CLUT_TXT_SELECT_TITLE     0x0200AB60u /* Select / Adjust LUT / 选择/微调色彩 */
#define A9CLUT_TXT_SELECT_DESC      0x0200AB61u
#define A9CLUT_TXT_IMPORT_TITLE     0x0200AB62u /* Import / Manage LUT / 导入/管理色彩 */
#define A9CLUT_TXT_IMPORT_DESC      0x0200AB63u
#define A9CLUT_TXT_DELALL_TITLE     0x0200AB64u /* Delete All Custom LUTs / 删除所有色彩 */
#define A9CLUT_TXT_DELALL_DESC      0x0200AB65u
#define A9CLUT_TXT_STRENGTH         0x0200AB66u /* Effect Strength / 效果强度 */
#define A9CLUT_TXT_DELALL_PROMPT    0x0200AB67u /* Delete all imported photo LUTs? */
#define A9CLUT_TXT_CONFIRM_IMPORT   0x0200AB68u /* Import this photo LUT file? */
#define A9CLUT_TXT_CONFIRM_DELETE   0x0200AB69u /* Delete this custom LUT slot? */
#define A9CLUT_TXT_HEADER_SLOT      0x0200AB6Au /* Custom LUT / 色彩方案 */
#define A9CLUT_TXT_HEADER_FILE      0x0200AB6Bu /* LUT File / 方案文件 */
#define A9CLUT_TXT_SLOT_EMPTY       0x0200AB6Cu /* (Empty) / (未导入) */
#define A9CLUT_TXT_ERR_FORMAT       0x0200AB6Du /* Invalid LUT JSON */
#define A9CLUT_TXT_ERR_BUSY         0x0200AB6Eu /* Camera busy, try again */
#define A9CLUT_TXT_ERR_IO           0x0200AB6Fu /* Card / storage error */
#define A9CLUT_TXT_UNCERTAIN        0x0200AB80u
#define A9CLUT_TXT_CANCELED         0x0200AB81u
#define A9CLUT_TXT_SLOT_01          0x0200AB70u /* LUT 01..16 (0x0200AB70..0x0200AB7F) */
#define A9CLUT_TXT_COUNT            34u         /* Even count required by UXC bank */
#define A9CLUT_TXT_OPT_OFF          0x0200A00Fu /* Off / 关 (stock UXC ID) */
#define A9CLUT_TXT_FMT_V1           0x0200AB50u /* ${v1} (shared with a9csnd) */
#define A9CLUT_TXT_EMPTY            0x0200AB53u /* "" (shared with a9csnd) */

/* AP Option IDs (strictly after a9csnd 0x141D..0x1424; registered in T2 & T6) */
#define A9CLUT_OPT_OFF              0x1425u     /* raw=0  (Off) */
#define A9CLUT_OPT_SLOT_BASE        0x1426u     /* raw=1..16 (Slot 0..15 -> 0x1426..0x1435) */
#define A9CLUT_OPT_COUNT            17u

/* AP Creative Look scenes (verified: 0xC6 = scr7036_0029 34-widget list,
 * 0xC7 = scr7036_0030 107-widget 8-param detail editor) */
#define A9CLUT_AP_SCENE_TBL_BASE    0x049C0EF0ULL
#define A9CLUT_SCENE_CL_LIST        0xC6u /* scr7036_0029 (34 widgets, No4_Verticallist) */
#define A9CLUT_SCENE_CL_DETAIL      0xC7u /* scr7036_0030 (107 widgets, 8+1 editor) */
#define A9CLUT_SCENE_CARD_SELECT    0x145u
#define A9CLUT_SCENE_SLOT_ACTION    0x147u
#define A9CLUT_SCENE_FILE_SELECT    0x154u
#define A9CLUT_SCENE_SLOT_LIST      0x156u
#define A9CLUT_SCENE_IMPORT_CONFIRM 0x15Du
#define A9CLUT_SCENE_DELALL_CONFIRM 0x161u
#define A9CLUT_SCENE_WAIT           0x298u
#define A9CLUT_SCENE_DELALL_WAIT    0x29Au
#define A9CLUT_SCENE_INVALID        0x48Bu
#define A9CLUT_AP_C6_PRES_FACTORY   0x049C5910ULL /* -> 0x01EC42EC (scr7036_0029) */
#define A9CLUT_AP_C6_CTRL_FACTORY   0x049C5918ULL /* -> 0x01DA5C74 (scr7036_0029) */
#define A9CLUT_AP_C7_PRES_FACTORY   0x049C5970ULL /* -> 0x01EC4C88 (scr7036_0030) */
#define A9CLUT_AP_C7_CTRL_FACTORY   0x049C5978ULL /* -> 0x01DA5E20 (scr7036_0030) */
#define A9CLUT_AP_C6_CTRL_VTABLE    0x05435C50ULL /* scr7036_0029_controller */
#define A9CLUT_AP_C7_CTRL_VTABLE    0x05435CB8ULL /* scr7036_0030_controller */
#define A9CLUT_AP_C6_DISPATCH_SLOT  0x05435C60ULL /* vtable[2] -> 0x01B3D2F4 */
#define A9CLUT_AP_C7_DISPATCH_SLOT  0x05435CC8ULL /* vtable[2] -> 0x01B3D94C */
#define A9CLUT_AP_C6_DISPATCH       0x01B3D2F4ULL
#define A9CLUT_AP_C7_DISPATCH       0x01B3D94CULL
#define A9CLUT_AP_C6_PRES_VTABLE    0x05426990ULL /* scr7036_0029_presenter */
#define A9CLUT_AP_C7_PRES_VTABLE    0x05426A40ULL /* scr7036_0030_presenter */
#define A9CLUT_AP_C6_PRES_UPD_CALL  0x01EC4598ULL /* bl 0x02269C0C */
#define A9CLUT_AP_C7_PRES_UPD_CALL  0x01EC4F34ULL /* bl 0x0226E698 */
#define A9CLUT_AP_C6_ON_ENTER       0x0226871CULL
#define A9CLUT_AP_C7_ON_ENTER       0x0226C2C8ULL
#define A9CLUT_AP_LEAF_402F_CALL    0x032C9994ULL /* sole BL caller of 0x03332244 */
#define A9CLUT_AP_CAPTURE_CMD_CALL  0x032C79D4ULL /* sole BL caller of 0x03325BF0 */

/* AP presenter_controller_manager (PCM) lifecycle anchors */
#define A9CLUT_AP_PCM_PROCESS_EVENT 0x01F6091CULL
#define A9CLUT_AP_PCM_INPUT_EVENT   0x01F618BCULL
#define A9CLUT_AP_PCM_OPEN_SCREEN   0x01F5F978ULL
#define A9CLUT_AP_PCM_CLOSE_SCREEN  0x01E28DC8ULL

/* AP Color IPC & Capture anchors */
#define A9CLUT_AP_EXEC_INFRA_CMD    0x033258D0ULL /* (mq, req, len, api_id, rep, rlen) */
#define A9CLUT_AP_COLOR_LEAF_402F   0x03332244ULL /* sends 0x402F style leaf */
#define A9CLUT_AP_CAPTURE_CMD       0x03325BF0ULL /* 0xA50-byte capture setup */
#define A9CLUT_IPC_MQ_ID            0x90030001u
#define A9CLUT_IPC_AP_SRC_ID        0x80020002u

/* AP PLT anchors (all verified in appFw.so .plt) */
#define A9CLUT_PLT_MALLOC           0x017BB250ULL
#define A9CLUT_PLT_CALLOC           0x017BCEB0ULL
#define A9CLUT_PLT_FREE             0x017BD4B0ULL
#define A9CLUT_PLT_MEMCPY           0x017BB130ULL
#define A9CLUT_PLT_MEMSET           0x017BAFE0ULL
#define A9CLUT_PLT_MEMMOVE          0x017BADA0ULL
#define A9CLUT_PLT_MEMCMP           0x017BD4F0ULL
#define A9CLUT_PLT_USLEEP           0x017BC730ULL
#define A9CLUT_PLT_OSAL_CREATE_THR  0x017BBA60ULL
#define A9CLUT_PLT_OSAL_EXIT_THR    0x017BC4C0ULL
#define A9CLUT_PLT_FSYS_FIND_FIRST  0x017BB350ULL
#define A9CLUT_PLT_FSYS_FIND_NEXT   0x017BD220ULL
#define A9CLUT_PLT_FSYS_OPEN        0x017BC0C0ULL
#define A9CLUT_PLT_FSYS_READ        0x017BB9B0ULL
#define A9CLUT_PLT_FSYS_CLOSE       0x017BD6B0ULL

/* ---------- 2. CP (cpapp-b.bin, ARMv7-A / Thumb-2) Memory Map ---------- */
/* Stock cpapp-b.bin load base = 0x00108000 (file size 20,872,312 B).
 * a9csnd CP hooks occupy 0x00D006A4..0x00D02724 (0x2B7048 / 0x2B7B78).
 * a9clut uses ZERO overlapping addresses with a9csnd! */
#define A9CLUT_CP_LOAD_BASE         0x00108000u
#define A9CLUT_CP_SLACK_BASE        0x00CCB840u /* 1,984 B stock RX slack */
#define A9CLUT_CP_SLACK_SIZE        0x000007C0u
#define A9CLUT_CP_RW_BASE           0x0010A000u /* 24 KiB RW mapped at boot (flags=0xC) */
#define A9CLUT_CP_RW_SIZE           0x00006000u
#define A9CLUT_CP_RX_BASE           0x00110000u /* 96 KiB RX mapped at boot (flags=0xF) */
#define A9CLUT_CP_RX_SIZE           0x00018000u

/* CP Boot MMU hook (ARM mode) */
#define A9CLUT_CP_BOOT_MMU_HOOK     0x00108758u /* ldr r0, [r4]; blx r0 */
#define A9CLUT_CP_BOOT_MMU_MAP      0x00108768u /* map_region(va, pa, size, flags) */

/* CP SOLID Heap Allocator (ARM mode, call via blx) */
#define A9CLUT_CP_SOLID_MALLOC      0x0066F5A0u
#define A9CLUT_CP_SOLID_FREE        0x0066F640u
#define A9CLUT_CP_SOLID_MALLINFO    0x0066FAC4u
#define A9CLUT_CP_MEMCPY            0x006750C0u

/* CP IPC RX / TX anchors (Thumb-2) */
#define A9CLUT_CP_IPC_DISPATCH      0x0038E2ACu /* (msg_ptr, msg_src) */
#define A9CLUT_CP_IPC_REPLY_SEND    0x0095AAEAu /* (buf, len, dst_id) -> 0x504F60 */
#define A9CLUT_CP_PROP_STATE_BASE   0x016B7BC8u /* +0xAEC style, +0xAF0..AF4, +0xE62..E64 */

/* CP Color Pipeline Hooks (Thumb-2) */
#define A9CLUT_CP_P3_SELECTOR       0x00247E14u /* Creative Look selector gate */
#define A9CLUT_CP_CC1_COEFF_A       0x007AB8B4u /* CC1 coefficient expansion (photo/main) */
#define A9CLUT_CP_CC1_COEFF_B       0x007ABC0Cu /* CC1 coefficient expansion (aux/live) */
#define A9CLUT_CP_CC1_DELTA_HELPER  0x007AB992u /* Dynamic CC1 delta helper */
#define A9CLUT_CP_BLK13_MATRIX      0x007AB662u /* Block13 3x16x6 matrix gate */
#define A9CLUT_CP_GAMMA_SELECT      0x00482C20u /* color2gamma row selector */
#define A9CLUT_CP_GRID405_PROD      0x00245B78u /* 405-grid producer */
#define A9CLUT_CP_GFW_FREEZE        0x00BA5598u /* GFW snapshot freeze */
#define A9CLUT_CP_MAKERNOTE_WRITE   0x00259B5Cu /* EXIF/MakerNote style writer */

/* CP Gamma Pointer Table Relocation (Stock 52 rows -> Extended 178 rows) */
#define A9CLUT_CP_GAMMA_STOCK_TBL   0x013B94A8u /* 52 x 7 u32 pointers */
#define A9CLUT_CP_GAMMA_STOCK_ROWS  52u         /* 0..51 (FL2/FL3 occupy 48..51) */
#define A9CLUT_CP_GAMMA_TOTAL_ROWS  178u        /* 52 + 63*2 = 178 (0xB2) */
#define A9CLUT_CP_GAMMA_COLS        7u
#define A9CLUT_CP_GAMMA_REC_BYTES   576u        /* 572 payload + 4-byte tail */
#define A9CLUT_CP_GAMMA_TAIL_VALUE  2u          /* A9M3 0x483A0A requires [rec+0x23C] = 2! */

/* 5 stock movw/movt pairs loading 0x013B94A8 */
#define A9CLUT_CP_GAMMA_REF_1_MOVW  0x00482F52u
#define A9CLUT_CP_GAMMA_REF_1_MOVT  0x00482F5Cu
#define A9CLUT_CP_GAMMA_REF_2_MOVW  0x00483876u
#define A9CLUT_CP_GAMMA_REF_2_MOVT  0x0048387Eu
#define A9CLUT_CP_GAMMA_REF_3_MOVW  0x004838C4u
#define A9CLUT_CP_GAMMA_REF_3_MOVT  0x004838CCu
#define A9CLUT_CP_GAMMA_REF_4_MOVW  0x004839AAu
#define A9CLUT_CP_GAMMA_REF_4_MOVT  0x004839AEu
#define A9CLUT_CP_GAMMA_REF_5_MOVW  0x00B70CCEu
#define A9CLUT_CP_GAMMA_REF_5_MOVT  0x00B70CD6u

/* 3 stock `cmp r0, #0x34` bounds checks widened to `#0xB2` (178) */
#define A9CLUT_CP_GAMMA_CMP_1       0x00482D52u
#define A9CLUT_CP_GAMMA_CMP_2       0x00482D6Eu
#define A9CLUT_CP_GAMMA_CMP_3       0x00B70C9Cu

/* Private Style Marker Range (63 active banks: 0xC0..0xFE, 0xFF reserved) */
#define A9CLUT_STYLE_MARKER_BASE    0xC0u
#define A9CLUT_STYLE_MARKER_MAX     0xFEu
#define A9CLUT_MAX_BANKS            63u

static inline int a9clut_is_custom_marker(uint32_t style) {
    return (style >= A9CLUT_STYLE_MARKER_BASE && style <= A9CLUT_STYLE_MARKER_MAX);
}
static inline uint32_t a9clut_marker_to_bank(uint32_t style) {
    return style - A9CLUT_STYLE_MARKER_BASE;
}
static inline uint32_t a9clut_bank_to_marker(uint32_t bank) {
    return A9CLUT_STYLE_MARKER_BASE + bank;
}

#endif /* A9CLUT_ABI_H */
