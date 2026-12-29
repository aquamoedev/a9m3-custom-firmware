#ifndef A9OG_CP_ENGINE_H
#define A9OG_CP_ENGINE_H

#include <stdint.h>
#include <stddef.h>
#include "og_proto.h"

/* ============================================================================
 * Sony ILCE-9M3 (4.00) CP Dual-Pipeline Runtime-Isolated Open Gate Engine
 *
 * Exact pinned RAM layout (matches all 46 Thumb-2 stubs in 0x0011A000..0x00126ECC):
 *   - g_a9og_cp @ 0x00111E88 (64 B in .og_state)
 *   - g_a9og_ob @ 0x00111EC8 (96 B in .og_ob_state; Scalar OB tracker)
 *   - Zero Seg 2 RO mutation, zero NVRAM touch, zero LENS_RX [0x119000..0x11A000) touch.
 *
 * Dual silicon-verified 4K 3:2 pipelines:
 *   - 23.98p (0x8c0) & 25p/29.97p/PAL 50p (0x820) via MOVIE_OBJ_6F (0x013A6694)
 *   - NTSC 59.94p (0x7e2) via MOVIE_OBJ_70 (0x013A6700) + 12 B route (0x00512A74)
 *     + closed-loop 96 B Scalar OB tracker (0x0097B444 -> 0x0011A400)
 *
 * Native CP same-raw Movie Standby reconfigure:
 *   - Hook @ 0x0052DC76 (bl 0xbc480a): returns 0 while reconfig_pending != 0,
 *     forcing Sony's own Movie Standby teardown + Start-Set re-acquire.
 *   - Wrapper @ 0x00323800: chains 0x0011A100 then marks acquired_gen = generation
 *     and clears reconfig_pending = 0.
 *   - Hook @ 0x00385360: holds PID_SET_MOVIE_FORMAT completion while reconfig_pending
 *     is active (with bounded 120-tick watchdog so Photo mode / edge cases never hang).
 * ============================================================================ */

#define A9OG_CP_MOVIE_OBJ_6F_VA 0x013A6694u
#define A9OG_CP_MOVIE_OBJ_70_VA 0x013A6700u
#define A9OG_CP_FMT_WATCHDOG    120u
#define A9OG_VDF_DEV_MASK       0x27u /* LCD(1) | EVF(2) | HDMI(4) | ExtLCD(0x20) */

/* Volatile CP Open Gate control block (EXACT 64 B pinned at 0x00111E88!) */
typedef struct {
    uint32_t initialized;          /* +0x00 (0)  */
    uint32_t generation;           /* +0x04 (4)  */
    uint32_t session_id;           /* +0x08 (8)  */
    uint32_t redirect_hits;        /* +0x0C (12) */
    uint32_t split4_hits;          /* +0x10 (16) */
    uint16_t boot_epoch;           /* +0x14 (20) */
    uint16_t active_flags;         /* +0x16 (22) */
    uint16_t staged_flags;         /* +0x18 (24) */
    uint16_t last_drive_mode;      /* +0x1A (26) */
    uint16_t last_mode_code;       /* +0x1C (28) */
    uint16_t target_width;         /* +0x1E (30) */
    uint16_t target_height;        /* +0x20 (32) */
    uint8_t  cp_state;             /* +0x22 (34) */
    uint8_t  staged_mode;          /* +0x23 (35) */
    uint8_t  committed_mode;       /* +0x24 (36) */
    uint8_t  effective_mode;       /* +0x25 (37) */
    uint8_t  staged_ss_profile;    /* +0x26 (38) */
    uint8_t  committed_ss_profile; /* +0x27 (39) */
    uint8_t  og_active;            /* +0x28 (40): fast gate checked by all 41 hooks */
    uint8_t  reconfig_pending;     /* +0x29 (41): triggers native 0x52DC76 re-acquire */
    uint16_t selected_drive;       /* +0x2A (42): 0 / 0x08C0 / 0x0820 / 0x07E2 */
    uint32_t pinned_gen;           /* +0x2C (44): must equal generation for 0x11A000 */
    uint32_t observed_owner;       /* +0x30 (48): owner token recorded by 0x11A100 */
    uint32_t acquired_gen;         /* +0x34 (52): generation latched at 0x323800 */
    uint16_t upper_ram_drive;      /* +0x38 (56): drive whose 31 B Upper RAM delta is applied */
    uint16_t fmt_poll_guard;       /* +0x3A (58): bounded 0x385360 poll watchdog */
    uint8_t  reconfig_started;     /* +0x3C (60): set when 0x52DC76 forces teardown */
    uint8_t  vdf_dirty_mask;       /* +0x3D (61): VDF dev_id bitmask needing aspect refresh */
    uint8_t  vdf_refresh_hits;     /* +0x3E (62): wrapping count of 0x7256D6 recomputes */
    uint8_t  reserved;             /* +0x3F (63) */
} a9og_cp_state;

_Static_assert(sizeof(a9og_cp_state) == 64u, "a9og_cp_state must stay 64 bytes");
_Static_assert(offsetof(a9og_cp_state, generation)           == 4u,  "offset 4");
_Static_assert(offsetof(a9og_cp_state, session_id)           == 8u,  "offset 8");
_Static_assert(offsetof(a9og_cp_state, redirect_hits)        == 12u, "offset 12");
_Static_assert(offsetof(a9og_cp_state, last_drive_mode)      == 26u, "offset 26");
_Static_assert(offsetof(a9og_cp_state, target_width)         == 30u, "offset 30");
_Static_assert(offsetof(a9og_cp_state, target_height)        == 32u, "offset 32");
_Static_assert(offsetof(a9og_cp_state, cp_state)             == 34u, "offset 34");
_Static_assert(offsetof(a9og_cp_state, committed_mode)       == 36u, "offset 36");
_Static_assert(offsetof(a9og_cp_state, effective_mode)       == 37u, "offset 37");
_Static_assert(offsetof(a9og_cp_state, committed_ss_profile) == 39u, "offset 39");
_Static_assert(offsetof(a9og_cp_state, og_active)            == 40u, "offset 40");
_Static_assert(offsetof(a9og_cp_state, selected_drive)       == 42u, "offset 42");
_Static_assert(offsetof(a9og_cp_state, pinned_gen)           == 44u, "offset 44");
_Static_assert(offsetof(a9og_cp_state, observed_owner)       == 48u, "offset 48");
_Static_assert(offsetof(a9og_cp_state, acquired_gen)         == 52u, "offset 52");
_Static_assert(offsetof(a9og_cp_state, vdf_dirty_mask)       == 61u, "offset 61");
_Static_assert(offsetof(a9og_cp_state, vdf_refresh_hits)     == 62u, "offset 62");

extern a9og_cp_state g_a9og_cp;
extern uint32_t      g_a9og_ob[24]; /* 96 B Scalar OB tracker state @ 0x00111EC8 */

/* Lifecycle & RPC entrypoints (linked into OG_CTL_RX 0x00126F00..0x00128000) */
void    a9og_cp_boot_init(void);
int32_t a9og_cp_rpc_handle(const void *msg, int32_t msg_size, uint32_t msg_src);

/* Hook helpers invoked from og_gates.S */
void     a9og_cp_on_startset_done(uint32_t mode_code, const uint32_t *movie_obj);
uint32_t a9og_cp_should_force_reconfig(void);
uint32_t a9og_cp_should_hold_fmt_done(void);
void     a9og_cp_maybe_refresh_vdf(uint32_t dev_id, void *subsys);

/* Weak runtime helpers (implemented in og_gates.S -> 0x11BE01 / 0x11AA01 / VDF stock) */
extern uint32_t a9og_call_upper_ram_delta(uint32_t drive, uint32_t restore);
extern void     a9og_call_ob_reset(void);
extern uint32_t a9og_cp_movie_standby_active(void);
extern uint32_t a9og_stock_vdf_is_active(uint32_t dev_id, void *subsys);
extern void     a9og_stock_vdf_recompute(void *scratch, uint32_t dev_id, void *subsys);

#endif /* A9OG_CP_ENGINE_H */
