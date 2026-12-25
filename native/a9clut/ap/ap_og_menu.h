#ifndef A9OG_AP_MENU_H
#define A9OG_AP_MENU_H

#include <stdint.h>
#include <stddef.h>
#include "og_proto.h"

/* ============================================================================
 * Sony ILCE-9M3 (4.00) AP Movie-Mode Screen 0x1B 3-State Open Gate Controller
 *
 * Strictly disjoint IDs (after a9csnd 0x59E..0x5A2 & a9clut 0x5A3..0x5A6):
 *   - Screen 0x1B @ 0x049B8678 (Group 5, Title 0x02006069, 6 stock slots -> 7)
 *   - Inserted at slot index 5 (after 0x204 Movie Settings, before 0x210)
 *   - Volatile RAM-only selection (0=Off, 1=4K 3:2, 2=5.7K 3:2); zero Backup ID
 * ============================================================================ */

#define A9OG_AP_SCREEN_1B_ADDR   0x049B8678ULL
#define A9OG_AP_SCREEN_1B_TITLE  0x02006069u
#define A9OG_AP_SCREEN_1B_ID     0x001Bu
#define A9OG_AP_SCREEN_1B_GROUP  5u
#define A9OG_AP_SCREEN_1B_T5_GRP 0x075Eu /* Stock T5 group shared by 0x204/0x210 */
#define A9OG_AP_SLOT_INSERT_IDX  5u /* RAM clone insert index (between 0x204 and 0x210) */
#define A9OG_AP_SLOT_APPEND_IDX  6u /* Static in-place Screen 0x1B append index (after 0x210) */
#define A9OG_AP_STOCK_SLOTS      6u
#define A9OG_AP_CLONED_SLOTS     7u
#define A9OG_SCENE_SETTING_LIST  0x02D3u /* Native Sony scr7001_1005 option list */
#define A9OG_SCENE_INVALID       0x048Bu

/* Private menu/option/text IDs (strictly after a9clut 0x5A6 / 0x1435 / 0x0200AB81) */
#define A9OG_MENU_MOVIE_SPEC     0x05A7u
#define A9OG_OPT_OFF             0x1436u
#define A9OG_OPT_4K32            0x1437u
#define A9OG_OPT_57K32           0x1438u
#define A9OG_OPT_COUNT           3u

#define A9OG_TXT_BASE            0x0200AB82u
#define A9OG_TXT_TITLE           0x0200AB82u /* Open Gate Spec / Open Gate 录制规格 */
#define A9OG_TXT_DESC            0x0200AB83u
#define A9OG_TXT_OPT_4K32        0x0200AB84u /* 4K 3:2 (3840x2560) */
#define A9OG_TXT_OPT_57K32       0x0200AB85u /* 5.7K 3:2 (5760x3840) */
#define A9OG_TXT_WARN_DISTORTION 0x0200AB86u
#define A9OG_TXT_RESERVED_PAD    0x0200AB87u
#define A9OG_TXT_COUNT           6u          /* Even count for UXC bank */
#define A9OG_TXT_OPT_OFF         0x0200A00Fu /* Stock Off / 关 */

/* Movie recording session lifecycle FSM (W18-B + W20-A) */
enum a9og_ap_session_state {
    A9OG_SES_OFF       = 0u,
    A9OG_SES_ARMED     = 1u,
    A9OG_SES_PREPARING = 2u,
    A9OG_SES_READY     = 3u,
    A9OG_SES_ACTIVE    = 4u, /* REC running (supports file split under same session_id) */
    A9OG_SES_DRAINING  = 5u, /* RecStop (0x3370DE8) received; DO NOT restore yet! */
    A9OG_SES_RESTORING = 6u  /* AllMovieWriteFinished (0xDA690/0xCC3C8) -> restore */
};

/* Movie camera eligibility snapshot supplied by AP context readers */
typedef struct {
    uint8_t  in_movie_mode;      /* 1 = Movie dial active */
    uint8_t  is_ntsc;            /* 1 = NTSC, 0 = PAL */
    uint8_t  fps_code;           /* 24 = 23.98p, 25 = 25p, 50 = 50p, 60 = 59.94p, 120 = 120p */
    uint8_t  codec_kind;         /* 0 = HS, 1 = S, 2 = S-I, 3 = other */
    uint8_t  apsc_s35_on;        /* must be 0 */
    uint8_t  steadyshot_active;  /* must be 0 (Active crop 0x2820/0x28c0 excluded) */
    uint8_t  proxy_on;           /* must be 0 */
    uint8_t  hdmi_connected;     /* must be 0 for 5.7K */
    uint8_t  allow_70_slot;      /* opt-in flag once 0x70 (50p/59.94p) is hardware-qualified */
    uint8_t  reserved[3];
} a9og_ap_env_t;

/* Packed Sony Screen 0x1B list structures (W20-A verified: 0x10 hdr + N * 0x18) */
typedef struct __attribute__((packed)) {
    uint64_t slot_id;    /* +0x00: item command ID (e.g. 0x203, 0x204, 0x5A7, 0x210) */
    uint64_t leaf_ptr;   /* +0x08: leaf descriptor pointer (0x203 position) */
    uint64_t aux_ptr;    /* +0x10: secondary pointer (0 for leaf items) */
} a9og_screen_slot_t;

typedef struct __attribute__((packed)) {
    uint32_t screen_id;  /* +0x00: 0x1B */
    uint32_t title_id;   /* +0x04: 0x02006069 */
    uint32_t slot_count; /* +0x08: 6 stock -> 7 cloned */
    uint32_t flags;      /* +0x0C */
    a9og_screen_slot_t slots[A9OG_AP_CLONED_SLOTS];
} a9og_screen_1b_cloned_t;

_Static_assert(sizeof(a9og_screen_slot_t) == 0x18u, "Screen 0x1B slot must be 24 bytes");
_Static_assert(sizeof(a9og_screen_1b_cloned_t) == 184u, "Cloned 7-slot Screen 0x1B must be 184 bytes");

/* Packed Sony menu option (0xB0 B) and leaf (0xC0 B) records */
typedef struct __attribute__((packed)) {
    uint32_t option_id;
    uint32_t label_id;
    uint32_t pad08;
    uint32_t desc_id;
    uint32_t pad10;
    uint32_t invalid_scn;
    uint64_t flags18[5];
    uint64_t pad40;
    uint64_t pad48;
    uint64_t avail_cb;
    uint32_t raw_val;
    uint32_t kind_word;
    uint64_t flags60;
    uint64_t zero68[5];
    uint64_t enable_cb;
    uint64_t zero98;
    uint64_t flagsa0;
    uint64_t zeroa8;
} a9og_option_rec_t;

typedef struct __attribute__((packed)) {
    uint32_t title_id;
    uint32_t pad04;
    uint32_t pad08;
    uint32_t desc_id;
    uint32_t pad10;
    uint32_t invalid_parent;
    uint64_t alias18;
    uint32_t scene1;
    uint32_t scene2;
    uint64_t flags28[5];
    uint32_t opt_count;
    uint32_t pad54;
    uint64_t opt_array;
    uint32_t pad60;
    uint32_t kind_word;
    uint64_t flags68;
    uint64_t avail_cb;
    uint64_t getter_cb;
    uint64_t setter_cb;
    uint64_t cb88;
    uint64_t has_opts90;
    uint64_t zero98;
    uint64_t zeroa0;
    uint64_t enable_cb;
    uint64_t padb0;
    uint32_t tag_b8;
    uint32_t parent_bc;
} a9og_leaf_rec_t;

_Static_assert(sizeof(a9og_option_rec_t) == 0xB0u, "OG option record must be 0xB0 bytes");
_Static_assert(sizeof(a9og_leaf_rec_t) == 0xC0u, "OG leaf record must be 0xC0 bytes");

typedef struct __attribute__((packed)) {
    uint32_t id;
    uint32_t title_id;
    uint64_t flags08[4];
    uint64_t pad28;
    uint64_t neg30;
    uint64_t neg38;
    uint64_t avail_cb;
    uint64_t pad48[2];
    uint64_t flags58;
    uint64_t flags60;
} a9og_profile_rec_t;

_Static_assert(sizeof(a9og_profile_rec_t) == 0x68u, "OG profile record must be 0x68 bytes");

/* Volatile AP Open Gate session controller state */
typedef struct {
    uint32_t seq;
    uint32_t session_id;
    uint32_t cp_generation;
    uint16_t cp_boot_epoch;
    uint16_t flags;
    uint8_t  selected_mode;  /* User volatile choice: 0/1/2 */
    uint8_t  latched_mode;   /* Mode frozen for active recording session */
    uint8_t  session_state;  /* enum a9og_ap_session_state */
    uint8_t  ss_profile;     /* 0x6F or 0x70 */
    uint8_t  cp_slot70_ready;
    uint8_t  reserved[3];
} a9og_ap_state_t;

extern a9og_option_rec_t       a9og_menu_options[A9OG_OPT_COUNT];
extern a9og_leaf_rec_t         a9og_movie_spec_leaf;
extern a9og_profile_rec_t      a9og_movie_spec_profile;
extern a9og_screen_1b_cloned_t a9og_screen_1b_cloned;

/* Initialization & menu callbacks */
void            a9og_ap_init(void);
a9og_ap_state_t *a9og_ap_get_state(void);
uint32_t        a9og_menu_getter(void);
void            a9og_menu_setter(uint32_t raw_val);
uint32_t        a9og_menu_avail_cb(void);
uint32_t        a9og_menu_enable_cb(void);

/* Screen 0x1B 6 -> 7 slot cloning (inserts A9OG_MENU_MOVIE_SPEC at index 5) */
int a9og_ap_clone_screen_1b(const void *stock_screen_1b, a9og_screen_1b_cloned_t *out);

/* Eligibility & recording session lifecycle */
int a9og_ap_check_eligibility(uint8_t desired_mode, const a9og_ap_env_t *env,
                              uint8_t *out_ss_profile);
int a9og_ap_on_prepare_rec(const a9og_ap_env_t *env);
int a9og_ap_on_cp_committed(void);
int a9og_ap_on_rec_start(void);
int a9og_ap_on_rec_stop(void);               /* -> DRAINING (never restores here!) */
int a9og_ap_on_all_movie_write_finished(void); /* -> RESTORING */
int a9og_ap_on_cp_restored(void);            /* -> OFF or ARMED */

/* OG RPC v1 wire builders & reply ingestion */
int a9og_ap_build_status(a9og_rpc_req *out);
int a9og_ap_build_prepare(a9og_rpc_req *out);
int a9og_ap_build_commit(a9og_rpc_req *out);
int a9og_ap_build_restore(a9og_rpc_req *out);
int a9og_ap_ingest_reply(const a9og_rpc_reply *rep);

#endif /* A9OG_AP_MENU_H */
