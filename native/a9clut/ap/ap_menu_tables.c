#include "ap_clut.h"
#ifdef A9OG_MOVIE_FRAMEWORK
#include "ap_og_menu.h"
#endif

/* ============================================================================
 * Sony A9M3 (4.00) AP Custom Photo LUT Menu Tables (Color/Tone Row 7: 0x5A3)
 * Placed in .clut_rw (0x095E0000+); exact packed struct layouts verified
 * against stock Color/Tone (0x049B4EE0, T5=0x389, T7=0x14), CL_desc (0x532F770),
 * and a9csnd.
 * ============================================================================ */

typedef struct __attribute__((packed)) {
    uint64_t key;
    uint64_t ptr;
} a9clut_map_ptr_entry_t;

typedef struct __attribute__((packed)) {
    uint32_t key;
    uint32_t val;
} a9clut_map_u32_entry_t;

typedef struct __attribute__((packed)) {
    uint32_t option_id;     /* +0x00 */
    uint32_t label_id;      /* +0x04 */
    uint32_t pad08;         /* +0x08 */
    uint32_t desc_id;       /* +0x0c */
    uint32_t pad10;         /* +0x10 */
    uint32_t invalid_scn;   /* +0x14 */
    uint64_t flags18[5];    /* +0x18..+0x3f */
    uint64_t pad40;         /* +0x40 */
    uint64_t pad48;         /* +0x48 */
    uint64_t avail_cb;      /* +0x50 */
    uint32_t raw_val;       /* +0x58 */
    uint32_t kind_word;     /* +0x5c */
    uint64_t flags60;       /* +0x60 */
    uint64_t zero68[5];     /* +0x68..+0x8f */
    uint64_t enable_cb;     /* +0x90 */
    uint64_t zero98;        /* +0x98 */
    uint64_t flagsa0;       /* +0xa0 (upper u32 +0xa4 == 0!) */
    uint64_t zeroa8;        /* +0xa8 */
} a9clut_option_rec_t;

typedef struct __attribute__((packed)) {
    uint32_t title_id;      /* +0x00 */
    uint32_t pad04;         /* +0x04 */
    uint32_t pad08;         /* +0x08 */
    uint32_t desc_id;       /* +0x0c */
    uint32_t pad10;         /* +0x10 */
    uint32_t invalid_parent;/* +0x14 */
    uint64_t alias18;       /* +0x18 */
    uint32_t scene1;        /* +0x20 */
    uint32_t scene2;        /* +0x24 */
    uint64_t flags28[5];    /* +0x28..+0x4f */
    uint32_t opt_count;     /* +0x50 */
    uint32_t pad54;         /* +0x54 */
    uint64_t opt_array;     /* +0x58 */
    uint32_t pad60;         /* +0x60 */
    uint32_t kind_word;     /* +0x64 */
    uint64_t flags68;       /* +0x68 */
    uint64_t avail_cb;      /* +0x70 */
    uint64_t getter_cb;     /* +0x78 */
    uint64_t setter_cb;     /* +0x80 */
    uint64_t cb88;          /* +0x88 */
    uint64_t has_opts90;    /* +0x90 */
    uint64_t zero98;        /* +0x98 */
    uint64_t zeroa0;        /* +0xa0 */
    uint64_t enable_cb;     /* +0xa8 */
    uint64_t padb0;         /* +0xb0 */
    uint32_t tag_b8;        /* +0xb8 */
    uint32_t parent_bc;     /* +0xbc */
} a9clut_leaf_rec_t;

typedef struct __attribute__((packed)) {
    uint32_t title_id;      /* +0x00 */
    uint32_t desc_id;       /* +0x04 */
    uint32_t pad08;         /* +0x08 */
    uint32_t group_id;      /* +0x0c */
    uint32_t invalid_scn;   /* +0x10 */
    uint32_t one14;         /* +0x14 */
    uint32_t style18;       /* +0x18 */
    uint32_t pad1c;         /* +0x1c */
    uint64_t avail_cb;      /* +0x20 */
    uint64_t zero28[2];     /* +0x28..+0x37 */
    uint64_t flags38[4];    /* +0x38..+0x57 */
    uint32_t one58;         /* +0x58 */
    uint32_t row_count;     /* +0x5c */
    uint64_t flags60;       /* +0x60 */
    uint64_t row0_key;      /* +0x68 */
    uint64_t row0_desc;     /* +0x70 */
    uint64_t row1_key;      /* +0x78 */
    uint64_t row1_desc;     /* +0x80 */
    uint64_t row2_key;      /* +0x88 */
    uint64_t row2_desc;     /* +0x90 */
    uint64_t zero98;        /* +0x98 */
} a9clut_subpage_rec_t;

typedef struct __attribute__((packed)) {
    uint32_t id;            /* +0x00 */
    uint32_t title_id;      /* +0x04 */
    uint64_t flags08[4];    /* +0x08..+0x27 */
    uint64_t pad28;         /* +0x28 */
    uint64_t neg30;         /* +0x30 */
    uint64_t neg38;         /* +0x38 */
    uint64_t avail_cb;      /* +0x40 */
    uint64_t pad48[2];      /* +0x48..+0x57 */
    uint64_t flags58;       /* +0x58 */
    uint64_t flags60;       /* +0x60 */
} a9clut_profile_rec_t;

_Static_assert(sizeof(a9clut_option_rec_t) == 0xB0u, "option_rec size");
_Static_assert(sizeof(a9clut_leaf_rec_t) == 0xC0u, "leaf_rec size");
_Static_assert(sizeof(a9clut_subpage_rec_t) == 0xA0u, "subpage_rec size");
_Static_assert(sizeof(a9clut_profile_rec_t) == 0x68u, "profile_rec size");

uint32_t a9clut_menu_always_avail(void) { return 1u; }
uint32_t a9clut_menu_not_blocked(void)  { return 0u; }

/* Getter for 0x5A4 (0 = Off, 1..16 = Slot 0..15). Reads lock-free atomic cache so
 * GUI never hits P4L_BUSY while background worker executes IPC/SD I/O! */
uint32_t a9clut_menu_select_getter(void) {
#ifdef A9CLUT_LIBRARY_ONLY
    return 0;
#endif
    a9clut_ap_state *st = a9clut_ap_get_state();
    if (!__atomic_load_n(&st->metadata_valid, __ATOMIC_ACQUIRE)) return 0u;
    uint32_t mask  = __atomic_load_n(&st->cached_mask, __ATOMIC_ACQUIRE);
    uint32_t cslot = __atomic_load_n(&st->cached_committed_slot, __ATOMIC_ACQUIRE);
    if (cslot < P4L_SLOTS && ((mask >> cslot) & 1u) != 0u) {
        return cslot + 1u;
    }
    return 0u;
}

void a9clut_menu_select_setter(uint32_t val) {
#ifdef A9CLUT_LIBRARY_ONLY
    (void)val; return;
#endif
    a9clut_ui_state *ui = a9clut_ui_get_state();
    if (ui->transition == A9CLUT_UI_CLOSING || ui->transition == A9CLUT_UI_PRESENTING) return;
    if (a9clut_ui_cl_is_active() && ui->selector_status != A9CLUT_SEL_READY) return;
    if (ui->transition == A9CLUT_UI_NAVIGATING) {
        ui->native_row = val <= P4L_SLOTS ? val : 0u;
        return;
    }

    /* While scrolling in 0xC6 selector, Sony calls setter_cb under UI model mutex.
     * NEVER run blocking CP IPC synchronously here: submit async coalesced preview! */
    if (a9clut_ui_cl_is_active()) {
        if (val && (val > P4L_SLOTS || !(ui->occupied_mask & (1u << (val-1u))))) return;
        ui->focused_slot = val ? val - 1u : P4L_OFF_SLOT;
        a9clut_ui_load_slot_settings(ui, ui->focused_slot);
        a9clut_ui_queue_preview(ui);
        return;
    }
#ifdef A9CLUT_NATIVE_SCALARS
    /* Only an explicit confirmation in the local selector changes storage. */
    return;
#endif
    if (val == 0u || val > P4L_SLOTS) {
        (void)a9clut_worker_submit(A9CLUT_REQ_OFF, P4L_OFF_SLOT, 0u, 0u, NULL);
    } else {
        /* A model write outside the page selects the slot's durable edits.
         * Resolve them on the worker, including on the first use after boot. */
        (void)a9clut_worker_submit(A9CLUT_REQ_COMMIT, val - 1u, 0u, 0u, NULL);
    }
}

/* Native enable_cb: 0 = selectable, 1 = grayed-out / empty (lock-free atomic read) */
static uint32_t slot_prohibited(uint32_t slot) {
    a9clut_ap_state *st = a9clut_ap_get_state();
    if (!__atomic_load_n(&st->metadata_valid, __ATOMIC_ACQUIRE)) return 1u;
    uint32_t mask = __atomic_load_n(&st->cached_mask, __ATOMIC_ACQUIRE);
    return ((mask >> slot) & 1u) ? 0u : 1u;
}

#define DEFINE_SLOT_PROHIB(idx) \
    static uint32_t a9clut_slot_prohib_##idx(void) { return slot_prohibited(idx##u); } \
    static uint32_t a9clut_slot_avail_##idx(void) { return !slot_prohibited(idx##u); }

DEFINE_SLOT_PROHIB(0)  DEFINE_SLOT_PROHIB(1)  DEFINE_SLOT_PROHIB(2)  DEFINE_SLOT_PROHIB(3)
DEFINE_SLOT_PROHIB(4)  DEFINE_SLOT_PROHIB(5)  DEFINE_SLOT_PROHIB(6)  DEFINE_SLOT_PROHIB(7)
DEFINE_SLOT_PROHIB(8)  DEFINE_SLOT_PROHIB(9)  DEFINE_SLOT_PROHIB(10) DEFINE_SLOT_PROHIB(11)
DEFINE_SLOT_PROHIB(12) DEFINE_SLOT_PROHIB(13) DEFINE_SLOT_PROHIB(14) DEFINE_SLOT_PROHIB(15)
#undef DEFINE_SLOT_PROHIB

#define CLUT_OPT_ENTRY(opt_id, lbl_id, raw, enable_fn, avail_fn) \
    { \
        .option_id   = (opt_id), \
        .label_id    = (lbl_id), \
        .pad08       = 0xffffffffu, \
        .desc_id     = A9CLUT_TXT_SELECT_DESC, \
        .pad10       = 0xffffffffu, \
        .invalid_scn = A9CLUT_SCENE_INVALID, \
        .flags18     = { 0x0001000100010101ULL, 0x0001000100010001ULL, \
                         0x0001000100010001ULL, 0x0001000100010001ULL, \
                         0x0001000100010001ULL }, \
        .pad40       = 0xffffffffffffffffULL, /* native No4 text path: no icon -> label_id */ \
        .pad48       = 0xffffffffffffffffULL, \
        .avail_cb    = (uintptr_t)(avail_fn), \
        .raw_val     = (raw), \
        .kind_word   = 0x801u, \
        .flags60     = 0x4103ULL, \
        .enable_cb   = (uintptr_t)(enable_fn), \
        .flagsa0     = 0x20000001ULL, \
    }

__attribute__((section(".clut_rw"), used))
a9clut_option_rec_t a9clut_select_options[A9CLUT_OPT_COUNT] = {
    CLUT_OPT_ENTRY(A9CLUT_OPT_OFF,               A9CLUT_TXT_OPT_OFF,       0u,  a9clut_menu_not_blocked, a9clut_menu_always_avail),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 0u,    A9CLUT_TXT_SLOT_01 + 0u,  1u,  a9clut_slot_prohib_0, a9clut_slot_avail_0),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 1u,    A9CLUT_TXT_SLOT_01 + 1u,  2u,  a9clut_slot_prohib_1, a9clut_slot_avail_1),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 2u,    A9CLUT_TXT_SLOT_01 + 2u,  3u,  a9clut_slot_prohib_2, a9clut_slot_avail_2),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 3u,    A9CLUT_TXT_SLOT_01 + 3u,  4u,  a9clut_slot_prohib_3, a9clut_slot_avail_3),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 4u,    A9CLUT_TXT_SLOT_01 + 4u,  5u,  a9clut_slot_prohib_4, a9clut_slot_avail_4),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 5u,    A9CLUT_TXT_SLOT_01 + 5u,  6u,  a9clut_slot_prohib_5, a9clut_slot_avail_5),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 6u,    A9CLUT_TXT_SLOT_01 + 6u,  7u,  a9clut_slot_prohib_6, a9clut_slot_avail_6),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 7u,    A9CLUT_TXT_SLOT_01 + 7u,  8u,  a9clut_slot_prohib_7, a9clut_slot_avail_7),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 8u,    A9CLUT_TXT_SLOT_01 + 8u,  9u,  a9clut_slot_prohib_8, a9clut_slot_avail_8),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 9u,    A9CLUT_TXT_SLOT_01 + 9u,  10u, a9clut_slot_prohib_9, a9clut_slot_avail_9),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 10u,   A9CLUT_TXT_SLOT_01 + 10u, 11u, a9clut_slot_prohib_10, a9clut_slot_avail_10),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 11u,   A9CLUT_TXT_SLOT_01 + 11u, 12u, a9clut_slot_prohib_11, a9clut_slot_avail_11),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 12u,   A9CLUT_TXT_SLOT_01 + 12u, 13u, a9clut_slot_prohib_12, a9clut_slot_avail_12),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 13u,   A9CLUT_TXT_SLOT_01 + 13u, 14u, a9clut_slot_prohib_13, a9clut_slot_avail_13),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 14u,   A9CLUT_TXT_SLOT_01 + 14u, 15u, a9clut_slot_prohib_14, a9clut_slot_avail_14),
    CLUT_OPT_ENTRY(A9CLUT_OPT_SLOT_BASE + 15u,   A9CLUT_TXT_SLOT_01 + 15u, 16u, a9clut_slot_prohib_15, a9clut_slot_avail_15),
};
#undef CLUT_OPT_ENTRY

/* Subpage Row 0 (0x5A4): Select / Adjust Custom Look -> opens 0xC6 selector (-> 0xC7 detail)
 * Registered with full 17-option array + getter/setter + T2/T6 so 0xC6 renders natively! */
__attribute__((section(".clut_rw"), used))
a9clut_leaf_rec_t a9clut_select_look_leaf = {
    .title_id       = A9CLUT_TXT_SELECT_TITLE,
    .pad04          = 0xffffffffu,
    .pad08          = 0xffffffffu,
    .desc_id        = A9CLUT_TXT_SELECT_DESC,
    .pad10          = 0xffffffffu,
    .invalid_parent = 0x973u,
    .alias18        = 0x2000000120000001ULL,
    .scene1         = A9CLUT_SCENE_CL_LIST,
    .scene2         = A9CLUT_SCENE_INVALID,
    .flags28        = { 0x0001000100010101ULL, 0x0001000100010001ULL,
                        0x0001000100010001ULL, 0x0001000100010001ULL,
                        0x0001000100010001ULL },
    .opt_count      = A9CLUT_OPT_COUNT,
    .opt_array      = (uintptr_t)a9clut_select_options,
    .pad60          = 0xffffffffu,
    .kind_word      = 0x801u,
    .flags68        = 0x4103ULL,
    .avail_cb       = (uintptr_t)a9clut_menu_always_avail,
    .getter_cb      = (uintptr_t)a9clut_menu_select_getter,
    .setter_cb      = (uintptr_t)a9clut_menu_select_setter,
    .cb88           = 0,
    .has_opts90     = 1u,
    .enable_cb      = (uintptr_t)a9clut_menu_not_blocked,
    .tag_b8         = 0x4103u,
    .parent_bc      = 0x973u,
};

/* Subpage Row 1 (0x5A5): Import / Manage Custom Looks -> opens 0x156 (16-slot manager) */
__attribute__((section(".clut_rw"), used))
a9clut_leaf_rec_t a9clut_import_edit_leaf = {
    .title_id       = A9CLUT_TXT_IMPORT_TITLE,
    .pad04          = 0xffffffffu,
    .pad08          = 0xffffffffu,
    .desc_id        = A9CLUT_TXT_IMPORT_DESC,
    .pad10          = 0xffffffffu,
    .invalid_parent = A9CLUT_MENU_SUBPAGE,
    .alias18        = 0x2000000120000001ULL,
    .scene1         = A9CLUT_SCENE_SLOT_LIST,
    .scene2         = A9CLUT_SCENE_INVALID,
    .flags28        = { 0x0001000100010101ULL, 0x0001000100010001ULL,
                        0x0000000100010001ULL, 0x0001000000010001ULL,
                        0x0000000100010001ULL },
    .pad60          = 0xffffffffu,
    .kind_word      = 0x3128u,
    .flags68        = 0x4103ULL,
    .avail_cb       = (uintptr_t)a9clut_menu_always_avail,
    .enable_cb      = 0,
    .tag_b8         = 0x4103u,
    .parent_bc      = 0x973u,
};

/* Subpage Row 2 (0x5A6): Delete All Custom Looks -> opens 0x161 (Delete All Confirm) */
__attribute__((section(".clut_rw"), used))
a9clut_leaf_rec_t a9clut_delete_all_leaf = {
    .title_id       = A9CLUT_TXT_DELALL_TITLE,
    .pad04          = 0xffffffffu,
    .pad08          = 0xffffffffu,
    .desc_id        = A9CLUT_TXT_DELALL_DESC,
    .pad10          = 0xffffffffu,
    .invalid_parent = A9CLUT_MENU_SUBPAGE,
    .alias18        = 0x2000000120000001ULL,
    .scene1         = A9CLUT_SCENE_DELALL_CONFIRM,
    .scene2         = A9CLUT_SCENE_INVALID,
    .flags28        = { 0x0001000100010101ULL, 0x0001000100010001ULL,
                        0x0000000100010001ULL, 0x0001000000010001ULL,
                        0x0000000100010001ULL },
    .pad60          = 0xffffffffu,
    .kind_word      = 0x3128u,
    .flags68        = 0x4103ULL,
    .avail_cb       = (uintptr_t)a9clut_menu_always_avail,
    .enable_cb      = 0,
    .tag_b8         = 0x4103u,
    .parent_bc      = 0x973u,
};

/* Color/Tone Row 7 (0x5A3): Custom Photo LUT subpage */
__attribute__((section(".clut_rw"), used))
a9clut_subpage_rec_t a9clut_manage_subpage = {
    .title_id    = A9CLUT_TXT_SUBPAGE_TITLE,
    .desc_id     = A9CLUT_TXT_SUBPAGE_DESC,
    .pad08       = 0xffffffffu,
    .group_id    = 0x2bdu,
    .invalid_scn = A9CLUT_SCENE_INVALID,
    .one14       = 1u,
    .style18     = 0x3128u,
    .avail_cb    = (uintptr_t)a9clut_menu_always_avail,
    .flags38     = { 0x0001000100010000ULL, 0x0001000100000000ULL,
                     0x0001000000010001ULL, 0x0001000000000001ULL },
    .one58       = 1u,
#ifdef A9CLUT_LIBRARY_ONLY
    .row_count = 2u,
    .flags60 = 0x2000000120000001ULL,
    .row0_key = A9CLUT_MENU_IMPORT_EDIT, .row0_desc = (uintptr_t)&a9clut_import_edit_leaf,
    .row1_key = A9CLUT_MENU_DELETE_ALL, .row1_desc = (uintptr_t)&a9clut_delete_all_leaf,
#else
    .row_count   = 3u,
    .flags60     = 0x2000000120000001ULL,
    .row0_key    = A9CLUT_MENU_SELECT_LOOK,
    .row0_desc   = (uintptr_t)&a9clut_select_look_leaf,
    .row1_key    = A9CLUT_MENU_IMPORT_EDIT,
    .row1_desc   = (uintptr_t)&a9clut_import_edit_leaf,
    .row2_key    = A9CLUT_MENU_DELETE_ALL,
    .row2_desc   = (uintptr_t)&a9clut_delete_all_leaf,
#endif
};

#define CLUT_PROF_ENTRY(mid) \
    { \
        .id       = (mid), \
        .title_id = 0x0200a003u, \
        .flags08  = { 0x000100010200a003ULL, 0x0000000000000001ULL, \
                      0x0001000100010001ULL, 0x0000000000010000ULL }, \
        .pad28    = 1ULL, \
        .neg30    = 0xffffffffffffffffULL, \
        .neg38    = 0xffffffffffffffffULL, \
        .avail_cb = (uintptr_t)a9clut_menu_always_avail, \
        .flags58  = 0x0000001900004103ULL, \
        .flags60  = 0x0000333700000858ULL, \
    }

__attribute__((section(".clut_rw"), used))
a9clut_profile_rec_t a9clut_profiles[4] = {
    CLUT_PROF_ENTRY(A9CLUT_MENU_SUBPAGE),
    CLUT_PROF_ENTRY(A9CLUT_MENU_SELECT_LOOK),
    CLUT_PROF_ENTRY(A9CLUT_MENU_IMPORT_EDIT),
    CLUT_PROF_ENTRY(A9CLUT_MENU_DELETE_ALL),
};

/* Startup std::map insertion ranges consumed by a9clut_tramp_t1..t7_insert */
__attribute__((section(".clut_rw"), used))
a9clut_map_ptr_entry_t a9clut_t1_entries[3] = {
    { A9CLUT_MENU_SELECT_LOOK, (uintptr_t)&a9clut_select_look_leaf },
    { A9CLUT_MENU_IMPORT_EDIT, (uintptr_t)&a9clut_import_edit_leaf },
    { A9CLUT_MENU_DELETE_ALL,  (uintptr_t)&a9clut_delete_all_leaf },
};

__attribute__((section(".clut_rw"), used))
a9clut_map_ptr_entry_t a9clut_t2_entries[
#ifdef A9OG_MOVIE_FRAMEWORK
    A9CLUT_OPT_COUNT + A9OG_ALIAS_COUNT
#else
    A9CLUT_OPT_COUNT
#endif
] = {
    { A9CLUT_OPT_OFF,             (uintptr_t)&a9clut_select_options[0]  },
    { A9CLUT_OPT_SLOT_BASE + 0u,  (uintptr_t)&a9clut_select_options[1]  },
    { A9CLUT_OPT_SLOT_BASE + 1u,  (uintptr_t)&a9clut_select_options[2]  },
    { A9CLUT_OPT_SLOT_BASE + 2u,  (uintptr_t)&a9clut_select_options[3]  },
    { A9CLUT_OPT_SLOT_BASE + 3u,  (uintptr_t)&a9clut_select_options[4]  },
    { A9CLUT_OPT_SLOT_BASE + 4u,  (uintptr_t)&a9clut_select_options[5]  },
    { A9CLUT_OPT_SLOT_BASE + 5u,  (uintptr_t)&a9clut_select_options[6]  },
    { A9CLUT_OPT_SLOT_BASE + 6u,  (uintptr_t)&a9clut_select_options[7]  },
    { A9CLUT_OPT_SLOT_BASE + 7u,  (uintptr_t)&a9clut_select_options[8]  },
    { A9CLUT_OPT_SLOT_BASE + 8u,  (uintptr_t)&a9clut_select_options[9]  },
    { A9CLUT_OPT_SLOT_BASE + 9u,  (uintptr_t)&a9clut_select_options[10] },
    { A9CLUT_OPT_SLOT_BASE + 10u, (uintptr_t)&a9clut_select_options[11] },
    { A9CLUT_OPT_SLOT_BASE + 11u, (uintptr_t)&a9clut_select_options[12] },
    { A9CLUT_OPT_SLOT_BASE + 12u, (uintptr_t)&a9clut_select_options[13] },
    { A9CLUT_OPT_SLOT_BASE + 13u, (uintptr_t)&a9clut_select_options[14] },
    { A9CLUT_OPT_SLOT_BASE + 14u, (uintptr_t)&a9clut_select_options[15] },
    { A9CLUT_OPT_SLOT_BASE + 15u, (uintptr_t)&a9clut_select_options[16] },
#ifdef A9OG_MOVIE_FRAMEWORK
    { 0x1439u, (uintptr_t)&a9og_rec_options[0]  },
    { 0x143Au, (uintptr_t)&a9og_rec_options[1]  },
    { 0x143Bu, (uintptr_t)&a9og_rec_options[2]  },
    { 0x143Cu, (uintptr_t)&a9og_rec_options[3]  },
    { 0x143Du, (uintptr_t)&a9og_rec_options[4]  },
    { 0x143Eu, (uintptr_t)&a9og_rec_options[5]  },
    { 0x143Fu, (uintptr_t)&a9og_rec_options[6]  },
    { 0x1440u, (uintptr_t)&a9og_rec_options[7]  },
    { 0x1441u, (uintptr_t)&a9og_rec_options[8]  },
    { 0x1442u, (uintptr_t)&a9og_rec_options[9]  },
    { 0x1443u, (uintptr_t)&a9og_rec_options[10] },
    { 0x1444u, (uintptr_t)&a9og_rec_options[11] },
    { 0x1445u, (uintptr_t)&a9og_rec_options[12] },
    { 0x1446u, (uintptr_t)&a9og_rec_options[13] },
    { 0x1447u, (uintptr_t)&a9og_rec_options[14] },
    { 0x1448u, (uintptr_t)&a9og_rec_options[15] },
    { 0x1449u, (uintptr_t)&a9og_rec_options[16] },
    { 0x144Au, (uintptr_t)&a9og_rec_options[17] },
    { 0x144Bu, (uintptr_t)&a9og_rec_options[18] },
    { 0x144Cu, (uintptr_t)&a9og_rec_options[19] },
    { 0x144Du, (uintptr_t)&a9og_rec_options[20] },
    { 0x144Eu, (uintptr_t)&a9og_rec_options[21] },
    { 0x144Fu, (uintptr_t)&a9og_rec_options[22] },
#endif
};

__attribute__((section(".clut_rw"), used))
a9clut_map_ptr_entry_t a9clut_t3_entries[4] = {
    { A9CLUT_MENU_SUBPAGE,     (uintptr_t)&a9clut_profiles[0] },
    { A9CLUT_MENU_SELECT_LOOK, (uintptr_t)&a9clut_profiles[1] },
    { A9CLUT_MENU_IMPORT_EDIT, (uintptr_t)&a9clut_profiles[2] },
    { A9CLUT_MENU_DELETE_ALL,  (uintptr_t)&a9clut_profiles[3] },
};

__attribute__((section(".clut_rw"), used))
a9clut_map_ptr_entry_t a9clut_t4_entries[1] = {
    { A9CLUT_MENU_SUBPAGE,     (uintptr_t)&a9clut_manage_subpage },
};

__attribute__((section(".clut_rw"), used))
a9clut_map_u32_entry_t a9clut_t5_entries[4] = {
    { A9CLUT_MENU_SUBPAGE,     A9CLUT_COLOR_T5_GROUP },
    { A9CLUT_MENU_SELECT_LOOK, A9CLUT_COLOR_T5_GROUP },
    { A9CLUT_MENU_IMPORT_EDIT, A9CLUT_COLOR_T5_GROUP },
    { A9CLUT_MENU_DELETE_ALL,  A9CLUT_COLOR_T5_GROUP },
};

__attribute__((section(".clut_rw"), used))
a9clut_map_u32_entry_t a9clut_t6_entries[
#ifdef A9OG_MOVIE_FRAMEWORK
    A9CLUT_OPT_COUNT + A9OG_ALIAS_COUNT
#else
    A9CLUT_OPT_COUNT
#endif
] = {
    { A9CLUT_OPT_OFF,             A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 0u,  A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 1u,  A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 2u,  A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 3u,  A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 4u,  A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 5u,  A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 6u,  A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 7u,  A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 8u,  A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 9u,  A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 10u, A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 11u, A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 12u, A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 13u, A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 14u, A9CLUT_MENU_SELECT_LOOK },
    { A9CLUT_OPT_SLOT_BASE + 15u, A9CLUT_MENU_SELECT_LOOK },
#ifdef A9OG_MOVIE_FRAMEWORK
    { 0x1439u, 0x2Du }, { 0x143Au, 0x2Du }, { 0x143Bu, 0x2Du }, { 0x143Cu, 0x2Du }, { 0x143Du, 0x2Du },
    { 0x143Eu, 0x2Eu }, { 0x143Fu, 0x2Eu }, { 0x1440u, 0x2Eu }, { 0x1441u, 0x2Eu }, { 0x1442u, 0x2Eu },
    { 0x1443u, 0x30u }, { 0x1444u, 0x30u },
    { 0x1445u, 0x31u }, { 0x1446u, 0x31u }, { 0x1447u, 0x31u },
    { 0x1448u, 0x32u }, { 0x1449u, 0x32u }, { 0x144Au, 0x32u },
    { 0x144Bu, 0x38u },
    { 0x144Cu, 0x39u },
    { 0x144Du, 0x3Au },
    { 0x144Eu, 0x3Bu },
    { 0x144Fu, 0x3Cu },
#endif
};

__attribute__((section(".clut_rw"), used))
a9clut_map_u32_entry_t a9clut_t7_entries[4] = {
    { A9CLUT_MENU_SUBPAGE,     A9CLUT_COLOR_T7_SCREEN },
    { A9CLUT_MENU_SELECT_LOOK, A9CLUT_COLOR_T7_SCREEN },
    { A9CLUT_MENU_IMPORT_EDIT, A9CLUT_COLOR_T7_SCREEN },
    { A9CLUT_MENU_DELETE_ALL,  A9CLUT_COLOR_T7_SCREEN },
};
