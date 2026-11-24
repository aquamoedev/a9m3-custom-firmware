#ifndef A9M3_CSND_H
#define A9M3_CSND_H

#include <stddef.h>
#include <stdint.h>
#include "sound_core.h"
#include "convert.h"

static inline size_t a9_cstr_len(const char *s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) ++n;
    return n;
}

/* A9M3 4-slot menu IDs (strictly after stock T1..T7 max IDs) */
#define A9_CSND_MENU_SELECT_LEAF    0x59Eu  /* 自定义快门声音 (5-option selector: 关/A/B/C/D) */
#define A9_CSND_MENU_MANAGE_SUB     0x59Fu  /* 导入快门声音 (subpage) */
#define A9_CSND_MENU_IMPORT_EDIT    0x5A0u  /* 导入/编辑 (launches scene 0x156) */
#define A9_CSND_MENU_DELETE_ALL     0x5A1u  /* 删除所有 (launches scene 0x161) */
#define A9_CSND_MENU_VOLUME         0x5A2u  /* 音量调节 (10-option selector: 10%..100%) */

#define A9_CSND_OPT_OFF             0x141Du /* 关 */
#define A9_CSND_OPT_SLOT_A          0x141Eu /* 快门声音A */
#define A9_CSND_OPT_SLOT_B          0x141Fu /* 快门声音B */
#define A9_CSND_OPT_SLOT_C          0x1420u /* 快门声音C */
#define A9_CSND_OPT_SLOT_D          0x1421u /* 快门声音D */
#define A9_CSND_OPT_VOL_1           0x1422u /* 1档 */
#define A9_CSND_OPT_VOL_2           0x1423u /* 2档 */
#define A9_CSND_OPT_VOL_3           0x1424u /* 3档 */

/* New UXC text IDs appended to all 68 _horizontal.uxc / _vertical.uxc banks */
#define A9_TXT_SELECT_TITLE         0x0200AB44u /* 自定义快门声音 */
#define A9_TXT_SELECT_DESC          0x0200AB45u
#define A9_TXT_MANAGE_TITLE         0x0200AB46u /* 导入快门声音 */
#define A9_TXT_MANAGE_DESC          0x0200AB47u
#define A9_TXT_SLOT_A               0x0200AB48u /* 快门声音A */
#define A9_TXT_SLOT_B               0x0200AB49u /* 快门声音B */
#define A9_TXT_SLOT_C               0x0200AB4Au /* 快门声音C */
#define A9_TXT_SLOT_D               0x0200AB4Bu /* 快门声音D */
#define A9_TXT_IMPORT_EDIT          0x0200AB4Cu /* 导入/编辑 */
#define A9_TXT_IMPORT_EDIT_DESC     0x0200AB4Du
#define A9_TXT_DELETE_ALL           0x0200AB4Eu /* 删除所有 */
#define A9_TXT_DELETE_ALL_DESC      0x0200AB4Fu
#define A9_TXT_FMT_V1               0x0200AB50u /* ${v1} */
#define A9_TXT_HEADER_SOUND         0x0200AB51u /* 快门声音 */
#define A9_TXT_HEADER_MEDIA         0x0200AB52u /* 媒体名称 */
#define A9_TXT_EMPTY                0x0200AB53u /* "" */
#define A9_TXT_DELALL_PROMPT        0x0200AB54u /* 删除所有已导入的快门声音？ */
#define A9_TXT_CONFIRM_IMPORT_HDR   0x0200AB56u /* 是否将此音频文件导入？ */
#define A9_TXT_CONFIRM_DELETE_HDR   0x0200AB57u /* 是否删除此快门声音？ */
#define A9_TXT_VOLUME_TITLE         0x0200AB58u /* 音量调节 */
#define A9_TXT_VOLUME_DESC          0x0200AB59u
#define A9_TXT_VOL_1                0x0200AB5Au /* 1档 */
#define A9_TXT_VOL_2                0x0200AB5Bu /* 2档 */
#define A9_TXT_VOL_3                0x0200AB5Cu /* 3档 */
#define A9_TXT_OFF                  0x0200A00Fu /* 关 (stock UXC ID) */

/* A9M3 native scene IDs for scr7246 & scr7001_1005 */
#define A9_SCENE_CARD_SELECT        0x145u  /* scr7246_0003 */
#define A9_SCENE_SLOT_ACTION        0x147u  /* scr7246_0011 */
#define A9_SCENE_FILE_SELECT        0x154u  /* scr7246_0004 */
#define A9_SCENE_SLOT_LIST          0x156u  /* scr7246_0008 */
#define A9_SCENE_IMPORT_CONFIRM     0x15Du  /* scr7246_0005 */
#define A9_SCENE_DELETE_ALL_CONFIRM 0x161u  /* scr7246_0009 */
#define A9_SCENE_WAIT               0x298u  /* scr7246_0006 */
#define A9_SCENE_DELETE_ALL_WAIT    0x29Au  /* scr7246_0010 */
#define A9_SCENE_SETTING_LIST       0x2D3u  /* scr7001_1005 */
#define A9_SCENE_NO_CARD            0x370u
#define A9_SCENE_INVALID            0x48Bu

#define A9_CSND_SLOT_COUNT          4u
#define A9_CSND_HOOK_PAYLOAD_BYTES  51200u
#define A9_CSND_MAX_WAV_BYTES       (4u * 1024u * 1024u)
#define A9_CSND_PICKER_CAPACITY     60u
#define A9_CSND_MEDIA_NAME_BYTES    64u

enum {
    A9_CSND_BUSY = 100,
    A9_CSND_NOT_READY = 101,
    A9_CSND_IO = 102
};

enum a9_csnd_job_op {
    A9_OP_NONE = 0,
    A9_OP_SCAN = 1,
    A9_OP_IMPORT = 2,
    A9_OP_DELETE_SLOT = 3,
    A9_OP_DELETE_ALL = 4,
    A9_OP_PREVIEW = 5
};

enum a9_csnd_ui_phase {
    A9_UI_IDLE = 0,
    A9_UI_SLOT_LIST = 1,
    A9_UI_SLOT_ACTION = 2,
    A9_UI_CARD_SELECT = 3,
    A9_UI_SCANNING = 4,
    A9_UI_FILE_LIST = 5,
    A9_UI_CONFIRM_IMPORT = 6,
    A9_UI_CONFIRM_DELETE_SLOT = 7,
    A9_UI_CONFIRM_DELETE_ALL = 8,
    A9_UI_SAVING = 9,
    A9_UI_DONE = 10
};

typedef struct {
    uint32_t kind; /* 2 = WAV file */
    uint32_t name_bytes;
    uint64_t file_bytes;
    uint16_t year;
    uint8_t month;
    uint8_t day;
    uint8_t hour;
    uint8_t min;
    uint8_t sec;
    uint8_t pad_dt;
    char name[256];
} a9_picker_entry;

typedef struct {
    uint32_t count;
    uint32_t status;
    uint32_t card;
    a9_picker_entry entries[A9_CSND_PICKER_CAPACITY];
} a9_picker_list;

typedef struct {
    uint32_t filled;
    uint32_t payload_bytes;
    char media_name[A9_CSND_MEDIA_NAME_BYTES];
} a9_slot_meta;

/* Persistent store API (/setting/csnd/) */
void a9_store_init(void);
uint32_t a9_store_get_selected(void); /* 0 = Off, 1..4 = A..D */
int a9_store_set_selected(uint32_t sel);
uint32_t a9_store_get_volume(void); /* 1..3 (1x, 2x, 3x) */
int a9_store_set_volume(uint32_t vol_step);
int a9_store_get_slot_meta(uint32_t slot, a9_slot_meta *out);
int a9_store_read_slot_payload(uint32_t slot, uint8_t *buf, uint32_t cap,
                               uint32_t *out_len, char media_name[A9_CSND_MEDIA_NAME_BYTES]);
int a9_store_write_slot(uint32_t slot, const char *media_name, size_t name_len,
                        const uint8_t *f0, uint32_t f0_len);
int a9_store_delete_slot(uint32_t slot);
int a9_store_delete_all(void);

/* Sound engine (boot init, dynamic shutter switching, cursor preview, mem resume) */
void a9_engine_boot_init(void);
void a9_engine_on_resume(int realloc_cp);
int a9_engine_apply_selection(uint32_t sel);
int a9_engine_preview_slot(uint32_t slot);
int a9_engine_preview_volume(uint32_t vol_step);
void a9_engine_preview_stop(void);
void a9_engine_refresh_if_active(uint32_t slot);
void a9_hook_snd_init_worker(void *self);
void a9_hook_sequence_power_on(void *self);
void a9_hook_sequence_set_audio_signals(void *self);

/* SD card / Fsys backend */
int a9_sd_card_count(const uint8_t *media, uint32_t *single_card_out);
int a9_sd_scan_wavs(const uint8_t *media, uint32_t card, a9_picker_list *out);
int a9_sd_import_wav(const uint8_t *media, uint32_t card, uint32_t slot,
                     const char *name, size_t name_bytes);

/* Async worker job API */
typedef struct {
    uint32_t magic;
    uint32_t references;
    uint32_t generation;
    uint32_t cancelled;
    uint32_t phase; /* 0 idle, 1 running, 2 complete */
    uint32_t op;
    uint32_t slot;
    uint32_t card;
    int32_t status;
    uint8_t media_snapshot[2 * 0x70];
    a9_picker_list list;
    char selected_name[256];
    uint32_t selected_name_bytes;
} a9_worker_session;

a9_worker_session *a9_session_create(uint32_t generation, const uint8_t *media);
void a9_session_retain(a9_worker_session *s);
void a9_session_release(a9_worker_session *s);
int a9_session_submit(void *manager, a9_worker_session *s, uint32_t op,
                      uint32_t slot, uint32_t card,
                      const char *name, uint32_t name_bytes);
void a9_preview_submit_async(void *manager, uint32_t opt_val);
void a9_preview_cancel_pending(void);
void a9_session_cancel(a9_worker_session *s);

/* Menu callbacks */
uint32_t a9_menu_always_avail(void);
uint32_t a9_menu_select_getter(void);
void a9_menu_select_setter(uint32_t val);
uint32_t a9_menu_slot_a_avail(void);
uint32_t a9_menu_slot_b_avail(void);
uint32_t a9_menu_slot_c_avail(void);
uint32_t a9_menu_slot_d_avail(void);
uint32_t a9_menu_not_blocked(void);
uint32_t a9_menu_slot_a_prohibited(void);
uint32_t a9_menu_slot_b_prohibited(void);
uint32_t a9_menu_slot_c_prohibited(void);
uint32_t a9_menu_slot_d_prohibited(void);

/* Controller / UI hooks */
uintptr_t a9_hook_menu_route(void *controller, const uint32_t *scene,
                             const uint32_t *secondary, const uint32_t *third);
void a9_hook_setting_cursor_moved(void *controller);
void a9_hook_setting_touch_row(void *controller, const void *msg);
void a9_hook_setting_exit(void *controller);

#endif
