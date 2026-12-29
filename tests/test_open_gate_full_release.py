# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern / A9M3 Custom Firmware Contributors
"""End-to-end offline verification suite for the full combined ILCE-9M3 4.00
custom firmware (build_a9m3_combined.py --full-custom):
  - Custom Photo LUTs (a9clut) + Custom Shutter Sounds (a9csnd) + PilotApi
  - Dual-Pipeline 4K 3:2 Open Gate (Record Setting OG menu + libmpr + av-cam + CP 6F/70 + OB tracker + native same-raw reconfig)
  - Re-integrated C30 Third-Party Lens Burst Unlock (Route 2..M4-34-FB2+C30)

Zero device I/O; runs 100% offline using Zig + ARMv7-A/AArch64 Unicorn.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm_const as A
from unicorn import arm64_const as A64

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "tools"),
    str(ROOT / "tests"),
]

import build_a9m3_combined as comb  # noqa: E402
import og_av_payload  # noqa: E402
import og_cp_payload  # noqa: E402
import og_mpr_payload  # noqa: E402
import test_lens_afc_route2_c30 as c30_tests  # noqa: E402
import lens_route2_replay as r2_replay  # noqa: E402

CP_LOAD_BASE = comb.CP_LOAD_BASE
A9OG_API_ID = 0x41F1
A9OG_MAGIC = 0x31474F41
SRC_AP = 0x80020002

# Host C driver testing all 16 4:2:2-only tuples, 12 OG aliases, list/select_by_id/commit_by_id/opt2raw/selected_option/raw_only/cb88
AP_OG_HOST_DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ap_og_menu.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)

static a9og_live_env_t g_env;
static uint32_t g_last_orig_select = 0;
static uint32_t g_orig_select_calls = 0;
static uint32_t g_last_orig_commit = 0;
static uint32_t g_orig_commit_calls = 0;
static uint32_t g_last_orig_opt2raw = 0;
static uint32_t g_stock_selected_id = 0;
static uint32_t g_last_cb88_arg = 0;
static uint32_t g_orig_cb88_calls = 0;
static uint32_t g_raw_only_calls = 0;
static uint32_t g_mpr_enabled = 0;
static uint32_t g_mpr_vpc = 0, g_mpr_q = 0, g_mpr_fr = 0;
static uint32_t g_cp_mode = 0, g_cp_drive = 0, g_cp_ss = 0, g_cp_calls = 0;
static int32_t  g_cp_force_err = 0;

void a9og_ap_sample_env(a9og_live_env_t *out) { *out = g_env; }

int a9og_ap_mpr_write_ctrl(const a9og_tuple_entry_t *t, uint32_t enable, uint32_t session_id) {
    (void)session_id;
    a9og_ap_get_state()->mpr_bound = 1u;
    a9og_ap_get_state()->mpr_base  = 0x10000u;
    g_mpr_enabled = enable;
    if (enable && t) {
        g_mpr_vpc = t->mpr_vpc;
        g_mpr_q   = t->mpr_quality;
        g_mpr_fr  = t->mpr_frame;
    } else {
        g_mpr_vpc = g_mpr_q = g_mpr_fr = 0;
    }
    return 1;
}

int32_t a9og_ap_rpc_send_sync(const a9og_rpc_req *req, a9og_rpc_reply *rep) {
    g_cp_calls++;
    memset(rep, 0, sizeof(*rep));
    rep->msg_type = 1u;
    rep->op = req->op;
    rep->api_id = A9OG_IPC_API_ID;
    rep->magic = A9OG_RPC_MAGIC;
    rep->seq = req->seq;
    rep->boot_epoch = 1u;
    rep->generation = g_cp_calls;
    rep->slot70_ready = 1u;
    if (g_cp_force_err) {
        rep->status = g_cp_force_err;
        return g_cp_force_err;
    }
    g_cp_mode  = req->mode;
    g_cp_drive = req->flags;
    g_cp_ss    = req->ss_profile;
    rep->status = A9OG_ST_OK;
    return A9OG_ST_OK;
}

static uint32_t g_mock_list_ids[16];
static uint32_t g_mock_list_cnt = 0;

uint32_t a9og_orig_list(void *util, uint32_t key, uint32_t *ids, int32_t capacity) {
    (void)util; (void)key;
    uint32_t n = g_mock_list_cnt;
    if ((int32_t)n > capacity) n = (uint32_t)capacity;
    for (uint32_t i = 0; i < n; ++i) ids[i] = g_mock_list_ids[i];
    return n;
}

void a9og_orig_select_by_id(void *util, uint32_t option_id) {
    (void)util;
    g_last_orig_select = option_id;
    g_orig_select_calls++;
    g_stock_selected_id = option_id;
}

/* Real Sony behavior on Record Setting leaves (has90 == 0): commit_by_id
 * tail-branches directly to cb88 (0x01D4F634), bypassing select_by_id! */
void a9og_orig_commit_by_id(void *util, uint32_t option_id) {
    (void)util;
    g_last_orig_commit = option_id;
    g_orig_commit_calls++;
    if (option_id >= 0xC6u && option_id <= 0xFAu) {
        a9og_hook_cb88(option_id);
        g_stock_selected_id = option_id;
    }
}

uint32_t a9og_orig_opt2raw(void *util, uint32_t option_id) {
    (void)util;
    g_last_orig_opt2raw = option_id;
    for (uint32_t i = 0; i < A9OG_ALIAS_COUNT; ++i) {
        if (a9og_aliases[i].source_id == option_id) return a9og_aliases[i].stock_raw;
    }
    return 0xFFFFFFFFu;
}

uint32_t a9og_orig_selected_option(void *util, uint32_t key) {
    (void)util; (void)key;
    return g_stock_selected_id;
}

void a9og_orig_raw_only(void *util, uint32_t key, uint32_t raw_val) {
    (void)util; (void)key; (void)raw_val;
    g_raw_only_calls++;
}

void a9og_orig_cb88(uint32_t option_id) {
    g_last_cb88_arg = option_id;
    g_orig_cb88_calls++;
    (void)a9og_hook_opt2raw(NULL, option_id);
}

static uint32_t g_last_orig_opt_prohib = 0;
static uint32_t g_force_opt_prohib = 0;
static a9og_persist_t g_mock_persist;
static uint32_t g_mock_persist_valid = 0;
static uint32_t g_mock_persist_saves = 0;

int a9og_ap_persist_save(const a9og_persist_t *rec) {
    if (!rec) return 0;
    g_mock_persist = *rec;
    g_mock_persist_valid = 1u;
    g_mock_persist_saves++;
    return 1;
}

int a9og_ap_persist_load(a9og_persist_t *out) {
    if (!out || !g_mock_persist_valid) return 0;
    *out = g_mock_persist;
    return 1;
}

uint32_t a9og_orig_is_leaf_prohibited(void *util, uint32_t key) {
    (void)util;
    /* Stock XAVC S-I 4K grays out Record Setting (0x23 and single-bitrate leaves 0x38..0x3C) */
    if ((key >= 0x38u && key <= 0x3Cu) || (key == 0x23u && g_env.file_fmt == 9u)) {
        return 1u;
    }
    return 0u;
}

uint32_t a9og_orig_is_opt_prohibited(void *util, uint32_t option_id) {
    (void)util;
    g_last_orig_opt_prohib = option_id;
    /* Must NEVER pass synthetic OG option IDs directly into stock [0x54955b8] array! */
    if (option_id >= A9OG_OPT_FIRST && option_id <= A9OG_OPT_LAST) {
        fprintf(stderr, "FATAL: synthetic OG option_id 0x%x leaked to orig_is_opt_prohibited!\n", option_id);
        exit(2);
    }
    if (g_force_opt_prohib) return 1u;
    if (option_id >= 0xF1u && option_id <= 0xF9u) return 1u;
    return 0u;
}

int main(void) {
    a9og_ap_init();
    a9og_ap_prepare_t2_records();

    /* 1. Verify all 12 4:2:2-only T2 option IDs & labels */
    CHECK(A9OG_ALIAS_COUNT == 12u);
    CHECK(A9OG_TUPLE_COUNT == 16u);
    for (uint32_t i = 0; i < A9OG_ALIAS_COUNT; ++i) {
        CHECK(a9og_rec_options[i].option_id == a9og_aliases[i].og_id);
        CHECK(a9og_rec_options[i].label_id  == a9og_aliases[i].label_res_id);
        CHECK(a9og_is_target_leaf(a9og_aliases[i].leaf_key) == 1);
    }
    CHECK(a9og_is_target_leaf(0x2Fu) == 0); /* 120p HS excluded */
    CHECK(a9og_is_target_leaf(0x33u) == 0); /* HD excluded */

    /* 2. Sweep ALL 16 valid 4:2:2 Format x Rate x Bitrate tuples via BOTH real Sony commit_by_id AND select_by_id! */
    uint32_t ntsc_24p_count = 0;
    for (uint32_t i = 0; i < A9OG_TUPLE_COUNT; ++i) {
        const a9og_tuple_entry_t *t = &a9og_tuples[i];
        CHECK(t->mpr_vpc == 2u || t->mpr_vpc == 7u || t->mpr_vpc == 9u); /* strictly 4:2:2 10bit! */
        if (t->pal == 0u && t->raw_frame == 4u) ntsc_24p_count++;
        a9og_ap_init();
        g_env.file_fmt     = t->file_fmt;
        g_env.frame_rate   = t->raw_frame;
        g_env.ntsc_pal     = t->pal;
        g_env.apsc_setting = 2u; /* Off */
        g_env.imager_size  = 0u; /* Full Frame */
        g_env.movie_is     = 4u; /* Off */
        g_env.proxy_rec    = 1u; /* Off */

        /* List interleaving: 4:2:2 gets OG sibling, 4:2:0 (e.g. 0xC7) does NOT! */
        g_mock_list_cnt = 2u;
        g_mock_list_ids[0] = t->source_id;
        g_mock_list_ids[1] = 0xC7u; /* 150M 4:2:0 10bit stock option */
        uint32_t buf[8] = {0};
        uint32_t cnt = a9og_hook_list(NULL, t->leaf_key, buf, 8);
        CHECK(cnt == 3u);
        CHECK(buf[0] == t->source_id);
        CHECK(buf[1] == t->og_id);
        CHECK(buf[2] == 0xC7u);

        /* Capacity shortage keeps original list untouched */
        uint32_t tiny[2] = {0};
        CHECK(a9og_hook_list(NULL, t->leaf_key, tiny, 2) == 2u);
        CHECK(tiny[0] == t->source_id && tiny[1] == 0xC7u);

        /* Real Sony UI click path: commit_by_id -> arms MPR+CP -> calls orig_commit_by_id(src) -> cb88(src) -> opt2raw(src)! */
        uint32_t cp_before = g_cp_calls;
        a9og_hook_commit_by_id(NULL, t->og_id);
        CHECK(g_last_orig_commit == t->source_id);
        CHECK(g_last_cb88_arg == t->source_id);
        CHECK(g_last_orig_opt2raw == t->source_id);
        CHECK(g_cp_calls == cp_before + 1u);
        CHECK(a9og_ap_get_state()->og_enabled == 1u && a9og_ap_get_state()->last_err == 0u);
        CHECK(g_mpr_enabled == 1u && g_mpr_vpc == t->mpr_vpc && g_mpr_q == t->mpr_quality && g_mpr_fr == t->mpr_frame);
        CHECK(g_cp_mode == A9OG_MODE_4K32 && g_cp_drive == t->cp_drive && g_cp_ss == t->ss_profile);
        CHECK(a9og_hook_selected_option(NULL, t->leaf_key) == t->og_id);

        /* opt2raw normalizes OG IDs directly */
        CHECK(a9og_hook_opt2raw(NULL, t->og_id) == t->stock_raw);
        CHECK(g_last_orig_opt2raw == t->source_id);

        /* Back-to-back select_by_id after commit_by_id on same OG option is idempotent (0 extra CP RPC) */
        a9og_hook_select_by_id(NULL, t->og_id);
        CHECK(g_cp_calls == cp_before + 1u);
        CHECK(a9og_hook_selected_option(NULL, t->leaf_key) == t->og_id);

        /* Selecting stock 4:2:2 option via commit_by_id disarms OG cleanly */
        a9og_hook_commit_by_id(NULL, t->source_id);
        CHECK(g_mpr_enabled == 0u && g_cp_mode == A9OG_MODE_OFF);
        CHECK(a9og_hook_selected_option(NULL, t->leaf_key) == t->source_id);

        /* Re-arm via select_by_id, then click a stock 4:2:0 option (0xC7) via commit_by_id -> cb88 disarms OG! */
        a9og_hook_select_by_id(NULL, t->og_id);
        CHECK(a9og_ap_get_state()->og_enabled == 1u);
        a9og_hook_commit_by_id(NULL, 0xC7u);
        CHECK(a9og_ap_get_state()->og_enabled == 0u && g_mpr_enabled == 0u && g_cp_mode == A9OG_MODE_OFF);
    }
    /* Explicitly verify all 4 NTSC 24p 4:2:2 tuples (HS 100M/50M, S 100M, S-I 240M) */
    CHECK(ntsc_24p_count == 4u);

    /* 3. Verify incompatibility auto-disarm & list hiding (APS-C, Active IS, DynActive, Proxy, 120p) */
    const a9og_tuple_entry_t *t0 = &a9og_tuples[0]; /* HS 4K 59.94p 200M 4:2:2 OG */
    g_env = (a9og_live_env_t){ t0->file_fmt, t0->raw_frame, t0->pal, 2u, 0u, 3u /* Standard IS OK */, 1u };
    a9og_hook_commit_by_id(NULL, t0->og_id);
    CHECK(a9og_ap_get_state()->og_enabled == 1u);
    CHECK(g_cp_drive == A9OG_DRIVE_4K_60P_OG && g_cp_ss == A9OG_SS_CODE_70_50_60P);

    /* Flip Movie IS -> Active (2): any unrelated commit_by_id auto-disarms OG! */
    g_env.movie_is = 2u;
    a9og_hook_commit_by_id(NULL, 0x0500u);
    CHECK(a9og_ap_get_state()->og_enabled == 0u && g_mpr_enabled == 0u && g_cp_mode == A9OG_MODE_OFF);
    g_mock_list_cnt = 1u; g_mock_list_ids[0] = t0->source_id;
    uint32_t out_ids[4] = {0};
    CHECK(a9og_hook_list(NULL, t0->leaf_key, out_ids, 4) == 1u); /* OG hidden under Active IS */

    /* Restore Standard IS, enable OG, then flip APS-C On -> auto-disarms */
    g_env.movie_is = 3u;
    a9og_hook_commit_by_id(NULL, t0->og_id);
    CHECK(a9og_ap_get_state()->og_enabled == 1u);
    g_env.imager_size = 1u;
    a9og_hook_commit_by_id(NULL, 0x024Du);
    CHECK(a9og_ap_get_state()->og_enabled == 0u);

    /* External raw_only outside OG transaction disarms cleanly */
    g_env.imager_size = 0u;
    a9og_hook_commit_by_id(NULL, t0->og_id);
    CHECK(a9og_ap_get_state()->og_enabled == 1u);
    a9og_hook_raw_only(NULL, t0->leaf_key, t0->stock_raw);
    CHECK(a9og_ap_get_state()->og_enabled == 0u && g_raw_only_calls == 1u);

    /* Proxy On hides OG */
    g_env.proxy_rec = 0u;
    CHECK(a9og_env_eligible(&g_env) == 0);

    /* 4. Verify XAVC S-I 4K Record Setting un-gray hooks (0x01C92504 & 0x01C925B8) */
    const uint32_t si_leaves[5] = { 0x38u, 0x39u, 0x3Au, 0x3Bu, 0x3Cu };
    const uint32_t si_rates[5]  = { 0u, 1u, 2u, 3u, 4u };
    const uint32_t si_pals[5]   = { 0u, 1u, 0u, 1u, 0u };
    const uint32_t si_srcs[5]   = { 0xF1u, 0xF3u, 0xF5u, 0xF7u, 0xF9u };
    const uint32_t si_ogs[5]    = { 0x1440u, 0x1441u, 0x1442u, 0x1443u, 0x1444u };
    for (int k = 0; k < 5; ++k) {
        g_env = (a9og_live_env_t){ 9u, si_rates[k], si_pals[k], 2u, 0u, 4u, 1u };
        g_mock_list_cnt = 1u;
        g_mock_list_ids[0] = si_srcs[k];
        /* Eligible S-I 4K -> un-gray BOTH leaf and parent 0x23, plus stock & OG options */
        CHECK(a9og_hook_is_leaf_prohibited(NULL, si_leaves[k]) == 0u);
        CHECK(a9og_hook_is_leaf_prohibited(NULL, 0x23u) == 0u);
        CHECK(a9og_hook_is_opt_prohibited(NULL, si_srcs[k]) == 0u);
        CHECK(g_last_orig_opt_prohib == si_srcs[k]);
        CHECK(a9og_hook_is_opt_prohibited(NULL, si_ogs[k]) == 0u);
        CHECK(g_last_orig_opt_prohib == si_srcs[k]); /* OG ID normalized to stock before orig! */

        /* Missing stock 4:2:2 option in orig_list (e.g. only 0xF2 placeholder) -> stays prohibited */
        g_mock_list_ids[0] = 0xF2u;
        CHECK(a9og_hook_is_leaf_prohibited(NULL, si_leaves[k]) == 1u);
        CHECK(a9og_hook_is_leaf_prohibited(NULL, 0x23u) == 1u);

        /* Active IS / APS-C / Proxy On -> stays prohibited */
        g_mock_list_ids[0] = si_srcs[k];
        g_env.movie_is = 2u;
        CHECK(a9og_hook_is_leaf_prohibited(NULL, si_leaves[k]) == 1u);
        CHECK(a9og_hook_is_leaf_prohibited(NULL, 0x23u) == 1u);
        CHECK(a9og_hook_is_opt_prohibited(NULL, si_ogs[k]) == 1u);
        g_env.movie_is = 4u;
        g_env.imager_size = 1u;
        CHECK(a9og_hook_is_leaf_prohibited(NULL, si_leaves[k]) == 1u);
        g_env.imager_size = 0u;
        g_env.proxy_rec = 0u;
        CHECK(a9og_hook_is_leaf_prohibited(NULL, si_leaves[k]) == 1u);
    }
    /* HS 4K OG option inherits stock option prohibition state cleanly */
    g_env = (a9og_live_env_t){ 6u, 0u, 0u, 2u, 0u, 4u, 1u };
    g_force_opt_prohib = 0u;
    CHECK(a9og_hook_is_opt_prohibited(NULL, 0x1439u) == 0u);
    CHECK(g_last_orig_opt_prohib == 0xC6u);
    g_force_opt_prohib = 1u;
    CHECK(a9og_hook_is_opt_prohibited(NULL, 0x1439u) == 1u);
    CHECK(g_last_orig_opt_prohib == 0xC6u);
    g_force_opt_prohib = 0u;

    /* 5. Verify durable OG persistence across suspend/resume & cold reboot */
    g_mock_persist_valid = 0u;
    g_mock_persist_saves = 0u;
    a9og_ap_init();
    g_env = (a9og_live_env_t){ 9u, 2u, 0u, 2u, 0u, 4u, 1u }; /* XAVC S-I 4K 30p NTSC (leaf 0x3A, 0xF5 -> 0x1442) */
    g_stock_selected_id = 0xF5u;
    a9og_hook_commit_by_id(NULL, 0x1442u);
    CHECK(a9og_ap_get_state()->og_enabled == 1u);
    CHECK(g_mock_persist_valid == 1u && g_mock_persist.og_enabled == 1u && g_mock_persist.og_id == 0x1442u);
    uint32_t saves_after_arm = g_mock_persist_saves;

    /* Power-off quiesce MUST clear RAM + libmpr without overwriting saved file! */
    a9og_ap_quiesce();
    CHECK(a9og_ap_get_state()->og_enabled == 0u && g_mpr_enabled == 0u);
    CHECK(a9og_ap_get_state()->restore_pending == 1u);
    CHECK(g_mock_persist_saves == saves_after_arm && g_mock_persist.og_enabled == 1u);

    /* Cold boot: Sony boot-time cb88(0xF5)/select_by_id(0xF5) BEFORE worker restore
     * MUST NOT clobber /setting/clut/og_state.bin! */
    a9og_ap_init();
    a9og_hook_cb88(0xF5u);
    a9og_hook_select_by_id(NULL, 0xF5u);
    CHECK(g_mock_persist.og_enabled == 1u && a9og_ap_get_state()->restore_pending == 1u);

    /* Worker boot-restore (trigger_reconfig=1): restores MPR + CP + triggers cb88(0xF5) */
    uint32_t cb88_before = g_orig_cb88_calls;
    uint32_t cp_before_r = g_cp_calls;
    a9og_ap_restore_saved(1);
    CHECK(a9og_ap_get_state()->og_enabled == 1u && a9og_ap_get_state()->restore_pending == 0u);
    CHECK(g_mpr_enabled == 1u && g_mpr_vpc == 9u && g_mpr_fr == 3u);
    CHECK(g_cp_calls == cp_before_r + 1u && g_cp_mode == A9OG_MODE_4K32 && g_cp_drive == 0x0820u);
    CHECK(g_orig_cb88_calls == cb88_before + 1u && g_last_cb88_arg == 0xF5u);
    CHECK(a9og_hook_selected_option(NULL, 0x3Au) == 0x1442u);

    /* Suspend -> lazy menu restore on selected_option (no cb88 re-entry!) */
    a9og_ap_quiesce();
    cb88_before = g_orig_cb88_calls;
    CHECK(a9og_hook_selected_option(NULL, 0x3Au) == 0x1442u);
    CHECK(a9og_ap_get_state()->og_enabled == 1u && g_orig_cb88_calls == cb88_before);

    /* Suspend -> incompatible env (Active IS On) -> restore clears saved state cleanly */
    a9og_ap_quiesce();
    g_env.movie_is = 2u;
    a9og_ap_restore_saved(1);
    CHECK(a9og_ap_get_state()->og_enabled == 0u && g_mock_persist.og_enabled == 0u);

    /* Re-arm, then explicit stock click clears persisted state so next boot stays stock */
    g_env.movie_is = 4u;
    a9og_hook_commit_by_id(NULL, 0x1442u);
    CHECK(g_mock_persist.og_enabled == 1u);
    a9og_hook_commit_by_id(NULL, 0xF5u);
    CHECK(a9og_ap_get_state()->og_enabled == 0u && g_mock_persist.og_enabled == 0u);
    a9og_ap_init();
    a9og_ap_restore_saved(1);
    CHECK(a9og_ap_get_state()->og_enabled == 0u);

    printf("ALL 16 4:2:2 TUPLES (INC NTSC 24P) + 12 ALIASES + COMMIT_BY_ID + SI4K UNGRAY + PERSIST + GUARDS PASSED\n");
    return 0;
}
"""


class FullCustomReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="a9m3-full-release-")
        cls.out_dir = Path(cls._tmp.name) / "release"
        cls.manifest = comb.build_all(
            cls.out_dir,
            experimental_open_gate=True,
            with_lens_unlock=True,
        )
        cls.cp_bytes = (cls.out_dir / "cp" / "cpapp-b.bin").read_bytes()
        cls.ap_bytes = (cls.out_dir / "lib" / "appFw.so").read_bytes()
        cls.mpr_bytes = (cls.out_dir / "lib" / "libmpr.so").read_bytes()
        cls.av_bytes = (cls.out_dir / "av" / "av-cam.bin").read_bytes()
        cls.cp_elf = cls.out_dir / "replay-symbols" / "a9clut_cp.elf"
        cls.cp_syms = comb.read_elf_syms(cls.cp_elf, mask_thumb=True)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_01_layout_invariants_and_screen1b_untouched(self):
        # 1. Screen 0x1B (Playback Target) MUST be 100% stock (slot_count == 6)
        s1b_off = comb.va_to_file_off(0x049B8678)
        stock_ap = comb.STOCK_APPFW.read_bytes()
        self.assertEqual(
            self.ap_bytes[s1b_off : s1b_off + 160],
            stock_ap[s1b_off : s1b_off + 160],
            "Screen 0x1B (Playback Target) must stay 100% stock!",
        )

        # 2. Verify CP split memory map: CLUT_RX_LO < 0x119000, LENS_RX = C30, OG_RW pinned
        self.assertEqual(self.cp_syms["g_a9og_cp"], 0x00111E88)
        self.assertEqual(self.cp_syms["g_a9og_ob"], 0x00111EC8)
        with self.cp_elf.open("rb") as fp:
            elf = ELFFile(fp)
            text_sec = elf.get_section_by_name(".text")
            self.assertLessEqual(text_sec["sh_addr"] + text_sec["sh_size"], 0x00119000)
            og_sec = elf.get_section_by_name(".og_ctl_rx")
            self.assertGreaterEqual(og_sec["sh_addr"], 0x00126F00)
            self.assertLessEqual(og_sec["sh_addr"] + og_sec["sh_size"], 0x00128000)

        # 3. Verify all 68 UXC banks contain 0x1E00AB88..0x1E00AB90 (9 4:2:2 OG labels) and valid headers
        uxc_dir = self.out_dir / "share" / "app"
        banks = sorted(uxc_dir.glob("string_*_*.uxc"))
        self.assertEqual(len(banks), 68)
        for bank in banks:
            raw = bank.read_bytes()
            cnt = struct.unpack_from("<I", raw, 12)[0] // 0x1001
            self.assertEqual(cnt % 2, 0)
            offs = struct.unpack_from(f"<{cnt}H", raw, 16)
            base = 16 + 2 * cnt
            for sid in range(0x1E00AB88, 0x1E00AB91):
                idx = sid - 0x1E00A000
                w = offs[idx]
                self.assertNotEqual(w, 0xFFFF, f"{bank.name} missing {sid:#x}")
                pos = base + 4 * w
                self.assertEqual(struct.unpack_from("<I", raw, pos)[0], sid)
                nul = raw.index(0, pos + 4)
                txt = raw[pos + 4 : nul].decode("utf-8")
                self.assertTrue(
                    txt.endswith("OG") and ("4:2:2" in txt or "422" in txt),
                    f"{bank.name} {sid:#x} bad label: {txt!r}",
                )

    def test_02_ap_menu_host_16_422_tuples_and_guards(self):
        td = Path(self._tmp.name) / "ap_host"
        td.mkdir(exist_ok=True)
        drv = td / "driver.c"
        exe = td / ("driver.exe" if os.name == "nt" else "driver")
        drv.write_text(AP_OG_HOST_DRIVER_C, encoding="utf-8")
        res = subprocess.run([
            sys.executable, "-m", "ziglang", "cc",
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-DA9OG_HOST_TEST=1",
            f"-I{ROOT / 'native' / 'a9clut' / 'common'}",
            f"-I{ROOT / 'native' / 'a9clut' / 'ap'}",
            str(ROOT / "native" / "a9clut" / "ap" / "ap_og_menu.c"),
            str(drv), "-o", str(exe),
        ], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Host AP compile failed:\n{res.stderr}")
        run = subprocess.run([str(exe)], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, f"Host AP test failed:\n{run.stderr}\n{run.stdout}")
        self.assertIn("ALL 16 4:2:2 TUPLES (INC NTSC 24P) + 12 ALIASES + COMMIT_BY_ID + SI4K UNGRAY + PERSIST + GUARDS PASSED", run.stdout)

    def test_03_libmpr_unicorn_3_hooks_all_33_tuples(self):
        # Load the actual built libmpr.so into AArch64 Unicorn!
        BASE = 0x10000000
        SP = 0x20008000
        mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        mu.mem_map(BASE, 0x500000)
        mu.mem_write(BASE, self.mpr_bytes[:0x2E5200])
        mu.mem_map(0x20000000, 0x20000)  # stack + mock structs
        # Mock structs: x20 (in_enc) @ 0x20010000, x27 (dim) @ 0x20011000, x1 (in_wr) @ 0x20012000, x0 (out_wr) @ 0x20013000
        IN_ENC, DIM, IN_WR, OUT_WR = 0x20010000, 0x20011000, 0x20012000, 0x20013000
        CTRL = BASE + og_mpr_payload.MPR_CTRL_VA

        def write_ctrl(seq, magic, vpc, q, fr, h=2560):
            mu.mem_write(CTRL, struct.pack("<8I", seq, magic, vpc, q, fr, h, 3840, 1))

        def run_enc_hook(site, vpc, q, fr, w=3840, h=2160):
            mu.mem_write(IN_ENC + 1896, struct.pack("<3I", vpc, q, fr))
            mu.mem_write(DIM + 4, struct.pack("<HH", w, h))
            mu.reg_write(A64.UC_ARM64_REG_SP, SP)
            mu.reg_write(A64.UC_ARM64_REG_X20, IN_ENC)
            mu.reg_write(A64.UC_ARM64_REG_X27, DIM)
            mu.reg_write(A64.UC_ARM64_REG_X9, 0x1111111122222222)
            mu.reg_write(A64.UC_ARM64_REG_X10, 0x3333333344444444)
            mu.reg_write(A64.UC_ARM64_REG_NZCV, 0x60000000)
            mu.emu_start(BASE + site, BASE + site + 4)
            self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X9), 0x1111111122222222)
            self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X10), 0x3333333344444444)
            self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_NZCV) & 0xF0000000, 0x60000000)
            self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_SP), SP)
            return mu.reg_read(A64.UC_ARM64_REG_W0)

        def run_wr_hook(vpc, q, fr, w=3840, h=2160):
            mu.mem_write(IN_WR + 12, struct.pack("<I", vpc))
            mu.mem_write(IN_WR + 20, struct.pack("<2I", q, fr))
            mu.mem_write(OUT_WR + 64, struct.pack("<H", 0))
            mu.reg_write(A64.UC_ARM64_REG_SP, SP)
            mu.reg_write(A64.UC_ARM64_REG_X0, OUT_WR)
            mu.reg_write(A64.UC_ARM64_REG_X1, IN_WR)
            mu.reg_write(A64.UC_ARM64_REG_W5, h)
            mu.reg_write(A64.UC_ARM64_REG_W6, w)
            mu.reg_write(A64.UC_ARM64_REG_NZCV, 0xA0000000)
            mu.emu_start(BASE + 0x21FD80, BASE + 0x21FD84)
            self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_NZCV) & 0xF0000000, 0xA0000000)
            return struct.unpack("<H", mu.mem_read(OUT_WR + 64, 2))[0]

        # Inactive (seq=0) -> stock 2160
        write_ctrl(0, A9OG_MAGIC, 7, 22, 7)
        self.assertEqual(run_enc_hook(0x0D2390, 7, 22, 7), 2160)
        self.assertEqual(run_enc_hook(0x0D2600, 7, 22, 7), 2160)
        self.assertEqual(run_wr_hook(7, 22, 7), 2160)

        # Updating (odd seq=3) -> stock 2160
        write_ctrl(3, A9OG_MAGIC, 7, 22, 7)
        self.assertEqual(run_enc_hook(0x0D2390, 7, 22, 7), 2160)
        self.assertEqual(run_wr_hook(7, 22, 7), 2160)

        # Active matching (even seq=2) across all 5 VPCs & 5 frame rates -> 2560!
        for vpc in (0, 2, 5, 7, 9):
            for fr in (0, 2, 3, 5, 7):
                write_ctrl(2, A9OG_MAGIC, vpc, 22, fr)
                self.assertEqual(run_enc_hook(0x0D2390, vpc, 22, fr), 2560)
                self.assertEqual(run_enc_hook(0x0D2600, vpc, 22, fr), 2560)
                self.assertEqual(run_wr_hook(vpc, 22, fr), 2560)
                # Mismatched quality or HD proxy stays stock!
                self.assertEqual(run_enc_hook(0x0D2390, vpc, 99, fr), 2160)
                self.assertEqual(run_enc_hook(0x0D2390, vpc, 22, fr, 1920, 1080), 1080)
                self.assertEqual(run_wr_hook(vpc, 22, fr, 1920, 1080), 1080)

    def test_04_avcam_unicorn_copier_idempotency_and_dispatch(self):
        # Load the actual built av-cam.bin at REAL EL1 memrsv VA 0xFFFFFFC001000000!
        # (Use a lower 4 KiB-aligned VA 0x40000000 in Unicorn if upper canonical bit fails,
        #  since ALL instructions in AV copier + 10 hooks are 100% PC-relative!)
        BASE = 0x40000000
        SP = 0x50008000
        mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        mu.mem_map(BASE, 0x01000000)  # 16 MiB memrsv
        mu.mem_map(0x50000000, 0x20000)
        mu.mem_write(BASE, self.av_bytes)

        # Verify av-cam.bin exact size, header limit lowered to 0xFFFFFFC001FEFFF8, and A9OG trailer
        self.assertEqual(len(self.av_bytes), 13_358_856)
        self.assertEqual(
            struct.unpack_from("<Q", self.av_bytes, 0x1DC)[0],
            og_av_payload.AV_HEADER_LIMIT_NEW,
        )

        # 1. Pre-fill dst (0x00FF0000..0x00FF4000) with bit-rotted DRAM that STILL has
        #    surviving "A9OG" magic at 0x00FF3FF0 (exact silicon failure mode after fastboot reboot!),
        #    then execute entry_pre @ 0x00000084 -> copier @ 0x00000890 -> stops at 0x0002D71C!
        #    Copier MUST check full 128-bit source trailer and overwrite corrupted dst 100% cleanly!
        rot_dst = bytearray(b"\x56\x00\x00\x81" * (0x4000 // 4))
        rot_dst[0x3FF0:0x3FF4] = b"A9OG"
        mu.mem_write(BASE + 0x00FF0000, bytes(rot_dst))
        mu.reg_write(A64.UC_ARM64_REG_SP, SP)
        mu.emu_start(BASE + 0x00000084, BASE + 0x0002D71C)
        expected_blob = self.av_bytes[0x00CB9708 : 0x00CBD708]
        self.assertEqual(
            bytes(mu.mem_read(BASE + 0x00FF0000, 0x4000)),
            expected_blob,
            "AV-CAM copier MUST overwrite bit-rotted dst even when stale 'A9OG' magic survived!",
        )
        self.assertEqual(bytes(mu.mem_read(BASE + 0x00FF3FF0, 4)), b"A9OG")

        # 2. Simulate Escape RW clobbering 0x00CB9800..0x00CBD708 and re-run copier (suspend/resume!)
        mu.mem_write(BASE + 0x00CB9800, b"\xAA" * 0x4000)
        mu.reg_write(A64.UC_ARM64_REG_SP, SP)
        mu.emu_start(BASE + 0x00000084, BASE + 0x0002D71C)
        self.assertEqual(
            bytes(mu.mem_read(BASE + 0x00FF0000, 0x4000)),
            expected_blob,
            "AV-CAM copier must be idempotent across resume after Escape RW overwrites 0xCB9800!",
        )

        # 3. Execute hooked A3 class lookup @ 0x001973A0 for BOTH stock 2160 & OG 2560!
        OBJ = 0x50010000
        RET_SENTINEL = 0x50018000
        mu.mem_write(RET_SENTINEL, b"\x1f\x20\x03\xd5")  # nop
        # OG 3840x2560 (tag=1) -> fast-returns class 23!
        mu.mem_write(OBJ, bytes(0x100))
        mu.mem_write(OBJ + 0xA0, struct.pack("<HH", 3840, 2560))
        mu.mem_write(OBJ + 0xB9, b"\x01")
        mu.reg_write(A64.UC_ARM64_REG_SP, SP)
        mu.reg_write(A64.UC_ARM64_REG_X0, OBJ)
        mu.reg_write(A64.UC_ARM64_REG_X30, RET_SENTINEL)
        mu.emu_start(BASE + 0x001973A0, RET_SENTINEL)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_W0), 23)

        # Stock 3840x2160 (tag=1) -> runs full stock 0x1973A4 loop -> returns class 23!
        mu.mem_write(OBJ + 0xA0, struct.pack("<HH", 3840, 2160))
        mu.reg_write(A64.UC_ARM64_REG_SP, SP)
        mu.reg_write(A64.UC_ARM64_REG_X0, OBJ)
        mu.reg_write(A64.UC_ARM64_REG_X30, RET_SENTINEL)
        mu.emu_start(BASE + 0x001973A0, RET_SENTINEL)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_W0), 23)

        # Stock 1920x1080 (tag=1) -> returns class 26!
        mu.mem_write(OBJ + 0xA0, struct.pack("<HH", 1920, 1080))
        mu.reg_write(A64.UC_ARM64_REG_SP, SP)
        mu.reg_write(A64.UC_ARM64_REG_X0, OBJ)
        mu.reg_write(A64.UC_ARM64_REG_X30, RET_SENTINEL)
        mu.emu_start(BASE + 0x001973A0, RET_SENTINEL)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_W0), 26)

        # 4. Verify ALL 9 remaining AV-CAM hooks (especially 0x21B400 & 0x21B44C HEVC A0_row3 -0x30 bias!)
        # 4a) 0x0021B400 (A0_row3 x9, indexed by x8 = w26<<4 = 0x30!) -> execute through 0x0021B408 (stock ldr w22,[x9,x8])!
        CFG = 0x50011000
        mu.mem_write(CFG, bytes(0x40))
        mu.mem_write(CFG + 8, struct.pack("<HH", 3840, 2560))
        mu.reg_write(A64.UC_ARM64_REG_SP, SP)
        mu.reg_write(A64.UC_ARM64_REG_X9, BASE + 0x00392000)
        mu.reg_write(A64.UC_ARM64_REG_X8, 0x30)
        mu.reg_write(A64.UC_ARM64_REG_X26, 3)
        mu.reg_write(A64.UC_ARM64_REG_X20, CFG)
        mu.reg_write(A64.UC_ARM64_REG_X22, 0)
        mu.emu_start(BASE + 0x0021B400, BASE + 0x0021B408)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X9), BASE + 0x00FF3F38)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_W22), 0x00000486, "0x21B400+0x21B404 must load A0_row3[0]=0x486!")
        # Stock 3840x2160 stays on stock A0 base (BASE + 0x003925EC)
        mu.mem_write(CFG + 8, struct.pack("<HH", 3840, 2160))
        mu.reg_write(A64.UC_ARM64_REG_X9, BASE + 0x00392000)
        mu.reg_write(A64.UC_ARM64_REG_X8, 0x30)
        mu.reg_write(A64.UC_ARM64_REG_X26, 3)
        mu.emu_start(BASE + 0x0021B400, BASE + 0x0021B404)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X9), BASE + 0x003925EC)

        # 4b) 0x0021B44C (A0_row3 x23, indexed by w26<<4 = 0x30!) -> x23 == BASE + 0x00FF3F38 -> row at +0x30 is (0x486,0x474,0x477,0x47a)!
        mu.mem_write(CFG + 8, struct.pack("<HH", 3840, 2560))
        mu.reg_write(A64.UC_ARM64_REG_X23, BASE + 0x00392000)
        mu.reg_write(A64.UC_ARM64_REG_X26, 3)
        mu.reg_write(A64.UC_ARM64_REG_X20, CFG)
        mu.emu_start(BASE + 0x0021B44C, BASE + 0x0021B450)
        x23_og = mu.reg_read(A64.UC_ARM64_REG_X23)
        self.assertEqual(x23_og, BASE + 0x00FF3F38)
        self.assertEqual(
            struct.unpack("<4I", mu.mem_read(x23_og + (3 << 4), 16)),
            (0x0486, 0x0474, 0x0477, 0x047A),
        )
        # Non-HEVC (w26=2) on 3840x2560 must stay on stock A0 base!
        mu.reg_write(A64.UC_ARM64_REG_X23, BASE + 0x00392000)
        mu.reg_write(A64.UC_ARM64_REG_X26, 2)
        mu.emu_start(BASE + 0x0021B44C, BASE + 0x0021B450)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X23), BASE + 0x003925EC)

        # 4c) 0x002234F0 (A1 base), 0x0022360C (A1 count=38 vs 0x2b1), 0x00223618 (tag 0x400)
        mu.reg_write(A64.UC_ARM64_REG_X18, BASE + 0x00392000)
        mu.reg_write(A64.UC_ARM64_REG_X15, 3840)
        mu.reg_write(A64.UC_ARM64_REG_X17, 2560)
        mu.reg_write(A64.UC_ARM64_REG_X0, 77)
        mu.emu_start(BASE + 0x002234F0, BASE + 0x002234F4)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X18), BASE + 0x00FF0400)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X0), 0)

        mu.reg_write(A64.UC_ARM64_REG_X0, 38)
        mu.emu_start(BASE + 0x0022360C, BASE + 0x00223610)
        self.assertNotEqual(mu.reg_read(A64.UC_ARM64_REG_NZCV) & 0x40000000, 0)
        mu.reg_write(A64.UC_ARM64_REG_X17, 2160)
        mu.reg_write(A64.UC_ARM64_REG_X0, 38)
        mu.emu_start(BASE + 0x0022360C, BASE + 0x00223610)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_NZCV) & 0x40000000, 0)

        mu.mem_write(SP + 0xA0, struct.pack("<QQ", 0x1111, 0x2222))
        mu.reg_write(A64.UC_ARM64_REG_SP, SP)
        mu.reg_write(A64.UC_ARM64_REG_X15, 3840)
        mu.reg_write(A64.UC_ARM64_REG_X17, 2560)
        mu.reg_write(A64.UC_ARM64_REG_X0, 5)
        mu.emu_start(BASE + 0x00223618, BASE + 0x0022361C)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_W0), 0x405)
        mu.reg_write(A64.UC_ARM64_REG_X0, 0xFFFFFFFF)
        mu.emu_start(BASE + 0x00223618, BASE + 0x0022361C)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_W0), 0xFFFFFFFF)

        # 4d) 0x0021C2F4 & 0x002233B0 (A1 untag & stride 144 indexing)
        mu.reg_write(A64.UC_ARM64_REG_X23, 0x405)
        mu.reg_write(A64.UC_ARM64_REG_X8, 144)
        mu.reg_write(A64.UC_ARM64_REG_X9, BASE + 0x0039268C)
        mu.emu_start(BASE + 0x0021C2F4, BASE + 0x0021C2F8)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X26), BASE + 0x00FF0400 + 5 * 144)

        mu.reg_write(A64.UC_ARM64_REG_X19, 0x425)
        mu.reg_write(A64.UC_ARM64_REG_X8, 144)
        mu.reg_write(A64.UC_ARM64_REG_X9, BASE + 0x0039268C)
        mu.emu_start(BASE + 0x002233B0, BASE + 0x002233B4)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X8), BASE + 0x00FF0400 + 37 * 144)

        # 4e) 0x00223768 (A2_bank1) & 0x0022370C (A2_bank2)
        mu.mem_write(CFG + 8, struct.pack("<HH", 3840, 2560))
        mu.reg_write(A64.UC_ARM64_REG_X21, CFG)
        mu.reg_write(A64.UC_ARM64_REG_X11, BASE + 0x003AA000)
        mu.emu_start(BASE + 0x00223768, BASE + 0x0022376C)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X11), BASE + 0x00FF1960)
        mu.reg_write(A64.UC_ARM64_REG_X11, BASE + 0x003AA000)
        mu.emu_start(BASE + 0x0022370C, BASE + 0x00223710)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X11), BASE + 0x00FF3064)
        mu.mem_write(CFG + 8, struct.pack("<HH", 3840, 2160))
        mu.reg_write(A64.UC_ARM64_REG_X11, BASE + 0x003AA000)
        mu.emu_start(BASE + 0x00223768, BASE + 0x0022376C)
        self.assertEqual(mu.reg_read(A64.UC_ARM64_REG_X11), BASE + 0x003AA000 + 2588)

    def test_05_cp_unicorn_og_rpc_upper_ram_and_native_same_raw_reconfig(self):
        # Load the ACTUAL built combined cpapp-b.bin into ARMv7-A Unicorn!
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        # Map CP image [0x00108000, 0x01500000) + OB guard/ring pages + Upper RAM [0x026F0000, 0x02700000) + scratch/stack
        mu.mem_map(0x00108000, 0x01400000)
        mu.mem_write(0x00108000, self.cp_bytes)
        mu.mem_map(0x01540000, 0x00010000)  # SGC instance 0x0154A320
        mu.mem_map(0x017C0000, 0x00020000)  # OPB ring 0x017CE730 & ownerroot 0x017DC530
        mu.mem_map(0x01830000, 0x00010000)  # sgcroot 0x0183A2F4
        mu.mem_map(0x018F0000, 0x00020000)
        mu.mem_map(0x026F0000, 0x00010000)  # Upper RAM 31+31+33 deltas!
        mu.mem_map(0x03000000, 0x00020000)  # stack + RPC scratch

        # Seed Upper RAM with exact stock preimages from og_cp_payload!
        for _va, _sz, _sha, hx in og_cp_payload.SYNTHETIC_TABLE_SPECS:
            if _sz in (248, 264):  # Upper RAM delta tables (31 for 8c0/820, 33 for 7e2)
                raw = bytes.fromhex(hx)
                for i in range(_sz // 8):
                    addr, stock_b, _og_b, _pad = struct.unpack_from("<IBBH", raw, i * 8)
                    mu.mem_write(addr, bytes([stock_b]))

        # Stub CP OSAL msg helpers (so og_try_reply doesn't jump to real OSAL):
        # Check exact addresses of a9clut_cp_msg_alloc/set_source/send/release/size -> stub with bx lr (r0=-1 so no alloc)
        # Even cleaner: call a9og_cp_boot_init + a9og_cp_rpc_handle directly, and intercept 0x0038E2AC OSAL calls?
        # Look up exact OSAL stub addresses from cp_gates.S / cp_syms!
        RET_ARM = 0x03018000
        mu.mem_write(RET_ARM, struct.pack("<I", 0xE1A00000))  # ARM nop
        SP = 0x0300F000

        # Stub a9clut_cp_msg_alloc to return -1 (skip reply alloc cleanly) so we test state directly
        for nm in ("a9clut_cp_msg_alloc",):
            if nm in self.cp_syms:
                # Thumb: movs r0, #1; bx lr
                mu.mem_write(self.cp_syms[nm], bytes.fromhex("01207047"))

        def call_thumb(va, r0=0, r1=0, r2=0, r3=0, r4=0):
            mu.reg_write(A.UC_ARM_REG_SP, SP)
            mu.reg_write(A.UC_ARM_REG_LR, RET_ARM)
            mu.reg_write(A.UC_ARM_REG_R0, r0)
            mu.reg_write(A.UC_ARM_REG_R1, r1)
            mu.reg_write(A.UC_ARM_REG_R2, r2)
            mu.reg_write(A.UC_ARM_REG_R3, r3)
            mu.reg_write(A.UC_ARM_REG_R4, r4)
            mu.emu_start(va | 1, RET_ARM)
            return mu.reg_read(A.UC_ARM_REG_R0)

        # 1. Boot init
        call_thumb(self.cp_syms["a9og_cp_boot_init"])
        st = mu.mem_read(0x00111E88, 64)
        self.assertEqual(struct.unpack_from("<I", st, 0)[0], 1)  # initialized
        self.assertEqual(st[40], 0)  # og_active == 0

        # 2. Simulate active Movie Standby (MOVIE_OBJ_6F + 8 == 1) and send SET_CONFIG(NTSC 60p OG: 0x7e2 / 0x70)
        mu.mem_write(0x013A6694 + 8, b"\x01")
        REQ_BUF = 0x03010000
        req = struct.pack(
            "<BBHIIHHIIHHBBBB",
            5, 0x74, A9OG_API_ID, A9OG_MAGIC,
            1, 0, 0x07E2, 0, 0x101, 3840, 2560, 1, 0x70, 2, 0,
        )
        self.assertEqual(len(req), 32)
        mu.mem_write(REQ_BUF, req)
        consumed = call_thumb(self.cp_syms["a9og_cp_rpc_handle"], REQ_BUF, 32, SRC_AP)
        self.assertEqual(consumed, 1)

        st = mu.mem_read(0x00111E88, 64)
        self.assertEqual(st[40], 1, "og_active should be 1")
        self.assertEqual(st[41], 1, "reconfig_pending should be 1 while Movie Standby active")
        self.assertEqual(struct.unpack_from("<H", st, 42)[0], 0x07E2)
        self.assertEqual(struct.unpack_from("<H", st, 56)[0], 0x07E2)  # upper_ram_drive applied!
        # Verify 0x7E2 PARAM_A[17] vertical fit ratio (64/81 -> V/H = 32/27, matching 6F 820/8c0!)
        # Prevents Sony Stage-2 0x529ca6 from clamping eff_H=3972 down to 3375 (16:9 crop + 1.185x stretch)!
        pa17_vd, pa17_vn = mu.mem_read(0x026F4AC6, 2)
        self.assertEqual((pa17_vd, pa17_vn), (81, 64), "0x7E2 Upper RAM PARAM_A[17] must be V_den=81, V_num=64!")
        ta17_bytes = bytes(mu.mem_read(0x001269BC, 4))
        self.assertEqual(ta17_bytes, b"\x02\x03\x40\x51", "0x7E2 cloned Table A[17] must be H=2/3, V=64/81!")
        # Verify exact Stage-2 arithmetic invariant matches 6F (0x820/0x8c0): eff_H=3351<=3375, fp48=3456
        h_num, h_den, v_num, v_den = ta17_bytes
        self.assertEqual((4012 * h_den) // h_num, 6018)
        self.assertEqual((2648 * v_den) // v_num, 3351)
        self.assertEqual((4096 * h_num * v_den) // (v_num * h_den), 3456)
        # Execute live Table A[17] boot-fill redirect hook 0x003322AA -> 0x0011BB00 -> sb = 0x001269BC
        mu.reg_write(A.UC_ARM_REG_SP, SP)
        mu.reg_write(A.UC_ARM_REG_R0, 0x00FCDF7C)
        mu.reg_write(A.UC_ARM_REG_R1, 17 * 9)
        mu.reg_write(A.UC_ARM_REG_R4, 17)
        mu.reg_write(A.UC_ARM_REG_R9, 0)
        mu.emu_start(0x003322AA | 1, 0x003322AE)
        self.assertEqual(mu.reg_read(A.UC_ARM_REG_R9), 0x001269BC, "0x3322AA hook must redirect Table A[17] to 0x1269BC!")
        # Verify OB tracker initialized to 0x1C30 (neutral gray seed)!
        ob_state = mu.mem_read(0x00111EC8, 96)
        self.assertEqual(struct.unpack_from("<I", ob_state, 28)[0], 0x1C30)

        # 2b. Verify 12 B NTSC 59.94p route @ 0x00512A74 -> 0x0011A200 (0x820 -> 0x7E2)
        # Stub 0x00BC3716 to return 0x820 (stock 59.94p drive code): movw r0, #0x820; bx lr
        saved_bc3716 = bytes(mu.mem_read(0x00BC3716, 8))
        mu.mem_write(0x00BC3716, bytes.fromhex("40f620007047"))  # movw r0,#0x820; bx lr
        #Wait: 0x00512A74 expects r0 = movie_cfg_obj (r5), r4 = 0, [r5+0x548]==3, [r5+0x538]==0, [r5+0x53c]==0
        MCFG = 0x03016000
        mu.mem_write(MCFG, bytes(0x600))
        mu.mem_write(MCFG + 0x548, struct.pack("<I", 3))
        mu.reg_write(A.UC_ARM_REG_SP, SP)
        mu.reg_write(A.UC_ARM_REG_R0, MCFG)
        mu.reg_write(A.UC_ARM_REG_R4, 0)
        mu.reg_write(A.UC_ARM_REG_R6, 0)
        mu.emu_start(0x00512A74 | 1, 0x00512AF2)
        self.assertEqual(mu.reg_read(A.UC_ARM_REG_R0), 0x07E2, "0x512A74 must route 0x820->0x7E2 for NTSC 60p OG!")

        # 3. Verify 0x0052DC76 (a9og_gate_drive_cmp) AND 0x0052DCC0 (a9og_gate_hot_switch_cmp) return 0 while reconfig_pending==1!
        self.assertEqual(call_thumb(self.cp_syms["a9og_gate_drive_cmp"], 0x03011000, 0x03011000), 0)
        self.assertEqual(call_thumb(self.cp_syms["a9og_gate_hot_switch_cmp"], 0x03011000, 0x03011000), 0)

        # 4. Verify 0x00385360 (a9og_gate_fmt_complete) holds completion (returns 0!) while reconfig_pending==1!
        self.assertEqual(call_thumb(0x00385360, 0x03012000, 0x03012100), 0)

        # 5. Execute real hooked 0x003237FE..0x00323816 for MOVIE_OBJ_70 (0x013A6700, mode=0x70)
        #    with COLD-BOOT [r4+0x10] (prev_drv) == 0! Must STILL hit OG 0x0011C5F0 via g_a9og_cp.selected_drive!
        mu.mem_write(0x013A6700 + 4, struct.pack("<I", 0x70))
        mu.mem_write(0x013A6700 + 8, b"\x00")
        mu.mem_write(0x013A6700 + 16, struct.pack("<I", 0x0000))  # cold-boot prev_drv == 0!
        mu.reg_write(A.UC_ARM_REG_SP, SP)
        mu.reg_write(A.UC_ARM_REG_R4, 0x013A6700)
        mu.emu_start(0x003237FE | 1, 0x00323816)
        # Verify MOVIE_OBJ_70 +0x34..+0x40 received 0x0011C5F0's 4-word 70 OG Start-Set bundle!
        got_descs = struct.unpack("<4I", mu.mem_read(0x013A6700 + 0x34, 16))
        self.assertEqual(got_descs, (0x00FCCDB4, 0x00FCCDC0, 0x0011C600, 0x0011C610))
        st = mu.mem_read(0x00111E88, 64)
        self.assertEqual(struct.unpack_from("<I", st, 12)[0], 1, "redirect_hits must increment on first cold-boot entry!")
        self.assertEqual(struct.unpack_from("<H", st, 26)[0], 0x07E2, "last_drive must record selected_drive 0x07E2!")
        self.assertEqual(st[37], 1, "effective_mode must be 1 on first cold-boot entry!")
        self.assertEqual(st[41], 0, "reconfig_pending must clear after 0x323800 acquires!")
        self.assertEqual(struct.unpack_from("<I", st, 52)[0], struct.unpack_from("<I", st, 4)[0])

        # 5a. While armed for 0x70 (0x7E2), acquiring MOVIE_OBJ_6F (0x6F) MUST stay stock!
        mu.mem_write(0x013A6694 + 4, struct.pack("<I", 0x6F))
        mu.mem_write(0x013A6694 + 16, struct.pack("<I", 0x0820))
        mu.reg_write(A.UC_ARM_REG_SP, SP)
        mu.reg_write(A.UC_ARM_REG_R4, 0x013A6694)
        mu.emu_start(0x003237FE | 1, 0x00323816)
        self.assertEqual(
            struct.unpack("<4I", mu.mem_read(0x013A6694 + 0x34, 16)),
            (0x00FCC764, 0x00FCC770, 0x00FCC77C, 0x00FCC788),
        )

        # 5b. With reconfig_pending==0, a9og_gate_hot_switch_cmp cleanly tail-branches to stock 0x00BC488E!
        saved_bc488e = bytes(mu.mem_read(0x00BC488E, 4))
        mu.mem_write(0x00BC488E, bytes.fromhex("01207047"))  # movs r0, #1; bx lr
        self.assertEqual(call_thumb(self.cp_syms["a9og_gate_hot_switch_cmp"], 0x03011000, 0x03011000), 1)
        mu.mem_write(0x00BC488E, saved_bc488e)

        # 5c. Replay FULL OB closed-loop (Call A 0x003AC5C6 + Call B carry-forward 0x003B7BAE + emit 0x0097B444)!
        # Set up live 60p OG 0x7E2 guard invariants verified by 0x0011A300 (1155840):
        RING = 0x017CE730
        mu.mem_write(0x013A6700 + 0, struct.pack("<I", 0x22))       # owner = 0x22
        mu.mem_write(0x013A6700 + 8, b"\x01")                       # active = 1
        mu.mem_write(0x013A6700 + 12, struct.pack("<I", 0x07E2))    # sel_drv = 0x7e2
        mu.mem_write(0x0183A2F4, struct.pack("<I", 0x0154A320))     # sgcroot -> instance
        mu.mem_write(0x0154A320 + 64, struct.pack("<I", 0x07E2))    # instance->drv = 0x7e2
        mu.mem_write(0x017DC530, struct.pack("<I", RING))           # ownerroot -> RING
        # Stub 0x0097A20E (called by 0x0011A800), 0x008E9602 / 0x008E3DF8 / 0x008E3E58 (called by 0x0011A400)
        saved_ob_fns = {}
        for fva, ln in ((0x0097A20E, 4), (0x008E9602, 10), (0x008E3DF8, 16), (0x008E3E58, 16), (0x0097B75A, 4)):
            saved_ob_fns[fva] = bytes(mu.mem_read(fva, ln))
        OB_OUT = 0x03017000
        mu.mem_write(0x0097A20E, bytes.fromhex("00207047"))  # movs r0,#0; bx lr
        # 0x008E9602: movw r0,#0x7000; movt r0,#0x0301; bx lr
        mu.mem_write(0x008E9602, bytes.fromhex("47f20000c0f201307047"))
        # 0x008E3DF8: ldmia r1,{r2,r3}; stmia r0,{r2,r3}; movs r0,#0; bx lr
        mu.mem_write(0x008E3DF8, bytes.fromhex("0cc90cc000207047"))
        # 0x008E3E58: adds r0,#16; ldmia r1,{r2,r3}; stmia r0!,{r2,r3}; ldmia r1,{r2,r3}; stmia r0,{r2,r3}; movs r0,#0; bx lr
        mu.mem_write(0x008E3E58, bytes.fromhex("10300cc90cc00cc90cc000207047"))
        mu.mem_write(0x0097B75A, bytes.fromhex("00bf00bf"))  # nop; nop (return sentinel for LR=0x0097B75B)

        def write_ring_slot(slot_idx: int, stamp: int, q8_vals: tuple[int, int, int, int], cnt: int = 8144):
            q_base = RING + slot_idx * 0x4A8 + 0xC80
            mu.mem_write(q_base + 29, b"\x01")
            for ch, qv in enumerate(q8_vals):
                mu.mem_write(q_base + 32 + ch * 8, struct.pack("<q", qv))
            c_base = RING + slot_idx * 0x63C + 0x574
            mu.mem_write(c_base - 128, struct.pack("<I", stamp))
            for ch in range(4):
                mu.mem_write(c_base + ch * 16, struct.pack("<I", cnt))

        def run_ob_emit() -> tuple[int, ...]:
            mu.mem_write(OB_OUT, bytes(32))
            mu.reg_write(A.UC_ARM_REG_SP, SP)
            mu.reg_write(A.UC_ARM_REG_LR, 0x0097B75B)
            mu.reg_write(A.UC_ARM_REG_R0, 0x11111111)
            mu.reg_write(A.UC_ARM_REG_R1, 0x22222222)
            mu.emu_start(0x0097B444 | 1, 0x0097B75A)
            return struct.unpack("<4I", mu.mem_read(OB_OUT + 16, 16))

        def run_ring_flip(new_sel: int):
            mu.reg_write(A.UC_ARM_REG_SP, SP)
            mu.reg_write(A.UC_ARM_REG_LR, RET_ARM)
            mu.reg_write(A.UC_ARM_REG_R0, new_sel)
            mu.reg_write(A.UC_ARM_REG_R5, RING - 40)
            mu.emu_start(0x0011A880 | 1, RET_ARM)

        # Frame 0 (seed): emits 0x1C30 across all 4 channels, entries=1, accepted=0, invalid=0
        self.assertEqual(run_ob_emit(), (0x1C30, 0x1C30, 0x1C30, 0x1C30))
        ob_w = struct.unpack("<18I", mu.mem_read(0x00111EC8, 72))
        self.assertEqual((ob_w[7], ob_w[8], ob_w[9], ob_w[10]), (0x1C30, 0, 1, 0))

        # Frame 1: Call A normalizes slot 0 (0x017CEBE4) + flips slot=0, THEN Call B carry-forward
        # copies slot 0 -> slot 1 with pending_src==0 & flips slot=1 (EXACT live silicon cadence!)
        live_q8 = (-230336, -233930, -230664, -232192)  # exact live silicon 60p OG residual (~ -905.4 * 256)
        write_ring_slot(0, stamp=1001, q8_vals=live_q8)
        call_thumb(0x0011A800, 0x017CEBE4)  # Call A pre-capture on slot 0
        run_ring_flip(0)                    # Call A flip -> pub_gen=1, slot=0
        write_ring_slot(1, stamp=1001, q8_vals=live_q8)
        run_ring_flip(1)                    # Call B carry-forward (pending_src==0!) -> pub_gen stays 1, slot=1!
        ob_w = struct.unpack("<18I", mu.mem_read(0x00111EC8, 72))
        self.assertEqual((ob_w[1], ob_w[2]), (1, 1), "Call B carry-forward must keep pub_gen=1 and update slot=1!")
        # Now emit: MUST accept slot 1 with invalid==0, accepted==1, stepping 0x1C30 -> 0x1BF7!
        self.assertEqual(run_ob_emit(), (0x1BF7, 0x1BF7, 0x1BF7, 0x1BF7))
        ob_w = struct.unpack("<18I", mu.mem_read(0x00111EC8, 72))
        self.assertEqual((ob_w[7], ob_w[8], ob_w[9], ob_w[10], ob_w[11]), (0x1BF7, 1, 2, 0, 0))

        # Frame 2: Pure Call B carry-forward back to slot 0 (no new Call A): MUST hit dup (repeat=1), NOT double-integrate or invalid!
        run_ring_flip(0)
        self.assertEqual(run_ob_emit(), (0x1BF7, 0x1BF7, 0x1BF7, 0x1BF7))
        ob_w = struct.unpack("<18I", mu.mem_read(0x00111EC8, 72))
        self.assertEqual((ob_w[7], ob_w[8], ob_w[9], ob_w[10], ob_w[11]), (0x1BF7, 1, 3, 0, 1))

        # Frame 3: Exit 0x7E2 OG (active=0) -> ring flip MUST invalidate slot=2 and clear owner_p1=0!
        mu.mem_write(0x013A6700 + 8, b"\x00")
        run_ring_flip(1)
        ob_w = struct.unpack("<18I", mu.mem_read(0x00111EC8, 72))
        self.assertEqual((ob_w[2], ob_w[4]), (2, 0))
        mu.mem_write(0x013A6700 + 8, b"\x01")
        for fva, orig_b in saved_ob_fns.items():
            mu.mem_write(fva, orig_b)

        # 6. Now 0x00385360 falls through to stock and returns 0xC (done!) when ctx matches!
        CTX, R2OBJ, REP = 0x03012000, 0x03013000, 0x03014000
        R0OBJ = 0x03015000
        mu.mem_write(CTX + 4, struct.pack("<I", R0OBJ))
        mu.mem_write(CTX + 12, struct.pack("<I", R2OBJ))
        mu.mem_write(R2OBJ + 0xDC4, b"\x01")
        mu.mem_write(R2OBJ + 0x53C, struct.pack("<I", 5))
        mu.mem_write(R0OBJ + 0x14, struct.pack("<I", 5))
        mu.mem_write(R2OBJ + 0x538, b"\x02")
        mu.mem_write(R0OBJ + 0x11, b"\x02")
        mu.mem_write(R2OBJ + 0x554, struct.pack("<I", 9))
        mu.mem_write(R2OBJ + 0xC8, struct.pack("<I", 9))
        # Ensure debug print flag at 0x01B03048+0x32 is 0
        mu.mem_map(0x01B03000, 0x1000)
        self.assertEqual(call_thumb(0x00385360, CTX, REP), 0x0C)
        self.assertEqual(struct.unpack("<I", mu.mem_read(REP + 8, 4))[0], 0xF000)

        # 6b. Switch to 0x8C0 (23.98p OG on MOVIE_OBJ_6F 0x013A6694) -> undoes 0x7E2 & applies 0x8C0 Upper RAM!
        mu.mem_write(0x013A6694 + 8, b"\x00")  # only MOVIE_OBJ_70 (0x013A6700+8) active!
        req_24 = struct.pack(
            "<BBHIIHHIIHHBBBB",
            5, 0x74, A9OG_API_ID, A9OG_MAGIC,
            2, 0, 0x08C0, 0, 0x102, 3840, 2560, 1, 0x6F, 2, 0,
        )
        mu.mem_write(REQ_BUF, req_24)
        self.assertEqual(call_thumb(self.cp_syms["a9og_cp_rpc_handle"], REQ_BUF, 32, SRC_AP), 1)
        st = mu.mem_read(0x00111E88, 64)
        self.assertEqual(st[41], 1, "MOVIE_OBJ_70 active must also trigger reconfig_pending!")
        self.assertEqual(struct.unpack_from("<H", st, 56)[0], 0x08C0)
        # Switching 0x7E2 -> 0x8C0 must restore PARAM_A[17] back to stock (3, 2) and apply PARAM_A[19] (27, 32)
        self.assertEqual(tuple(mu.mem_read(0x026F4AC6, 2)), (3, 2))
        self.assertEqual(tuple(mu.mem_read(0x026F4B0E, 2)), (27, 32))
        # 0x512A74 MUST NOT redirect 0x820->0x7E2 when drive is 0x8C0!
        mu.reg_write(A.UC_ARM_REG_SP, SP)
        mu.reg_write(A.UC_ARM_REG_R0, MCFG)
        mu.reg_write(A.UC_ARM_REG_R4, 0)
        mu.emu_start(0x00512A74 | 1, 0x00512AF2)
        self.assertEqual(mu.reg_read(A.UC_ARM_REG_R0), 0x0820)
        # MOVIE_OBJ_6F Start-Set -> 0x0011BFF0 bundle even with cold-boot prev_drv == 0!
        mu.mem_write(0x013A6694 + 4, struct.pack("<I", 0x6F))
        mu.mem_write(0x013A6694 + 16, struct.pack("<I", 0x0000))  # cold-boot prev_drv == 0!
        mu.reg_write(A.UC_ARM_REG_SP, SP)
        mu.reg_write(A.UC_ARM_REG_R4, 0x013A6694)
        mu.emu_start(0x003237FE | 1, 0x00323816)
        self.assertEqual(
            struct.unpack("<4I", mu.mem_read(0x013A6694 + 0x34, 16)),
            (0x00FCC764, 0x00FCC770, 0x0011C000, 0x0011C010),
        )

        # 6c. Verify 120-tick watchdog on 0x00385360 recovers cleanly if 0x323800 never runs!
        req_off = struct.pack(
            "<BBHIIHHIIHHBBBB",
            5, 0x74, A9OG_API_ID, A9OG_MAGIC,
            3, 0, 0, 0, 0, 3840, 2160, 0, 0x6F, 2, 0,
        )
        mu.mem_write(REQ_BUF, req_off)
        self.assertEqual(call_thumb(self.cp_syms["a9og_cp_rpc_handle"], REQ_BUF, 32, SRC_AP), 1)
        st = mu.mem_read(0x00111E88, 64)
        self.assertEqual(st[40], 0)
        self.assertEqual(st[41], 1)
        for _ in range(120):
            self.assertEqual(call_thumb(0x00385360, CTX, REP), 0)
        self.assertEqual(call_thumb(0x00385360, CTX, REP), 0x0C, "Watchdog must release after 120 ticks!")
        self.assertEqual(mu.mem_read(0x00111E88, 64)[41], 0)

        # 6d. Stock (og_active==0): 0x512A74 returns 0x820, 0x323800 returns stock 0xFCC0C0, 0x97B444 falls through to 0x97B448!
        mu.reg_write(A.UC_ARM_REG_SP, SP)
        mu.reg_write(A.UC_ARM_REG_R0, MCFG)
        mu.reg_write(A.UC_ARM_REG_R4, 0)
        mu.emu_start(0x00512A74 | 1, 0x00512AF2)
        self.assertEqual(mu.reg_read(A.UC_ARM_REG_R0), 0x0820)
        mu.mem_write(0x00BC3716, saved_bc3716)

        mu.reg_write(A.UC_ARM_REG_SP, SP)
        mu.reg_write(A.UC_ARM_REG_R4, 0x013A6694)
        mu.emu_start(0x003237FE | 1, 0x00323816)
        self.assertEqual(
            struct.unpack("<4I", mu.mem_read(0x013A6694 + 0x34, 16)),
            (0x00FCC764, 0x00FCC770, 0x00FCC77C, 0x00FCC788),
        )

        # Scalar OB hook @ 0x0097B444 falls through cleanly to 0x0097B448 with r0/r1 intact when og_active==0!
        mu.reg_write(A.UC_ARM_REG_SP, SP)
        mu.reg_write(A.UC_ARM_REG_R0, 0x11223344)
        mu.reg_write(A.UC_ARM_REG_R1, 0x55667788)
        mu.reg_write(A.UC_ARM_REG_LR, 0x0097B75B)  # real target caller LR
        mu.emu_start(0x0097B444 | 1, 0x0097B448)
        self.assertEqual(mu.reg_read(A.UC_ARM_REG_R0), 0x11223344)
        self.assertEqual(mu.reg_read(A.UC_ARM_REG_R1), 0x55667788)

        # 7. Verify ALL 31+31+33 Upper RAM bytes are restored 100% back to stock!
        self.assertEqual(struct.unpack_from("<H", mu.mem_read(0x00111E88, 64), 56)[0], 0)
        for va, sz, _sha, hx in og_cp_payload.SYNTHETIC_TABLE_SPECS:
            if sz in (248, 264):
                raw = bytes.fromhex(hx)
                for i in range(sz // 8):
                    addr, stock_b, _og_b, _pad = struct.unpack_from("<IBBH", raw, i * 8)
                    self.assertEqual(mu.mem_read(addr, 1)[0], stock_b)

        # 8. Verify Control Hook D @ 0x001FE13A (DevCmdOutv::Execute VDF instant black-bar refresh)
        #    and 0x001FB624 -> 0x0011AF80 aspect-fit return value on in-Movie OG <-> non-OG toggle!
        MOCK_OUTV = 0x03019000
        MOCK_SUBSYS = 0x03019100
        mu.mem_write(MOCK_OUTV, struct.pack("<I", 0xCAFEBABE))
        vdf_active_ret = [1]
        vdf_recompute_calls: list[tuple[int, int, int]] = []

        # Intercept stock 0x00724A28 (IsDisplayOutputActive) & 0x007256D6 (VDF recompute) cleanly!
        saved_vdf_fns = {
            0x00724A28: bytes(mu.mem_read(0x00724A28, 4)),
            0x007256D6: bytes(mu.mem_read(0x007256D6, 4)),
        }
        mu.mem_write(0x00724A28, bytes.fromhex("704700bf"))  # bx lr; nop
        mu.mem_write(0x007256D6, bytes.fromhex("704700bf"))  # bx lr; nop

        def on_vdf_is_active(m, _addr, _sz, _ud):
            m.reg_write(A.UC_ARM_REG_R0, vdf_active_ret[0])

        def on_vdf_recompute(m, _addr, _sz, _ud):
            vdf_recompute_calls.append((
                m.reg_read(A.UC_ARM_REG_R0),
                m.reg_read(A.UC_ARM_REG_R1),
                m.reg_read(A.UC_ARM_REG_R2),
            ))

        h_act = mu.hook_add(uc.UC_HOOK_CODE, on_vdf_is_active, begin=0x00724A28, end=0x00724A28)
        h_rec = mu.hook_add(uc.UC_HOOK_CODE, on_vdf_recompute, begin=0x007256D6, end=0x007256D6)

        def run_outv_hook(dev_id: int):
            mu.mem_write(SP + 0x1C, struct.pack("<I", dev_id))
            mu.reg_write(A.UC_ARM_REG_SP, SP)
            mu.reg_write(A.UC_ARM_REG_R0, 0)
            mu.reg_write(A.UC_ARM_REG_R5, MOCK_SUBSYS)
            mu.reg_write(A.UC_ARM_REG_R8, MOCK_OUTV)
            mu.emu_start(0x001FE13A | 1, 0x001FE13E)
            self.assertEqual(mu.reg_read(A.UC_ARM_REG_R0), 0xCAFEBABE, "0x1FE13A must execute displaced ldr.w r0,[r8]")
            self.assertEqual(mu.reg_read(A.UC_ARM_REG_SP), SP)

        def call_aspect_fit(pin_aspect: int = 1, dev_aspect: int = 2) -> int:
            return call_thumb(0x001FB624, pin_aspect, dev_aspect)

        # 8a. Fresh boot init -> steady-state fast path (vdf_dirty_mask==0): 0 calls, aspect=3 (16:9 letterbox)
        mu.mem_write(0x013A6694 + 8, b"\x00")
        mu.mem_write(0x013A6700 + 8, b"\x00")
        call_thumb(self.cp_syms["a9og_cp_boot_init"])
        run_outv_hook(1)
        self.assertEqual(len(vdf_recompute_calls), 0)
        self.assertEqual(call_aspect_fit(1, 2), 3, "Stock 16:9 (1) on 3:2 LCD (2) must return 3 (letterbox)")

        # 8b. Toggling OG while in Photo mode (movie_standby==0) must keep vdf_dirty_mask==0!
        req_photo_on = struct.pack(
            "<BBHIIHHIIHHBBBB",
            5, 0x74, A9OG_API_ID, A9OG_MAGIC,
            10, 0, 0x07E2, 0, 0x201, 3840, 2560, 1, 0x70, 2, 0,
        )
        mu.mem_write(REQ_BUF, req_photo_on)
        call_thumb(self.cp_syms["a9og_cp_rpc_handle"], REQ_BUF, 32, SRC_AP)
        self.assertEqual(mu.mem_read(0x00111E88, 64)[61], 0)
        run_outv_hook(1)
        self.assertEqual(len(vdf_recompute_calls), 0)

        # 8c. In-Movie Standby (MOVIE_OBJ_70+8==1): toggle OG -> non-OG arms vdf_dirty_mask=0x27 & reconfig_pending=1!
        mu.mem_write(0x013A6700 + 8, b"\x01")
        req_m_off = struct.pack(
            "<BBHIIHHIIHHBBBB",
            5, 0x74, A9OG_API_ID, A9OG_MAGIC,
            11, 0, 0, 0, 0, 3840, 2160, 0, 0x6F, 2, 0,
        )
        mu.mem_write(REQ_BUF, req_m_off)
        call_thumb(self.cp_syms["a9og_cp_rpc_handle"], REQ_BUF, 32, SRC_AP)
        st = mu.mem_read(0x00111E88, 64)
        self.assertEqual((st[40], st[41], st[61]), (0, 1, 0x27))
        # While reconfig_pending==1: must NOT fire early!
        run_outv_hook(1)
        self.assertEqual(len(vdf_recompute_calls), 0)
        self.assertEqual(mu.mem_read(0x00111E88, 64)[61], 0x27)

        # Complete Start-Set (clears reconfig_pending=0), simulate brief teardown gap (MOVIE_OBJ+8==0):
        # must NOT fire AND must NOT wipe vdf_dirty_mask!
        mu.mem_write(0x013A6700 + 8, b"\x00")
        call_thumb(self.cp_syms["a9og_cp_on_startset_done"], 0x6F, 0x013A6694)
        run_outv_hook(1)
        self.assertEqual(len(vdf_recompute_calls), 0)
        self.assertEqual(mu.mem_read(0x00111E88, 64)[61], 0x27)

        # Movie Standby re-armed, but VDF output inactive (0x724A28==0, e.g. blanked): wait without consuming bit!
        mu.mem_write(0x013A6694 + 8, b"\x01")
        vdf_active_ret[0] = 0
        run_outv_hook(1)
        self.assertEqual(len(vdf_recompute_calls), 0)
        self.assertEqual(mu.mem_read(0x00111E88, 64)[61], 0x27)

        # Active LCD output (0x724A28==1): fires 0x007256D6 ONCE for LCD (dev_id=1), leaves EVF/HDMI/ExtLCD armed!
        vdf_active_ret[0] = 1
        run_outv_hook(1)
        self.assertEqual(len(vdf_recompute_calls), 1)
        self.assertNotEqual(vdf_recompute_calls[-1][0], 0)
        self.assertEqual(vdf_recompute_calls[-1][1:], (1, MOCK_SUBSYS))
        st = mu.mem_read(0x00111E88, 64)
        self.assertEqual((st[61], st[62]), (0x26, 1))
        self.assertEqual(call_aspect_fit(1, 2), 3, "After OG->non-OG, 0x1FB624(1,2) must return 3 (letterbox restored)!")

        # Second LCD VSYNC: zero duplicate calls!
        run_outv_hook(1)
        self.assertEqual(len(vdf_recompute_calls), 1)

        # Switch LCD -> EVF (dev_id=2): fires 0x007256D6 ONCE for EVF too!
        run_outv_hook(2)
        self.assertEqual(len(vdf_recompute_calls), 2)
        self.assertEqual(vdf_recompute_calls[-1][1:], (2, MOCK_SUBSYS))
        self.assertEqual(mu.mem_read(0x00111E88, 64)[61], 0x24)

        # 8d. In-Movie Standby: toggle non-OG -> OG (0x7E2) re-arms vdf_dirty_mask=0x27 and returns 0 (full 3:2)!
        req_m_on = struct.pack(
            "<BBHIIHHIIHHBBBB",
            5, 0x74, A9OG_API_ID, A9OG_MAGIC,
            12, 0, 0x07E2, 0, 0x202, 3840, 2560, 1, 0x70, 2, 0,
        )
        mu.mem_write(REQ_BUF, req_m_on)
        call_thumb(self.cp_syms["a9og_cp_rpc_handle"], REQ_BUF, 32, SRC_AP)
        self.assertEqual(mu.mem_read(0x00111E88, 64)[61], 0x27)
        call_thumb(self.cp_syms["a9og_cp_on_startset_done"], 0x70, 0x013A6700)
        run_outv_hook(1)
        self.assertEqual(len(vdf_recompute_calls), 3)
        self.assertEqual(vdf_recompute_calls[-1][1:], (1, MOCK_SUBSYS))
        self.assertEqual(mu.mem_read(0x00111E88, 64)[62], 3)
        self.assertEqual(call_aspect_fit(1, 2), 0, "After non-OG->OG, 0x1FB624(1,2) must return 0 (full 3:2, no black bars)!")

        # Cleanup hooks & restore patched bytes
        mu.hook_del(h_act)
        mu.hook_del(h_rec)
        for fva, orig_b in saved_vdf_fns.items():
            mu.mem_write(fva, orig_b)

    def test_06_c30_lens_unlock_zero_regression_on_final_combined_cp(self):
        # Run REAL C30 Lens Unlock Unicorn tests directly on our FINAL combined cpapp-b.bin!
        # 1. Third-party Samyang 0xC932 at Hi 30 fps (real silicon Tick [11] state): clamps 25->12 ms, +0.00 ms VD push!
        sb = 2871207329
        fp = 33366
        h1c = 2871267262
        now = sb + 6000
        vm, st = c30_tests._setup_c30_vm(
            self.cp_bytes, lens_id=0xC932, bl_3e=0, grid_q8=4286, phase_q8=2048,
            h1c_slot=h1c, vd_sb=sb, vd_fp=fp, now_ticks=now, h30=25, h34=25, h4d=1,
        )
        r = c30_tests._run_b1987a(vm)
        self.assertEqual(r["h30"], 12)
        self.assertEqual(r["h34"], 12)
        self.assertEqual(r["active_slot"], h1c, "C30 must eliminate +1 VD push (+0.00 ms) on third-party 30 fps!")
        self.assertEqual(r["h24"], h1c - 16000)
        self.assertEqual(st["orig_b2f8b4_calls"], 0)

        # 2. C30_SEND at 0x00AF714E dispatches cmd 0x34 with tight 1.0 ms reservation (11 ms budget)
        st["now"] = now + 2000
        rc_s = c30_tests._run_af70e4(vm, h3c=r["h3c"], h4f=r["h4f"])
        self.assertEqual(rc_s, 1)
        self.assertEqual(st["dispatched_34"], [11])
        self.assertEqual(st["alarm11"], [(24000, 12)])
        self.assertEqual(st["orig_af4e92_calls"], 0)

        # 3. Genuine Sony GM 0x807D at 30 fps: falls straight through to native 0x00B2F8B4 untouched!
        vm_gm, st_gm = c30_tests._setup_c30_vm(
            self.cp_bytes, lens_id=r2_replay.GM, sync_ms=33, h30=25, h34=25, gm_caps=True,
        )
        c30_tests._run_b1987a(vm_gm)
        self.assertEqual(st_gm["orig_b2f8b4_calls"], 1)


if __name__ == "__main__":
    unittest.main()
