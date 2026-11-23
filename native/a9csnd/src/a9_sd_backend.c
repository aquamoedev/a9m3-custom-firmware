#include "a9csnd.h"
#include <string.h>

extern void *csnd_malloc(size_t);
extern void csnd_free(void *);
extern int csnd_find_first(const char *, void *);
extern int csnd_find_next(void *);
extern int csnd_fsys_open(const char *, uint32_t, uint64_t *);
extern int csnd_fsys_read(uint64_t, void *, size_t, size_t *);
extern int csnd_fsys_close(uint64_t);

/* Scan /Private/Sony/PRO/Sound/ primarily, and also /PRIVATE/M4ROOT/GENERAL/SOUNDS/
 * so WAVs placed in either folder are discovered cleanly. */
static const char sound_dir_primary[]  = "/Private/Sony/PRO/Sound/";
static const char sound_dir_alt[]      = "/PRIVATE/M4ROOT/GENERAL/SOUNDS/";

static int wav_name(const char *name, size_t bytes) {
    if (!ss_valid_name(name, bytes) || bytes < 5) return 0;
    return name[bytes - 4] == '.' &&
           (name[bytes - 3] | 32) == 'w' &&
           (name[bytes - 2] | 32) == 'a' &&
           (name[bytes - 1] | 32) == 'v';
}

static int card_path_dir(const uint8_t *media, uint32_t card, const char *dir,
                         const char *name, size_t bytes, char path[512]) {
    const uint8_t *entry;
    uint32_t status = 0;
    char letter;
    size_t dlen;
    if (!media || card > 1 || !dir || !name || bytes > 255) return SS_INVALID;
    entry = media + card * 0x70u;
    memcpy(&status, entry + 0x1c, 4);
    letter = (char)entry[0x19];
    if ((status != 3u && status != 9u) || letter < 'A' || letter > 'Z')
        return A9_CSND_NOT_READY;
    dlen = a9_cstr_len(dir);
    if (2u + dlen + bytes >= 512u) return SS_INVALID;
    path[0] = letter;
    path[1] = ':';
    memcpy(path + 2, dir, dlen);
    memcpy(path + 2 + dlen, name, bytes);
    path[2 + dlen + bytes] = 0;
    return SS_OK;
}

int a9_sd_card_count(const uint8_t *media, uint32_t *single_card_out) {
    uint32_t count = 0;
    uint32_t last_card = 0;
    uint32_t c;
    if (single_card_out) *single_card_out = 0;
    if (!media) return 0;
    for (c = 0; c < 2; c++) {
        const uint8_t *entry = media + c * 0x70u;
        uint32_t status = 0;
        char letter = (char)entry[0x19];
        memcpy(&status, entry + 0x1c, 4);
        if ((status == 3u || status == 9u) && letter >= 'A' && letter <= 'Z') {
            ++count;
            last_card = c;
        }
    }
    if (single_card_out) *single_card_out = last_card;
    return (int)count;
}

static int already_listed(const a9_picker_list *out, const char *name, size_t len) {
    uint32_t i;
    for (i = 0; i < out->count; i++) {
        if (out->entries[i].name_bytes == len &&
            memcmp(out->entries[i].name, name, len) == 0)
            return 1;
    }
    return 0;
}

static int scan_one_dir(const uint8_t *media, uint32_t card, const char *dir,
                        a9_picker_list *out) {
    char path[512];
    uint8_t *fileinfo;
    int status;
    uint32_t visited = 0;

    status = card_path_dir(media, card, dir, "*", 1, path);
    if (status != SS_OK) return status;

    fileinfo = (uint8_t *)csnd_malloc(4096);
    if (!fileinfo) return SS_STORAGE;
    memset(fileinfo, 0, 4096);
    status = csnd_find_first(path, fileinfo);
    while (status == 0) {
        const char *name = 0;
        size_t length = 0;
        uint64_t bytes = 0;
        if (++visited > 4096) { status = SS_LIMIT; break; }
        memcpy(&name, fileinfo, 8);
        memcpy(&bytes, fileinfo + 8, 8);
        if (!name || (uintptr_t)name < (uintptr_t)fileinfo ||
            (uintptr_t)name >= (uintptr_t)fileinfo + 4096u) {
            status = SS_CORRUPT;
            break;
        }
        while (length < 256u &&
               (uintptr_t)name + length < (uintptr_t)fileinfo + 4096u &&
               name[length])
            ++length;
        if (length < 256u &&
            (uintptr_t)name + length < (uintptr_t)fileinfo + 4096u &&
            !name[length] &&
            !(fileinfo[0x26] & 0x10u) &&
            bytes > 0 && bytes <= A9_CSND_MAX_WAV_BYTES &&
            wav_name(name, length) &&
            !already_listed(out, name, length)) {
            if (out->count == A9_CSND_PICKER_CAPACITY) {
                status = SS_LIMIT;
                break;
            }
            a9_picker_entry *entry = &out->entries[out->count++];
            uint16_t fdate = 0, ftime = 0;
            memcpy(&fdate, fileinfo + 0x14, 2);
            memcpy(&ftime, fileinfo + 0x16, 2);
            entry->kind = 2;
            entry->name_bytes = (uint32_t)length;
            entry->file_bytes = bytes;
            if (fdate != 0u) {
                entry->year  = (uint16_t)(1980u + ((fdate >> 9) & 0x7fu));
                entry->month = (uint8_t)((fdate >> 5) & 0xfu);
                entry->day   = (uint8_t)(fdate & 0x1fu);
            } else {
                entry->year = 2025u; entry->month = 1u; entry->day = 1u;
            }
            entry->hour = (uint8_t)((ftime >> 11) & 0x1fu);
            entry->min  = (uint8_t)((ftime >> 5) & 0x3fu);
            entry->sec  = (uint8_t)((ftime & 0x1fu) * 2u);
            entry->pad_dt = 0u;
            memcpy(entry->name, name, length);
            entry->name[length] = 0;
        }
        status = csnd_find_next(fileinfo);
    }
    csnd_free(fileinfo);
    if (status == 4) status = SS_OK;
    return status;
}

int a9_sd_scan_wavs(const uint8_t *media, uint32_t card, a9_picker_list *out) {
    int st1, st2;
    if (!out) return SS_INVALID;
    memset(out, 0, sizeof(*out));
    out->card = card;
    st1 = scan_one_dir(media, card, sound_dir_primary, out);
    st2 = scan_one_dir(media, card, sound_dir_alt, out);
    if (out->count > 0u || st1 == SS_OK || st2 == SS_OK) {
        out->status = SS_OK;
        return SS_OK;
    }
    out->count = 0;
    out->status = (uint32_t)st1;
    return st1;
}

int a9_sd_import_wav(const uint8_t *media, uint32_t card, uint32_t slot,
                     const char *name, size_t name_bytes) {
    char path[512];
    uint8_t *wav_buf;
    uint8_t *f0_buf;
    size_t at = 0;
    uint64_t handle = 0;
    int status;
    csnd_convert_info info;

    if (slot >= A9_CSND_SLOT_COUNT || !wav_name(name, name_bytes))
        return SS_INVALID;
    status = card_path_dir(media, card, sound_dir_primary, name, name_bytes, path);
    if (status != SS_OK) return status;

    wav_buf = (uint8_t *)csnd_malloc(A9_CSND_MAX_WAV_BYTES + 1u);
    f0_buf = (uint8_t *)csnd_malloc(A9_CSND_HOOK_PAYLOAD_BYTES + 64u);
    if (!wav_buf || !f0_buf) {
        if (wav_buf) csnd_free(wav_buf);
        if (f0_buf) csnd_free(f0_buf);
        return SS_STORAGE;
    }

    status = csnd_fsys_open(path, 0, &handle);
    if (status != 0) {
        if (card_path_dir(media, card, sound_dir_alt, name, name_bytes, path) == SS_OK) {
            status = csnd_fsys_open(path, 0, &handle);
        }
    }
    if (status != 0) {
        csnd_free(wav_buf);
        csnd_free(f0_buf);
        return A9_CSND_IO;
    }
    while (at <= A9_CSND_MAX_WAV_BYTES) {
        size_t count = 0;
        status = csnd_fsys_read(handle, wav_buf + at,
                                A9_CSND_MAX_WAV_BYTES + 1u - at, &count);
        if (status != 0 || count > A9_CSND_MAX_WAV_BYTES + 1u - at) {
            status = A9_CSND_IO;
            break;
        }
        if (count == 0) break;
        at += count;
    }
    if (csnd_fsys_close(handle) != 0) status = A9_CSND_IO;

    if (status == 0) {
        if (at == 0 || at > A9_CSND_MAX_WAV_BYTES) {
            status = SS_LIMIT;
        } else {
            ss_format fmt;
            int prc = ss_parse_wav(wav_buf, at, &fmt);
            if (prc != SS_OK) {
                status = prc;
            } else {
                uint32_t max_out_frames = ((A9_CSND_HOOK_PAYLOAD_BYTES / 32u) * 31u);
                uint32_t max_in_frames = (uint32_t)(((uint64_t)(max_out_frames - 16u) * fmt.sample_rate) / 24000u);
                if (max_in_frames > 0u && fmt.frames > max_in_frames) {
                    fmt.frames = max_in_frames;
                    fmt.data_bytes = fmt.frames * fmt.block_align;
                }
                const uint8_t *pcm_ptr = wav_buf + fmt.data_offset;
                uint32_t pcm_bytes = fmt.data_bytes;
                fmt.data_offset = 0;
                int crc = csnd_pcm_f0_volume(pcm_ptr, pcm_bytes, &fmt,
                                             f0_buf, A9_CSND_HOOK_PAYLOAD_BYTES, &info, 10u);
                if (crc != CSND_CONVERT_OK) {
                    status = (crc == CSND_CONVERT_CAPACITY || crc == CSND_CONVERT_LIMIT)
                                 ? SS_LIMIT : SS_WAV_INVALID;
                } else {
                    uint32_t aligned = (info.encoded_bytes + 63u) & ~63u;
                    if (aligned > A9_CSND_HOOK_PAYLOAD_BYTES) {
                        status = SS_LIMIT;
                    } else {
                        if (aligned > info.encoded_bytes)
                            memset(f0_buf + info.encoded_bytes, 0, aligned - info.encoded_bytes);
                        status = a9_store_write_slot(slot, name, name_bytes, f0_buf, aligned);
                        if (status == SS_OK) {
                            a9_engine_refresh_if_active(slot);
                        }
                    }
                }
            }
        }
    }

    csnd_free(wav_buf);
    csnd_free(f0_buf);
    return status;
}
