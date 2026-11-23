#include "sound_core.h"
#include <string.h>

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    size_t i;
    for (i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

static uint32_t le16(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8); }
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int ss_valid_name(const char *name, size_t n) {
    size_t i = 0;
    if (!name || n < 5 || n >= SS_NAME_BYTES) return 0;
    if (name[n - 4] != '.' ||
        (name[n - 3] != 'w' && name[n - 3] != 'W') ||
        (name[n - 2] != 'a' && name[n - 2] != 'A') ||
        (name[n - 1] != 'v' && name[n - 1] != 'V'))
        return 0;
    if (name[0] == ' ' || name[n - 1] == ' ' || name[0] == '.') return 0;
    while (i < n) {
        uint32_t c = (uint8_t)name[i++], value, min;
        size_t extra, j;
        if (c < 128) {
            if (c < 32 || c == 127 || c == '/' || c == '\\' || c == ':' || c == '*' ||
                c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
                return 0;
            continue;
        }
        if (c >= 0xc2 && c <= 0xdf) { extra = 1; value = c & 31; min = 0x80; }
        else if (c >= 0xe0 && c <= 0xef) { extra = 2; value = c & 15; min = 0x800; }
        else if (c >= 0xf0 && c <= 0xf4) { extra = 3; value = c & 7; min = 0x10000; }
        else return 0;
        if (extra > n - i) return 0;
        for (j = 0; j < extra; j++) {
            c = (uint8_t)name[i++];
            if ((c & 0xc0) != 0x80) return 0;
            value = (value << 6) | (c & 63);
        }
        if (value < min || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff))
            return 0;
    }
    return 1;
}

int ss_parse_wav(const uint8_t *wav, size_t length, ss_format *output) {
    ss_format f;
    size_t pos = 12;
    int have_fmt = 0, have_data = 0;
    uint64_t riff_end;
    if (!wav || !output || length < 12) return SS_WAV_INVALID;
    if (length > SS_MAX_WAV_BYTES) return SS_LIMIT;
    riff_end = (uint64_t)le32(wav + 4) + 8u;
    if (memcmp(wav, "RIFF", 4) || memcmp(wav + 8, "WAVE", 4) ||
        riff_end < 12u || riff_end > length)
        return SS_WAV_INVALID;
    if (riff_end < length) length = (size_t)riff_end;
    memset(&f, 0, sizeof(f));
    while (pos + 8 <= length) {
        uint32_t size;
        size_t start, padded;
        size = le32(wav + pos + 4);
        start = pos + 8;
        if ((size_t)size > length - start) return SS_WAV_INVALID;
        padded = (size_t)size + (size & 1u);
        if (padded > length - start) padded = length - start;
        if (!memcmp(wav + pos, "fmt ", 4)) {
            uint32_t byte_rate, wfmt;
            if (have_fmt || (size != 16 && size != 18 && size != 40))
                return SS_WAV_INVALID;
            wfmt = le16(wav + start);
            if (wfmt != 1 && !(wfmt == 0xFFFEu && size == 40 && le16(wav + start + 24) == 1))
                return SS_WAV_INVALID;
            f.channels = le16(wav + start + 2);
            f.sample_rate = le32(wav + start + 4);
            byte_rate = le32(wav + start + 8);
            f.block_align = le16(wav + start + 12);
            f.bits_per_sample = le16(wav + start + 14);
            if ((f.channels != 1 && f.channels != 2) ||
                f.sample_rate < 8000 || f.sample_rate > 192000 ||
                (f.bits_per_sample != 8 && f.bits_per_sample != 16 &&
                 f.bits_per_sample != 24 && f.bits_per_sample != 32) ||
                f.block_align != f.channels * (f.bits_per_sample / 8) ||
                byte_rate != f.sample_rate * f.block_align)
                return SS_WAV_INVALID;
            have_fmt = 1;
        } else if (!memcmp(wav + pos, "data", 4)) {
            if (have_data || !size) return SS_WAV_INVALID;
            f.data_offset = (uint32_t)start;
            f.data_bytes = size;
            have_data = 1;
        }
        pos = start + padded;
    }
    if (!have_fmt || !have_data || f.data_bytes % f.block_align)
        return SS_WAV_INVALID;
    f.frames = f.data_bytes / f.block_align;
    if ((uint64_t)f.frames > (uint64_t)f.sample_rate * SS_MAX_SECONDS)
        return SS_LIMIT;
    *output = f;
    return SS_OK;
}
