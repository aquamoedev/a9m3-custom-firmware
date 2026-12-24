"""Offline proofs and fail-closed read planning; this module never opens SSH.

These are named AP model caches, not a simultaneous CP handshake. Neither an
ELF header match nor a maps join proves that the cached values are fresh.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
STOCK_SHA = '81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d'
CUSTOM_SHA = '0fe68e79d305cc7b29562a728eb6fbea6d35cff40a894a9f956e48caf46d83e7'
MAP_PATTERN = re.compile(r'^([0-9a-f]+)-([0-9a-f]+) ([r-][w-][x-][ps]) ([0-9a-f]+) ([0-9a-f]+:[0-9a-f]+) (\d+)(?:\s+(.*))?$')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def phdrs(raw):
    require(len(raw) >= 64 and raw[:7] == b'\x7fELF\x02\x01\x01', 'ELF format')
    require(struct.unpack_from('<HHI', raw, 16) == (3, 183, 1), 'ELF architecture')
    p = struct.unpack_from('<Q', raw, 32)[0]
    eh, es, count = struct.unpack_from('<HHH', raw, 52)
    require(eh == 64 and es == 56 and 0 < count < 32 and p >= 64, 'ELF PHT metadata')
    require(p + count * es <= len(raw), 'ELF PHT truncated')
    return [struct.unpack_from('<IIQQQQQQ', raw, p + i * es) for i in range(count)]


def file_offset(raw, va, size):
    require(size > 0 and va >= 0, 'invalid range')
    hits = [s[2] + va - s[3] for s in phdrs(raw)
            if s[0] == 1 and s[3] <= va and va + size <= s[3] + s[5]]
    require(len(hits) == 1 and hits[0] + size <= len(raw), 'unmapped or ambiguous file range')
    return hits[0]


def window(raw, va, size):
    o = file_offset(raw, va, size)
    return raw[o:o + size]


def getter_address(code, pc):
    """Interpret only the reviewed ADRP X0; ADD X0,X0 x3; RET shape."""
    require(len(code) == 20 and pc % 4 == 0, 'getter length/alignment')
    words = struct.unpack('<5I', code)
    require(words[0] & 0x9f00001f == 0x90000000, 'getter ADRP X0')
    require(words[4] == 0xd65f03c0, 'getter RET')
    w = words[0]
    imm = ((w >> 29) & 3) | (((w >> 5) & 0x7ffff) << 2)
    imm = (imm ^ (1 << 20)) - (1 << 20)
    address = (pc & ~4095) + (imm << 12)
    for w in words[1:4]:
        require(w & 0xff8003ff == 0x91000000, 'getter ADD X0,X0 immediate')
        address += ((w >> 10) & 4095) << (12 if w & (1 << 22) else 0)
    return address


def load_evidence():
    return json.loads((HERE / 'lens_ram_readonly_evidence.json').read_text(encoding='utf-8'))


def verify_images(stock, custom, evidence):
    require(hashlib.sha256(stock).hexdigest() == STOCK_SHA, 'stock digest')
    require(hashlib.sha256(custom).hexdigest() == CUSTOM_SHA, 'Custom-LUT digest')
    a, b = phdrs(stock), phdrs(custom)
    require(len(a) == 6 and len(b) == 10 and a[:2] == b[:2], 'original load layout')
    require(struct.unpack_from('<Q', custom, 32)[0] == 0x5cd8000, 'relocated PHT')
    for proof in evidence['proofs']:
        left = window(stock, proof['va'], proof['size'])
        right = window(custom, proof['va'], proof['size'])
        require(left == right and hashlib.sha256(left).hexdigest() == proof['sha256'], 'static proof changed')
    for field in evidence['fields']:
        g = field['getter_va']
        require(getter_address(window(stock, g, 20), g) == field['ram_va'], 'getter address')
        a, _, name = struct.unpack('<QQQ', window(stock, field['registration_va'], 24))
        require(a >> 32 == field['property_id'], 'property identifier')
        require(window(stock, name, len(field['name']) + 1) == field['name'].encode() + b'\0', 'property name')
        if field['enums']:
            descriptor, extent = field['proof_ranges'][4]
            require(extent == 40, 'enum descriptor size')
            tag, _, _, count, table = struct.unpack('<5Q', window(stock, descriptor, 40))
            require(tag == ((1 << 32) | field['property_id']) and 0 < count <= 32, 'enum descriptor identity')
            require(field['proof_ranges'][5] == [table, count * 16], 'enum table extent')
            decoded = {}
            for i in range(count):
                value, _, text = struct.unpack('<IIQ', window(stock, table + i * 16, 16))
                expected = field['enums'].get(str(value))
                require(expected is not None and str(value) not in decoded, 'enum value')
                require(window(stock, text, len(expected) + 1) == expected.encode('ascii') + b'\0', 'enum label')
                decoded[str(value)] = expected
            require(decoded == field['enums'], 'enum inventory')
        s = b[1]
        require(s[3] + s[5] <= field['ram_va'] < field['ram_va'] + field['size'] <= s[3] + s[6], 'cache outside BSS')
    return {'original_loads_equal': True, 'proof_ranges_equal': len(evidence['proofs']),
            'full_live_image_identity_verified': False}


def parse_maps(text):
    rows = []
    require(len(text) <= 1024 * 1024, 'maps budget')
    for line in text.splitlines():
        m = MAP_PATTERN.fullmatch(line)
        require(m is not None, 'malformed maps')
        start, end, offset = (int(m[i], 16) for i in (1, 2, 4))
        require(start < end and start % 4096 == end % 4096 == offset % 4096 == 0, 'map range/alignment')
        require(not rows or rows[-1]['end'] <= start, 'overlapping or unordered maps')
        rows.append(dict(start=start, end=end, perms=m[3], offset=offset,
                         device=m[5], inode=int(m[6]), path=m[7] or ''))
    require(rows, 'empty maps')
    return rows


def layout_join(rows, custom):
    app = [r for r in rows if r['path'] == '/usr/lib/appFw.so']
    require(not any('appFw.so' in r['path'] and r not in app for r in rows), 'unexpected appFw path/deletion')
    roots = [r for r in app if r['offset'] == 0 and r['perms'] == 'r-xp']
    require(len(roots) == 1, 'unique load bias')
    base = roots[0]['start']
    require(len({(r['device'], r['inode']) for r in app}) == 1 and app[0]['inode'] != 0, 'mixed appFw identities')
    loads = [s for s in phdrs(custom) if s[0] == 1]
    for s in loads:
        start = base + (s[3] & ~4095)
        end = base + ((s[3] + s[5] + 4095) & ~4095)
        pos = start
        for r in app:
            if r['end'] <= pos or r['start'] >= end:
                continue
            require(r['start'] <= pos and r['perms'] in (('r-xp',) if s[1] == 5 else ('r--p', 'rw-p')), 'load mapping hole/permissions')
            expected = (s[2] & ~4095) + pos - start
            require(r['offset'] + pos - r['start'] == expected, 'load file-offset mismatch')
            pos = min(r['end'], end)
        require(pos == end, 'missing PT_LOAD map')
    # Guard maps are address reservations, not file-backed proof windows.
    for r in app:
        if r['perms'] != '---p':
            require(any(base + (s[3] & ~4095) <= r['start'] < r['end'] <= base + ((s[3] + s[5] + 4095) & ~4095) for s in loads), 'extra executable/data map')
    return base


def plan_cache_reads(rows, base, custom, evidence):
    s = phdrs(custom)[1]
    lo = base + ((s[3] + s[5] + 4095) & ~4095)
    hi = base + ((s[3] + s[6] + 4095) & ~4095)
    result = []
    for f in evidence['fields']:
        address, size = base + f['ram_va'], f['size']
        matches = [r for r in rows if r['start'] <= address and address + size <= r['end']]
        require(len(matches) == 1, 'cache mapping missing/ambiguous')
        r = matches[0]
        require(r['perms'] == 'rw-p' and r['path'] == '' and r['inode'] == 0
                and r['device'] == '00:00' and r['offset'] == 0
                and lo <= r['start'] < r['end'] <= hi, 'not ordinary private anonymous BSS')
        result.append(dict(name=f['name'], address=address, size=size))
    return result


def decode_caches(evidence, blobs):
    require(set(blobs) == {f['name'] for f in evidence['fields']}, 'cache set')
    result = {}
    for f in evidence['fields']:
        raw = blobs[f['name']]
        require(len(raw) == f['size'], 'truncated cache')
        if f['name'] == 'current_lens_name':
            require(b'\0' in raw, 'unterminated lens name')
            result[f['name']] = raw.split(b'\0', 1)[0].decode('utf-8', errors='replace')
        else:
            value = struct.unpack('<I', raw)[0]
            result[f['name']] = {'raw_u32': value, 'enum': f['enums'].get(str(value))}
    result['raw_16_bit_id_candidate'] = (result['current_lens_id']['raw_u32']
                                        if result['current_lens_id']['raw_u32'] <= 65535 else None)
    result['cache_freshness_verified'] = False
    result['cp_capability_vector'] = None
    result['effective_burst_limit'] = None
    return result
