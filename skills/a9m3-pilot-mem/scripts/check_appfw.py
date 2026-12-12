"""Check ILCE-9M3 4.00 stock appFw ELF ranges and expected bytes, offline."""
import argparse
import hashlib
import io
import sys
from dataclasses import dataclass
from pathlib import Path

from elftools.elf.elffile import ELFFile


# Same identity as build_a9m3_custom_sounds.STOCK_APPFW_SHA. No device input.
STOCK_BYTES = 97_216_960
STOCK_SHA256 = '81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d'


@dataclass(frozen=True)
class Load:
    va: int
    offset: int
    filesz: int
    memsz: int
    flags: int
    align: int

    @property
    def permissions(self):
        return ''.join(c if self.flags & bit else '-' for c, bit in zip('RWX', (4, 2, 1)))


def stock_image(path):
    if not path.is_file() or path.stat().st_size != STOCK_BYTES:
        raise ValueError(f'not a {STOCK_BYTES}-byte stock file: {path}')
    with path.open('rb') as f:
        raw = f.read(STOCK_BYTES + 1)
    if hashlib.sha256(raw).hexdigest() != STOCK_SHA256:
        raise ValueError('SHA-256 mismatch: not the ILCE-9M3 4.00 stock appFw.so')
    # Parse and compare the same immutable snapshot that passed the identity check.
    elf = ELFFile(io.BytesIO(raw))
    loads = [Load(s['p_vaddr'], s['p_offset'], s['p_filesz'], s['p_memsz'],
                  s['p_flags'], s['p_align']) for s in elf.iter_segments('PT_LOAD')]
    return raw, loads


def file_offset(loads, va, length):
    if not 1 <= length <= 4096 or not 0 <= va <= (1 << 64) - 1 - length:
        raise ValueError('invalid VA or length (1..4096); end must fit uint64')
    end = va + length
    matches = [s for s in loads if s.flags & 4 and s.va <= va and end <= s.va + s.memsz]
    if len(matches) != 1:
        raise ValueError('range is not inside one unambiguous readable PT_LOAD')
    s = matches[0]
    if end > s.va + s.filesz:
        raise ValueError('range includes zero-fill memory without file bytes')
    return s.offset + va - s.va


def link_va(loads, offset, length):
    if offset < 0 or not 1 <= length <= 4096:
        raise ValueError('invalid file offset or length (1..4096)')
    matches = [s for s in loads if s.flags & 4 and s.offset <= offset
               and offset + length <= s.offset + s.filesz]
    if len(matches) != 1:
        raise ValueError('file range is not inside one unambiguous readable PT_LOAD')
    s = matches[0]
    va = s.va + offset - s.offset
    if file_offset(loads, va, length) != offset:
        raise ValueError('file range does not map back to the same offset')
    return va


def check(raw, loads, va, length, expected=None, replacement=None):
    if replacement is not None and (expected is None or len(replacement) != len(expected)):
        raise ValueError('replacement requires equal-length expected bytes')
    if expected is not None and (len(expected) != length or length > 64):
        raise ValueError('expected bytes must match length and fit the 64-byte comparison limit')
    offset = file_offset(loads, va, length)
    data = raw[offset:offset + length]
    if len(data) != length:
        raise ValueError('range exceeds file size')
    if expected is not None and expected != data:
        raise ValueError(f'expected bytes conflict at ELF VA {va:#x}')
    return offset, data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path, help='local, unmodified stock appFw.so')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('layout', help='show file and ELF VA intervals, exclusive end')
    query = commands.add_parser('check', help='read local file bytes by ELF VA')
    query.add_argument('va', type=lambda v: int(v, 0), help='link-time ELF VA, not ASLR address')
    query.add_argument('length', type=lambda v: int(v, 0))
    query.add_argument('--expect', type=bytes.fromhex, help='compare hex bytes, without modifying the image')
    query.add_argument('--replacement', type=bytes.fromhex, help='validate length only; bytes are never written')
    query.add_argument('--file-offset', action='store_true', help='interpret the first number as a file offset instead of a link-time VA')
    args = parser.parse_args(argv)
    try:
        raw, loads = stock_image(args.image)
        if args.command == 'layout':
            print(f'ILCE-9M3 4.00 stock | {len(raw)} bytes | sha256 {STOCK_SHA256}')
            for s in loads:
                print(f'{s.permissions} file [{s.offset:#x}, {s.offset + s.filesz:#x}) '
                      f'VA(file) [{s.va:#x}, {s.va + s.filesz:#x}) '
                      f'VA(memory) [{s.va:#x}, {s.va + s.memsz:#x}) align {s.align:#x}')
        else:
            va = link_va(loads, args.va, args.length) if args.file_offset else args.va
            offset, data = check(raw, loads, va, args.length, args.expect, args.replacement)
            print(f'ELF VA {va:#x} <-> file {offset:#x}: {data.hex()}')
    except (OSError, ValueError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
