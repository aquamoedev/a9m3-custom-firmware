"""Build and audit ILCE-9M3 4.00 Pilot binaries. Never contacts a device."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from io import BytesIO

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / 'build'
NATIVE = ROOT / 'native/pilot'
STOCK = ROOT.parent / 'unpacked/a9m3_fw/firmware.tar_unpacked/0700_part_image/dev/nflasha7_unpacked/lib'
LIBS = {'libc.so.6': 'libc-2.25.so', 'libpthread.so.0': 'libpthread-2.25.so',
        'libdl.so.2': 'libdl-2.25.so'}
LIB = 'libpilot_a9m3.so'
PUBLIC = {'pilot_a9m3_open', 'pilot_a9m3_close'}
CP = 'a9m3_uipc_v4.o'
STATIC = ('pilot-ro', 'a9m3_appfw_ro', 'a9m3_cp_ro')
THUMB = ['-target', 'thumb-freestanding-eabi', '-mcpu=cortex_r5', '-ffreestanding',
         '-fno-builtin', '-fno-stack-protector', '-mno-unaligned-access']


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def definitions(path):
    e = ELFFile(BytesIO(path.read_bytes()))
    versions = {v['vd_ndx']: next(aux).name for v, aux in
                e.get_section_by_name('.gnu.version_d').iter_versions()}
    ver = e.get_section_by_name('.gnu.version')
    return {(s.name, versions.get(ver.get_symbol(i)['ndx'] & 0x7fff))
            for i, s in enumerate(e.get_section_by_name('.dynsym').iter_symbols())
            if s['st_shndx'] != 'SHN_UNDEF' and s['st_info']['bind'] != 'STB_LOCAL'
            and isinstance(ver.get_symbol(i)['ndx'], int)}


def inspect(path, stock=STOCK):
    data = path.read_bytes()
    e = ELFFile(BytesIO(data))
    name = path.name
    result = dict(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data),
                  machine=e['e_machine'], type=e['e_type'])
    segments = list(e.iter_segments())
    types = {s['p_type'] for s in segments}
    if name == CP:
        require(e['e_machine'] == 'EM_ARM' and e['e_type'] == 'ET_REL', name)
        sym = e.get_section_by_name('.symtab')
        require(sym.get_symbol_by_name('a9m3_uipc_v4')[0]['st_value'] & 1, 'not Thumb')
        require(not any(s.name and s['st_shndx'] == 'SHN_UNDEF' for s in sym.iter_symbols()), name)
        return result
    require(e['e_machine'] == 'EM_AARCH64', name)
    if name in STATIC:
        require(e['e_type'] == 'ET_EXEC' and not types & {'PT_INTERP', 'PT_DYNAMIC'}, name)
        return result
    interp = [s.get_interp_name() for s in segments if s['p_type'] == 'PT_INTERP']
    require(interp == (['/lib/ld-linux-aarch64.so.1'] if name == 'pilot-dlopen' else []), interp)
    require(e['e_type'] in (('ET_DYN', 'ET_EXEC') if interp else ('ET_DYN',)), name)
    require('PT_GNU_RELRO' in types and 'PT_DYNAMIC' in types, name)
    require(all(s['p_flags'] & 3 != 3 for s in segments if s['p_type'] == 'PT_LOAD'), 'W+X')
    dynamic = e.get_section_by_name('.dynamic')
    for t in dynamic.iter_tags():
        require(t.entry.d_tag not in ('DT_TEXTREL', 'DT_RPATH', 'DT_RUNPATH') and
                not (t.entry.d_tag == 'DT_FLAGS' and t.entry.d_val & 4), str(t))
    needed = {t.needed for t in dynamic.iter_tags('DT_NEEDED')}
    require(needed <= LIBS.keys(), needed)
    result['needed'] = sorted(needed)
    sources = {n: definitions(stock / LIBS[n]) for n in needed}
    vr = e.get_section_by_name('.gnu.version_r')
    versions = {a['vna_other']: (v.name, a.name) for v, aux in vr.iter_versions() for a in aux} if vr else {}
    ver = e.get_section_by_name('.gnu.version')
    exports, imports = set(), []
    for i, s in enumerate(e.get_section_by_name('.dynsym').iter_symbols()):
        if not s.name:
            continue
        if s['st_shndx'] != 'SHN_UNDEF':
            exports.add(s.name)
            continue
        if name != LIB and s.name == '__gmon_start__' and s['st_info']['bind'] == 'STB_WEAK':
            result['optional_weak'] = [s.name]
            continue
        provider, version = versions.get(ver.get_symbol(i)['ndx'] if ver else None, (None, None))
        require(version == 'GLIBC_2.17' and (s.name, version) in sources.get(provider, ()),
                f'{name}: unresolved {s.name}@{version} in {provider}')
        imports.append(f'{s.name}@{version}')
    if name == LIB:
        require(exports == PUBLIC, f'unexpected exports {exports}')
    if name == 'pilot-fixture.so':
        require({'fixture_value', 'fixture_relro', 'fixture_rw'} <= exports, name)
    result.update(exports=sorted(exports), imports=sorted(imports), textrel=False,
                  loads=sum(s['p_type'] == 'PT_LOAD' for s in segments))
    return result


def record_binding(elf_path, header):
    """Bind only our linked in-process AP service, including its paired CP identity."""
    with Path(elf_path).open('rb') as stream:
        elf = ELFFile(stream)
        require(elf['e_machine'] == 'EM_AARCH64', 'wrong AP architecture')
        def member(name, kind):
            symbol, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
            va, size = symbol['st_value'], symbol['st_size']
            require(symbol['st_info']['type'] == kind and 0 < size <= 8192, name)
            offset, = elf.address_offsets(va, size)
            stream.seek(offset)
            data = stream.read(size)
            require(len(data) == size and any(data), name)
            return va, data
        entry, body = member('a9clut_pilot_record', 'STT_FUNC')
        identity, expected = member('a9clut_expected_cp_id', 'STT_OBJECT')
        require(len(expected) == 16 and entry % 4 == 0, 'unpaired record implementation')
    header.write_text(f'#define PILOT_RECORD_ENTRY {entry:#x}ul\n#define PILOT_RECORD_ID {identity:#x}ul\n'
                      'static const unsigned char pilot_record_id[] = {' + ','.join(map(str, expected)) + '};\n'
                      'static const unsigned char pilot_record_text[] = {' + ','.join(map(str, body)) + '};\n')
    return dict(protocol=2, capacity=4096, chunk_bytes=1024, async_queue_depth=16, cp_build_id=expected.hex(),
                implementation_sha256=hashlib.sha256(body).hexdigest())


def build(out=BUILD / 'pilot-dist', stock=STOCK, *, paired_ap=None):
    BUILD.mkdir(exist_ok=True)
    out = Path(out).resolve()
    stock = Path(stock).resolve()
    with tempfile.TemporaryDirectory(dir=BUILD) as folder:
        stage = Path(folder)
        env = dict(os.environ, TMP=folder, TEMP=folder, TMPDIR=folder,
                   ZIG_GLOBAL_CACHE_DIR=str(BUILD / 'zig-cache'), ZIG_LOCAL_CACHE_DIR=str(BUILD / 'zig-local'))
        cc = [sys.executable, '-m', 'ziglang', 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
              '-Os', '-g0', '-UNDEBUG', '-I', ROOT / 'sdk', '-I', NATIVE]
        static = ['-target', 'aarch64-linux-musl', '-static']
        gnu = ['-target', 'aarch64-linux-gnu.2.25', '-Wl,-z,defs,-z,now,-z,relro']
        ap = [NATIVE / 'a9m3' / f'{x}.c' for x in ('ap', 'cp', 'dma', 'uipc')]
        probe = NATIVE / 'probes'
        (stage / 'public.map').write_text('{ global: pilot_a9m3_open; pilot_a9m3_close; local: *; };')
        # Zig's glibc startup code calls a weak, unversioned profiling hook.
        # Resolve it locally for the non-profiled library, retaining normal CRT startup.
        (stage / 'no_profile.c').write_text('void __gmon_start__(void) {}\n')
        targets = {
            LIB: [*gnu, '-shared', '-fPIC', '-fvisibility=hidden', '-pthread', '-ldl',
                  '-Wl,--version-script=public.map', 'no_profile.c', *ap],
            'pilot-fixture.so': [*gnu, '-shared', '-fPIC', '-nostdlib', probe / 'pilot_fixture.c'],
            'pilot-dlopen': [*gnu, probe / 'pilot_dlopen.c', '-ldl'],
            'pilot-ro': [*static, '-pthread', '-DPILOT_A9M3_TEST', *ap, probe / 'a9m3_pilot_ro.c'],
            'a9m3_appfw_ro': [*static, probe / 'a9m3_appfw_ro.c'],
            'a9m3_cp_ro': [*static, '-fno-builtin-memcmp', probe / 'a9m3_cp_ro.c'],
            CP: [*THUMB, '-c', NATIVE / 'cp/a9m3_uipc_v4.c'],
        }
        if paired_ap is not None:
            record = record_binding(paired_ap, stage / 'pilot_record_binding.h')
            targets[LIB] += ['-DPILOT_PAIRED_RECORD', '-I', stage]
        files = {}
        for name, args in targets.items():
            subprocess.run([*cc, *args, '-o', name], cwd=stage, env=env, check=True)
            files[name] = inspect(stage / name, stock)
            print(name, files[name]['sha256'], flush=True)
        glibc = {n: hashlib.sha256((stock / f).read_bytes()).hexdigest() for n, f in LIBS.items()}
        manifest = dict(target='ILCE-9M3 4.00', glibc=glibc, files=files)
        if paired_ap is not None:
            manifest['cp_record'] = record
        (stage / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True)+'\n')
        out.mkdir(parents=True, exist_ok=True)
        for name in (*targets, 'manifest.json'):
            (stage / name).replace(out / name)
        return manifest


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, default=BUILD / 'pilot-dist')
    p.add_argument('--stock-lib', type=Path, default=STOCK)
    args = p.parse_args()
    build(args.out, args.stock_lib)
