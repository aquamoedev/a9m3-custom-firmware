"""Compare original look files with both source implementations, without camera I/O."""
import argparse
import ctypes
import _ctypes
import hashlib
import json
from pathlib import Path
import tempfile
import test_a9clut_host as ref


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    files = sorted(args.directory.glob('*.json'))
    if not files: parser.error('no input JSON files')
    results = []
    with tempfile.TemporaryDirectory() as td:
        lib = ctypes.CDLL(str(ref.build_and_verify_cross_compile(Path(td))))
        try:
            comp = lib.p4_json_compile
            comp.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                             ctypes.POINTER(ref.P4JsonResult)]
            comp.restype = ctypes.c_int32
            ws = ctypes.create_string_buffer(ref.P4_JSON_WORKSPACE_BYTES)
            for path in files:
                raw = path.read_bytes(); doc = json.loads(raw); out = ref.P4JsonResult()
                expected = ref.look_v2.compile_native(doc)
                rc = comp(raw, len(raw), ws, len(ws), ctypes.byref(out))
                assert rc == 0, f'{path.name}: camera compiler returned {rc}'
                env = bytes(out.envelope[:out.envelope_bytes])
                assert bytes(out.content_sha256).hex() == expected['content_sha256'], path.name
                assert env[128:4772] == expected['photo'] and env[4772:5968] == expected['live'], path.name
                assert env[5968:] == expected['grids']['photo'] + expected['grids']['live'], path.name
                results.append(dict(file=path.name, name=doc['name'], bytes=len(raw),
                                    file_sha256=hashlib.sha256(raw).hexdigest(), grid=bool(out.grid_mode)))
        finally: _ctypes.FreeLibrary(lib._handle)
    if args.report: args.report.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f'PASS: {len(results)} original look files, matching photo, live and grid payloads')


if __name__ == '__main__': main()
