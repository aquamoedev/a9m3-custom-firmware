"""Run AP UI release regressions serially, offline; stop on the first failure."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]

def run(folder):
    folder = folder.resolve()
    out = folder / 'verification'
    out.mkdir(exist_ok=True)
    env = os.environ.copy()
    env['ZIG_GLOBAL_CACHE_DIR'] = str(ROOT / 'build/zig-cache')
    env['ZIG_LOCAL_CACHE_DIR'] = str(ROOT / 'build/zig-local')
    env['TEMP'] = env['TMP'] = env['ZIG_LOCAL_CACHE_DIR']
    tests = [
        ('test_ui_stock_presenters.py', [str(folder)]),
        ('test_ui_hardware_followup.py', [str(folder)]),
        ('test_c7_effect_delivery.py', [str(folder)]),
        ('test_packaged_live_adjustments.py', [str(folder)]),
        ('test_packaged_live_source.py', [str(folder)]),
        ('test_a9clut_ap_unicorn.py', []),
        ('test_a9clut_combined.py', []),
        ('test_a9clut_slot_manager.py', []),
        ('audit_selector_cp_identity.py', [str(folder)]),
        ('audit_selector_ok_back.py', [str(folder)]),
        ('audit_packaged_evf_preview.py', [str(folder), '--require-authored']),
        ('audit_packaged_evf_preview.py', [str(folder), '--require-authored', '--ten-step']),
        ('test_unified_evf_photo_lut.py', [str(folder)]),
        ('audit_boot_page_tables.py', [str(folder)]),
        ('test_a9clut_host.py', []),
        ('test_a9clut_cp_unicorn.py', []),
        ('test_a9clut_uxc.py', []),
        ('test_ap_native_storage_wait.py', []),
        ('test_ap_native_storage_wait.py', ['--combined']),
        ('audit_loader_cp_read_coverage.py', [str(folder)]),
        ('test_native_still_controls.py', []),
    ]
    results = []
    for i, (name, args) in enumerate(tests, 1):
        log = out / f'{i:02}-{Path(name).stem}.log'
        start = time.monotonic()
        cmd = [sys.executable, '-B', str(ROOT / 'tests' / name), *args]
        print('RUN', i, name, *args, flush=True)
        with log.open('wb') as stream:
            proc = subprocess.run(cmd, cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT)
        results.append(dict(test=name, arguments=args, exit_code=proc.returncode,
                            seconds=round(time.monotonic()-start, 2), log=log.name))
        (out / 'summary.json').write_text(json.dumps(results, indent=2)+'\n', encoding='utf-8')
        print('PASS' if proc.returncode == 0 else 'FAIL', name, flush=True)
        if proc.returncode:
            return proc.returncode
    print(f'ALL {len(results)} SERIAL OFFLINE REGRESSIONS PASSED', flush=True)
    return 0

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('components', type=Path)
    raise SystemExit(run(parser.parse_args().components))
