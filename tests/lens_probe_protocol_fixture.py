"""Sanitized protocol regression model derived from the saved one-shot probe.

No SSH command, endpoint, credential, executable entrypoint or default transport.
The caller MUST inject an in-memory test transport. This is not a camera tool.
The transcript/mapping/proof checks preserve the captured protocol's behavior;
its obsolete full-file-hash comment is corrected, not promoted to evidence.
"""
import datetime
import hashlib
import json
import re
import struct
import threading
import time
from lens_ram_readonly import (require, phdrs, parse_maps, layout_join,
                               plan_cache_reads, decode_caches, window)

def note_ranges(image):
    start = struct.unpack_from('<Q', image, 40)[0]
    size, count = struct.unpack_from('<HH', image, 58)
    require(size == 64 and 0 < count < 4096 and start + size * count <= len(image), 'section table')
    result = []
    for i in range(count):
        sh = struct.unpack_from('<IIQQQQIIQQ', image, start + size * i)
        if sh[1] == 7:
            require(0 < sh[5] <= 4096 and sh[4] + sh[5] <= len(image), 'note range')
            raw = image[sh[4]:sh[4]+sh[5]]
            pos = 0
            while pos + 12 <= len(raw):
                ns, ds, kind = struct.unpack_from('<III', raw, pos)
                name_at = pos + 12
                desc_at = name_at + ((ns + 3) & ~3)
                end = desc_at + ((ds + 3) & ~3)
                require(end <= len(raw) and end > pos, 'ELF note encoding')
                if kind == 3 and raw[name_at:name_at+ns] == b'GNU\0':
                    result.append((sh[4]+pos, end-pos))
                pos = end
    require(len(result) <= 1, 'ambiguous GNU build-id notes')
    require(not any(p[0] == 4 for p in phdrs(image)), 'unreviewed PT_NOTE')
    # No note bytes are invented. Header/PHT/size checks do not prove a full
    # installed-file digest, even when the expected image has no build-id.
    return result


def proc_start(line, pid):
    require(line.startswith(str(pid) + ' (im.elf) '), 'process identity')
    words = line.rsplit(') ', 1)[1].split()
    require(len(words) >= 20 and words[19].isdigit(), 'process start-time')
    return words[19]


def run_once(directory, custom, evidence, *, launch):
    # The exclusive local lock survives every failure and prevents repeat attempts.
    lock = directory / 'probe-attempt.lock'
    with lock.open('x', encoding='ascii', newline='\n') as out:
        out.write(datetime.datetime.now(datetime.timezone.utc).isoformat() + '\n')
    status = {'ssh_attempts': 1, 'retry_allowed': False, 'camera_writes': False,
              'status': 'not_started', 'full_live_image_identity_verified': False}
    errors = []
    raw_path = directory / 'probe-oneshot.raw'
    err_path = directory / 'probe-oneshot.stderr'
    notes = note_ranges(custom)
    with raw_path.open('xb') as capture, err_path.open('xb') as stderr:
        started = time.monotonic()
        proc = launch(stderr=stderr)
        def send(command):
            data = command.encode('ascii')
            require(b'\r' not in data and data.endswith(b'\n'), 'stdin must be pure LF')
            proc.stdin.write(data)
            proc.stdin.flush()
        consumed = 0
        def take(n):
            nonlocal consumed
            require(0 < n <= 1024*1024 and consumed + n <= 4*1024*1024, 'capture bound')
            data = proc.stdout.read(n)
            consumed += len(data)
            capture.write(data)
            require(len(data) == n, 'short read or remote failure')
            return data
        def line():
            data = bytearray()
            while len(data) < 16384:
                c = take(1)
                data += c
                if c == b'\n':
                    return data[:-1].decode('ascii')
            raise ValueError('line budget')
        def read_bytes(path, offset, count, label):
            require(re.fullmatch(r'/usr/lib/appFw\.so|/proc/[1-9][0-9]*/mem', path) is not None, 'read path allowlist')
            require(0 <= offset < 1<<48 and 0 < count <= 4096, 'read bound')
            marker = ('\nEND_' + label + '\n').encode('ascii')
            send(f"dd if={path} bs=1 skip={offset} count={count} 2>/dev/null\nprintf '\\nEND_{label}\\n'\n")
            data = take(count)
            require(take(len(marker)) == marker, 'binary frame')
            return data
        def maps_now():
            send('cat /proc/$pid/stat\ncat /proc/$pid/maps\nprintf "MAPS_END\\n"\n')
            start = proc_start(line(), pid)
            lines = []
            for _ in range(4096):
                value = line()
                if value == 'MAPS_END':
                    return start, parse_maps('\n'.join(lines))
                lines.append(value)
            raise ValueError('maps line budget')
        def worker():
            nonlocal pid
            try:
                send('set -eu\npid=\nfor d in /proc/[0-9]*; do\n'
                     '[ -r "$d/comm" ] || continue\nIFS= read -r n < "$d/comm" || continue\n'
                     'if [ "$n" = im.elf ]; then\n[ -z "$pid" ] || exit 81\npid=${d##*/}\nfi\ndone\n'
                     '[ -n "$pid" ]\nls -l "/proc/$pid/exe"\n'
                     'printf "PID %s\\n" "$pid"\n')
                executable = line()
                require(executable.startswith('l') and executable.endswith(' -> /usr/bin/im.elf'), 'executable symlink target')
                value = line()
                require(re.fullmatch(r'PID [1-9][0-9]*', value) is not None, 'PID marker')
                pid = int(value[4:])
                start, rows = maps_now()
                base = layout_join(rows, custom)
                # Refuse even a RAM read plan unless the complete current maps prove private BSS.
                plan_cache_reads(rows, base, custom, evidence)
                send('[ -f /usr/lib/appFw.so ]\nls -l /usr/lib/appFw.so\n')
                file_listing = line().split()
                require(len(file_listing) == 9 and file_listing[0].startswith('-') and
                        file_listing[4] == str(len(custom)) and file_listing[-1] == '/usr/lib/appFw.so',
                        'installed regular-file size (not full digest)')
                require(read_bytes('/usr/lib/appFw.so', 0, 4096, 'FILE_HEADER') == custom[:4096], 'file header')
                pht = struct.unpack_from('<Q', custom, 32)[0]
                require(read_bytes('/usr/lib/appFw.so', pht, 560, 'PHT') == custom[pht:pht+560], 'relocated PHT')
                for i, (o, n) in enumerate(notes):
                    require(read_bytes('/usr/lib/appFw.so', o, n, 'BUILD_ID') == custom[o:o+n], 'GNU note')
                live_start, live_rows = maps_now()
                require(live_start == start and layout_join(live_rows, custom) == base, 'process changed during file verification')
                mem = f'/proc/{pid}/mem'
                require(read_bytes(mem, base, 4096, 'LIVE_HEADER') == custom[:4096], 'loaded header')
                # Only executable proof bytes are compared directly in memory. Pointer-bearing
                # registration tables relocate. No complete installed-file hash was obtained.
                for i, proof in enumerate(evidence['proofs']):
                    if proof['va'] < 0x4978d7d:
                        value = read_bytes(mem, base + proof['va'], proof['size'], f'CODE_{i}')
                        require(value == window(custom, proof['va'], proof['size']), 'loaded instruction proof')
                start2, current = maps_now()
                require(start2 == start and layout_join(current, custom) == base, 'process changed before caches')
                reads = plan_cache_reads(current, base, custom, evidence)
                blobs = {}
                # One maps/start check on either side of the bounded nine-cache batch.
                # Per-field maps round trips add latency, not snapshot atomicity.
                for i, r in enumerate(reads):
                    blobs[r['name']] = read_bytes(mem, r['address'], r['size'], f'CACHE_{i}')
                start3, final = maps_now()
                require(start3 == start and final == current, 'process/maps changed during reads')
                decoded = decode_caches(evidence, blobs)
                send('printf "PROBE_DONE\\n"\nexit 0\n')
                require(line() == 'PROBE_DONE', 'completion')
                proc.stdin.close()
                require(proc.wait(timeout=max(0.01, 25-(time.monotonic()-started))) == 0, 'remote exit')
                status.update(status='captured', cached_values=decoded, verified_load_bias=base,
                              installed_regular_file_identity_verified=False,
                              loaded_scoped_instruction_identity_verified=True,
                              snapshot_atomic=False)
            except Exception as exc:
                errors.append(type(exc).__name__ + ': ' + str(exc))
        pid = None
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        thread.join(timeout=max(0, 25-(time.monotonic()-started)))
        if thread.is_alive():
            status['status'] = 'host_deadline_no_retry'
            proc.kill()
        elif errors:
            status['status'] = 'failed_closed_no_retry'
            if proc.poll() is None:
                proc.kill()
        proc.wait(timeout=3)
        thread.join(timeout=3)
        require(not thread.is_alive(), 'worker cleanup incomplete')
        if errors:
            status['failure'] = errors[0]
        status['elapsed_seconds'] = round(time.monotonic()-started, 3)
    stderr_bytes = err_path.read_bytes()
    if b'Connection timed out' in stderr_bytes:
        status['status'] = 'connection_timed_out_no_retry'
    status['raw_sha256'] = hashlib.sha256(raw_path.read_bytes()).hexdigest()
    (directory / 'probe-result-private.json').write_text(json.dumps(status, indent=2)+'\n', encoding='utf-8')
    print(json.dumps({k:v for k,v in status.items() if k not in ('cached_values','verified_load_bias','failure')}, indent=2))
    return status
