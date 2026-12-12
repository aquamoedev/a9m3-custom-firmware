"""Explicit device verification for a trusted, freshly built pilot-dist."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import secrets
import time

from check_cp import APP, BASE, POINTS, audit, connect as ssh_connect, require, shell, state


def connect():
    # Retry only TCP setup. Never replay a command or a DMA submission.
    for attempt in range(3):
        try:
            return ssh_connect()
        except TimeoutError:
            if attempt == 2:
                raise
            time.sleep(1)


def verify(dist, image, sample):
    audit(image)
    manifest = json.loads((dist / 'manifest.json').read_text())
    names = ['libpilot_a9m3.so', 'pilot-fixture.so', 'pilot-dlopen']
    if sample:
        names.append('pilot-ro')
    binaries = {name: (dist / name).read_bytes() for name in names}
    for name, data in binaries.items():
        require(hashlib.sha256(data).hexdigest() == manifest['files'][name]['sha256'], name)
    directory = '/tmp/pilot-' + secrets.token_hex(10)
    with connect() as client:
        require(shell(client, 'uname -rm') == '4.9.337-scel aarch64', 'kernel')
        require(shell(client, 'openssl dgst -sha256 /usr/lib/appFw.so').split()[-1] == APP, 'appFw')
        for lib in ('libc.so.6', 'libpthread.so.0', 'libdl.so.2'):
            digest = shell(client, f'openssl dgst -sha256 /lib/{lib}').split()[-1]
            require(digest == manifest['glibc'][lib], lib)
        pid, count = state(client)
        print(directory, flush=True)
        shell(client, f'mkdir {directory}')
        try:
            for name, data in binaries.items():
                b64 = base64.encodebytes(data).decode('ascii')
                digest = shell(client, f'cd {directory} || exit 1\nexport TMPDIR={directory}\n'
                               f"openssl base64 -d >{name} <<'END'\n{b64}END\n"
                               f'chmod 700 {name} && openssl dgst -sha256 {name}')
                require(digest.split()[-1] == hashlib.sha256(data).hexdigest(), name)
                print(digest, flush=True)
            result = shell(client, f'cd {directory} && ulimit -c 0 && ./pilot-dlopen')
            print(result, flush=True)
            loads = manifest['files']['pilot-fixture.so']['loads']
            require(result.endswith(f'dlopen OK loads={loads}'), 'LOAD count')
            require(state(client) == (pid, count), 'unexpected DMA')
            if sample:
                for index in (1, 10, 10, 10):
                    time.sleep(3)
                    require(state(client) == (pid, count), 'external channel activity')
                    addr = POINTS[index]
                    result = shell(client, f'cd {directory} && ulimit -c 0 && ./pilot-ro --point-{index}')
                    count += 1
                    require(state(client) == (pid, count), 'DMA delta')
                    prefix = f'CP {addr:08x} status=0 '
                    require(result.startswith(prefix), result)
                    live = bytes.fromhex(result[len(prefix):])
                    stock = image[addr-BASE:addr-BASE+32]
                    require(len(live) == 32, 'size')
                    diff = [f'{addr+i:#x} {a:02x}->{b:02x}' for i, (a, b) in
                            enumerate(zip(stock, live)) if a != b]
                    print(result, diff, flush=True)
                    require(index != 1 or not diff, 'static mismatch')
        finally:
            try:
                with connect() as clean:
                    paths = ' '.join(f'{directory}/{name}' for name in names)
                    shell(clean, f'rm -f {paths} && rmdir {directory}')
            finally:
                with connect() as check:
                    absent = shell(check, f'test ! -e {directory} && echo absent')
                    print(directory, absent, 'in new session', flush=True)
                    require(absent == 'absent' and state(check) == (pid, count), 'final state')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('stock', type=Path)
    p.add_argument('--camera-ro', type=Path, required=True, metavar='DIST')
    p.add_argument('--sample', action='store_true', help='one control and three DATA reads, no retries')
    args = p.parse_args()
    verify(args.camera_ro, args.stock.read_bytes(), args.sample)
