"""ILCE-9M3 4.00 CP image audit. Device access requires explicit --camera-ro."""
import argparse
import base64
import hashlib
from pathlib import Path
import re
import secrets
import struct
import time

BASE = 0x108000
SHA = '5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe'
APP = '0fe68e79d305cc7b29562a728eb6fbea6d35cff40a894a9f956e48caf46d83e7'
POINTS = (0x108000, 0x128000, 0x700000, 0xccb820, 0xccb8d0, 0xccc000,
          0x1000000, 0x1373d98, 0x1374000, 0x1400000, 0x14afc58)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def audit(image):
    require(len(image) == 20872312 and hashlib.sha256(image).hexdigest() == SHA, 'wrong CP image')
    for i, (name, start, end) in enumerate((('CODE', 0x128000, 0xccb8f0),
                                           ('RO', 0xccc000, 0x1373db8),
                                           ('DATA', 0x1374000, 0x14afc78),
                                           ('BSS/boot info', 0x14b1000, 0x1c3d18c))):
        length, va = struct.unpack_from('<II', image, 0x20128 + i * 12)
        require((va, va + length) == (start, end), name)
        print(f'{name} [{va:#x},{va+length:#x})')
    require(image[0x14afc78-BASE:] == bytes(0x40000), 'tail')
    for a in POINTS:
        off = a - BASE
        sample = image[off:off+32]
        if any(sample):
            require(image.find(sample) == image.rfind(sample) == off, f'nonunique {a:#x}')


def connect():
    import paramiko
    client = paramiko.SSHClient()
    client.load_system_host_keys(str(Path.home() / '.ssh/known_hosts'))
    client.connect('192.168.3.228', port=2222, username='root', timeout=10,
                   key_filename=str(Path.home() / '.ssh/a9m3_ed25519'),
                   look_for_keys=False, allow_agent=False)
    return client


def shell(client, command):
    stdin, stdout, stderr = client.exec_command('sh', timeout=35)
    stdin.write(command + '\nexit $?\n')
    stdin.channel.shutdown_write()
    text = stdout.read().decode().strip()
    err = stderr.read().decode().strip()
    status = stdout.channel.recv_exit_status()
    require(status == 0 and not err, f'shell {status} {text} {err}')
    return text


def state(client):
    line = shell(client, 'pidof im.elf && grep "^7 " /proc/driver/pcie/0/dma')
    print(line.replace('\n', ' | '), flush=True)
    m = re.fullmatch(r'(\d+)\s+7 idle (?:---|rdy) pending=0 NL cnt=0,(\d+),(\d+)', line)
    require(m and m[2] == m[3], 'channel or im.elf state')
    return int(m[1]), int(m[2])


def camera(image, exe, sample):
    from elftools.elf.elffile import ELFFile
    from io import BytesIO
    binary = exe.read_bytes()
    elf = ELFFile(BytesIO(binary))
    require(elf['e_machine'] == 'EM_AARCH64' and elf['e_type'] == 'ET_EXEC' and
            not any(p['p_type'] in ('PT_DYNAMIC', 'PT_INTERP') for p in elf.iter_segments()),
            'expected a static AArch64 diagnostic')
    directory = '/tmp/pilot-' + secrets.token_hex(10)
    remote = directory + '/pilot-ro'
    print(directory, flush=True)
    with connect() as client:
        require(shell(client, 'uname -rm') == '4.9.337-scel aarch64', 'kernel')
        require(shell(client, 'openssl dgst -sha256 /usr/lib/appFw.so').split()[-1] == APP, 'appFw')
        pid, count = state(client)
        shell(client, f'mkdir {directory}')
        try:
            encoded = base64.encodebytes(binary).decode('ascii')
            digest = shell(client, f"TMPDIR={directory}; export TMPDIR\n"
                           f"openssl base64 -d >{remote} <<'END'\n{encoded}END\n"
                           f"openssl dgst -sha256 {remote}")
            require(digest.split()[-1] == hashlib.sha256(binary).hexdigest(), 'upload digest')
            print(digest, shell(client, f'chmod 700 {remote} && {remote}'), sep='\n')
            require(state(client) == (pid, count), 'unexpected DMA during negative tests')
            if sample:
                for index in (1, 0, *range(2, len(POINTS)), None):
                    time.sleep(2)
                    require(state(client) == (pid, count), 'external channel activity')
                    arg = '--tail-zero' if index is None else f'--point-{index}'
                    result = shell(client, f'{remote} {arg}')
                    count += 1
                    require(state(client) == (pid, count), 'unexpected DMA delta')
                    if index is None:
                        require(result in ('tail-zero status=0', 'tail-zero status=-4'), result)
                        print(result, flush=True)
                        continue
                    addr = POINTS[index]
                    prefix = f'CP {addr:08x} status=0 '
                    require(result.startswith(prefix), result)
                    live = bytes.fromhex(result[len(prefix):])
                    off = addr - BASE
                    stock = image[off:off+32]
                    require(len(live) == len(stock) == 32, 'sample length')
                    same = sum(a == b for a, b in zip(live, stock))
                    print(f'{addr:#010x} +{off:#x} {same}/32 stock={stock.hex()}', flush=True)
                    if 0x128000 <= addr < 0x1374000:
                        require(same == 32, 'unexpected immutable image mismatch')
        finally:
            try:
                with connect() as clean:
                    shell(clean, f'rm -f {remote} && rmdir {directory}')
            finally:
                with connect() as check:
                    require(shell(check, f'test ! -e {directory} && echo absent') == 'absent', 'cleanup')
                    print(directory, 'absent in new session', flush=True)
                    require(state(check) == (pid, count), 'final state')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('stock', type=Path)
    p.add_argument('--camera-ro', type=Path, metavar='PILOT_RO')
    p.add_argument('--sample', action='store_true', help='one read per fixed point, no retry')
    args = p.parse_args()
    data = args.stock.read_bytes()
    audit(data)
    if args.camera_ro:
        camera(data, args.camera_ro, args.sample)
    elif args.sample:
        p.error('--sample requires --camera-ro')
