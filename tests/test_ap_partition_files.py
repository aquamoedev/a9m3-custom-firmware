"""Exercise AP filesystem packing on ordinary, unmounted ext2 fixtures (Linux/WSL)."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import package_ap_library as pack


def stat(img, member):
    # Inode number catches unlink/recreate; compare permissions, owner and links too.
    result = subprocess.run(['/usr/sbin/debugfs', '-R', 'stat '+member, str(img)],
                            capture_output=True, text=True, check=True).stdout
    return tuple(re.search(pattern, result).group(1) for pattern in
                 (r'Inode: (\d+)', r'Mode: +(\d+)', r'User: +(\d+)', r'Group: +(\d+)', r'Links: (\d+)'))


def main():
    with tempfile.TemporaryDirectory() as d:
        top = Path(d); seed = top/'seed'; assets = seed/'share/app'; assets.mkdir(parents=True)
        lib = seed/'lib'; lib.mkdir(); so = lib/'appFw.so'; so.write_bytes(b'A'*2500)
        # Keep identical, grow across direct/indirect blocks, and shrink across blocks.
        orig = [b'T'*7, b'B'*511, b'C'*16637]
        names = ['same', 'grow', 'shrink']
        replacements=[]; staging=top/'resources'; staging.mkdir()
        for name, old, new in zip(names,orig,(orig[0],b'G'*23005,b'x'*13)):
            member=name+'.uxc'; (assets/member).write_bytes(old); src=staging/member;src.write_bytes(new)
            replacements.append(('/share/app/'+member,src))
        base=top/'base.ext2'
        with base.open('wb') as f: f.truncate(12*1024*1024)
        subprocess.run(['/usr/sbin/mke2fs','-q','-F','-t','ext2','-b','1024','-d',str(seed),str(base)],check=True)
        before = pack.sha(base); app=top/'candidate'; app.write_bytes(b'Z'*2500)
        members=['/lib/appFw.so',*(p for p,_ in replacements)]
        metadata={name:stat(base,name) for name in members}
        with tempfile.TemporaryDirectory(dir=top) as work:
            img, changed = pack.pack_ap_files(base,Path(work),app,replacements,pack.sha(app),pack.sha(so))
            assert changed=={'/lib/appFw.so','/share/app/grow.uxc','/share/app/shrink.uxc'}
            assert metadata=={name:stat(img,name) for name in members}
            assert img.stat().st_size==base.stat().st_size and pack.sha(base)==before
        print('PASS: ext2 growth, shrink and unchanged contents; readback, inode identity and baseline hash')


if __name__=='__main__': main()
