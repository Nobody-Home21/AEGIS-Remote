#!/usr/bin/env python3
"""Stage a private systemd credential for aegis-team. Does not reload or restart services."""
import argparse, getpass, os, re, stat, sys, warnings
from pathlib import Path

def stage(root, value):
    if not re.fullmatch(r'[0-9a-f]{64}',value):
        raise ValueError("Use a random 32-byte secret as 64 lowercase hexadecimal digits.")
    private=root/'aegis-team-edge'
    folder=root/'systemd/system/aegis-team.service.d'
    private.mkdir(mode=0o700,exist_ok=True)
    folder.mkdir(mode=0o755,exist_ok=True)
    for directory in [private,folder]:
        st=directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode & (0o077 if directory==private else 0o022):
            raise ValueError("Use private operator-owned directories. Symlinks and writable shared folders are refused.")
    key=private/'origin.key'
    config=folder/'71-aegis-origin.conf'
    created=[]
    try:
        for path,data in [(key,value+'\n'),(config,"[Service]\nLoadCredential=aegis-origin:/etc/aegis-team-edge/origin.key\nEnvironment=AEGIS_CLOUDFLARE_KEY_FILE=%d/aegis-origin\n")]:
            with path.open('x',encoding='ascii') as f:
                created.append(path)
                os.fchmod(f.fileno(),0o600)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
    except BaseException:
        for path in reversed(created):path.unlink(missing_ok=True)
        raise

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--stage',action='store_true',required=True)
    cli.parse_args()
    if sys.platform!='linux' or os.geteuid() or not sys.stdin.isatty():
        cli.error('Use an interactive root terminal on the Linux Hub.')
    if not Path('/etc/systemd/system/aegis-team.service').is_file():
        cli.error('Install the M71 account service first.')
    os.umask(0o077)
    warnings.simplefilter('error',getpass.GetPassWarning)
    try:
        secret=getpass.getpass('Cloudflare origin secret (input hidden): ')
        if secret!=getpass.getpass('Confirm origin secret: '):raise ValueError('Values did not match.')
        stage(Path('/etc'),secret)
    except (ValueError,OSError,getpass.GetPassWarning,EOFError) as exc:
        cli.error(str(exc))
    print("Files staged. Existing services unchanged. Follow docs/M71-PORTAL.md to activate and verify.")
