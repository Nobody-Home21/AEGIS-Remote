"""AEGIS Team cold recovery. Keep both copies on encrypted, access-controlled storage."""
import argparse
import io, tarfile, subprocess
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

APP = Path("/opt/aegis-team")
STATE = Path("/var/lib/aegis-team")
UNIT = Path("/etc/systemd/system/aegis-team.service")
REQUIRED = ("Hub/aegis-hub", "Hub/aegis-link", "Web/codec.js", "Web/codec_bg.wasm",
            "server.json", "server.pem", "server.key")
OPTIONAL = ("setup.py", "acme", "lab-ca.pem")
RECORD = "inventory.json"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def directory(path, private=False):
    meta = path.lstat()
    require(path.is_absolute() and path.resolve() == path and stat.S_ISDIR(meta.st_mode),
            "Require an absolute physical directory")
    if private:
        require(meta.st_uid == os.geteuid() and not meta.st_mode & 0o077,
                "Use an owner-only directory on a protected volume")


def digest(path):
    require(path.resolve() == path, "Linked path refused")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as src:
        meta = os.fstat(src.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1, "Expected a regular unlinked file")
        h = hashlib.sha256()
        for chunk in iter(lambda: src.read(1048576), b""):
            h.update(chunk)
        return h.hexdigest()


def files(folder):
    for path in folder.iterdir():
        require(not path.is_symlink(), "Linked entry refused")
        if path.is_dir():
            yield from files(path)
        else:
            yield path


def verify(folder, pin):
    directory(folder, True)
    require(re.fullmatch("[0-9a-f]{64}", pin) and digest(folder / RECORD) == pin,
            "Recovery fingerprint mismatch")
    inv = json.loads((folder / RECORD).read_bytes())
    require(inv["schema"] == 1 and isinstance(inv["files"], dict), "Unexpected inventory")
    expected = inv["files"]
    require({"state/team.json", *("app/" + item for item in REQUIRED)} <= set(expected),
            "Incomplete snapshot")
    received = {str(p.relative_to(folder)): digest(p) for p in files(folder) if p != folder / RECORD}
    require(received == expected, "Recovery data failed verification")
    return expected


def copy_checked(src, dest, expected):
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        stat_in = os.fstat(stream.fileno())
        require(stat.S_ISREG(stat_in.st_mode) and stat_in.st_nlink == 1, "Unsafe input")
        with dest.open("xb") as out:
            shutil.copyfileobj(stream, out, 1048576)
            out.flush()
            os.fsync(out.fileno())
    require(digest(dest) == expected, "Incomplete copy or concurrent change")


def fresh(target):
    directory(target.parent, True)
    require(target.name not in ("", ".", "..") and not os.path.lexists(target),
            "Destination must be new")


def seal(target,recipient, app=APP, state=STATE, unit=UNIT):
    fresh(target)
    require(re.fullmatch("age1[a-z0-9]{58}",recipient),"Expected age X25519 recipient")
    directory(app)
    directory(state)
    fd = os.open(state, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        conf = json.loads((app / "server.json").read_bytes())
        require(conf["state_file"] == str(state / "team.json") and
                conf["tls_key"] == str(app / "server.key") and
                conf["tls_cert"] == str(app / "server.pem"), "Nonstandard installation paths")
        selected = {"app/" + n: app / n for n in REQUIRED + OPTIONAL if n in REQUIRED or (app / n).exists()}
        selected["state/team.json"] = state / "team.json"
        for pattern in ("aegis-history-*.json", "team.geo-*"):
            for item in state.glob(pattern):
                selected["state/" + item.name] = item
        if unit is not None:
            selected["service/aegis-team.service"] = unit
        hashes = {key: digest(p) for key, p in selected.items()}
        with tempfile.TemporaryDirectory(dir=target.parent) as temp:
            staged=Path(temp)/"archive.age"
            with staged.open("xb") as out:
                os.fchmod(out.fileno(),0o600)
                with subprocess.Popen(["age","-r",recipient],stdin=subprocess.PIPE,stdout=out) as proc:
                    with proc.stdin,tarfile.open(fileobj=proc.stdin,mode="w|",format=tarfile.USTAR_FORMAT) as tar:
                        for key,path in selected.items():
                            with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as src:
                                st=os.fstat(src.fileno())
                                require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=1073741824,"Unsupported file")
                                member=tarfile.TarInfo(key)
                                member.size=st.st_size
                                tar.addfile(member,src)
                        inventory=json.dumps(dict(schema=1,files=hashes),sort_keys=True).encode()
                        record=tarfile.TarInfo(RECORD)
                        record.size=len(inventory)
                        tar.addfile(record,io.BytesIO(inventory))
                    require(proc.wait()==0,"age encryption failed")
                out.flush()
                os.fsync(out.fileno())
            require(hashes=={k:digest(v) for k,v in selected.items()},"Source changed")
            pin=digest(staged)
            os.link(staged,target)
            staged.unlink()
            parent=os.open(target.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(parent)
            finally:os.close(parent)
        return pin
    finally:
        os.close(fd)


def restore(folder, pin, target):
    inventory = verify(folder, pin)
    fresh(target)
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        root = Path(temp)
        for key, sha in inventory.items():
            copy_checked(folder / key, root / key, sha)
        copy_checked(folder / RECORD, root / RECORD, pin)
        verify(root, pin)
        for name in ("aegis-hub", "aegis-link"):
            (root / "app/Hub" / name).chmod(0o700)
        root.rename(target)


def unseal(archive,pin,identity,target=None,scratch=None):
    directory(archive.parent,True)
    directory(identity.parent,True)
    require(identity.resolve()==identity and identity.is_file() and identity.stat().st_uid==os.geteuid() and not identity.stat().st_mode&0o077 and identity.stat().st_nlink==1,"Expected private identity")
    require(re.fullmatch("[0-9a-f]{64}",pin) and archive.resolve()==archive,"Invalid pin or path")
    if target is not None:
        fresh(target)
        scratch=target.parent
    directory(scratch,True)
    with os.fdopen(os.open(archive,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as src, tempfile.TemporaryDirectory(dir=scratch) as tmp:
        meta=os.fstat(src.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and meta.st_uid==os.geteuid() and not meta.st_mode&0o077,"Use private archive permissions")
        h=hashlib.sha256()
        for chunk in iter(lambda:src.read(1048576),b""):h.update(chunk)
        require(h.hexdigest()==pin,"Archive fingerprint mismatch")
        src.seek(0)
        root=Path(tmp)
        seen=set()
        with subprocess.Popen(["age","-d","-i",str(identity)],stdin=src,stdout=subprocess.PIPE) as proc:
            with proc.stdout:
                with tarfile.open(fileobj=proc.stdout,mode="r|") as tar:
                    for member in tar:
                        key=member.name
                        allowed=(key==RECORD or key=="service/aegis-team.service" or key in {"app/"+x for x in REQUIRED+OPTIONAL} or key=="state/team.json" or re.fullmatch(r"state/(aegis-history-[a-f0-9]{64}[.]json|team[.]geo-[a-zA-Z0-9.-]+)",key))
                        require(allowed and key not in seen and member.type==tarfile.REGTYPE and 0<=member.size<=1073741824,"Unexpected archive entry")
                        seen.add(key)
                        dest=root/key
                        dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                        with tar.extractfile(member) as data,dest.open("xb") as out:
                            os.fchmod(out.fileno(),0o600)
                            shutil.copyfileobj(data,out,1048576)
                            out.flush()
                            os.fsync(out.fileno())
                while proc.stdout.read(65536):pass
            require(proc.wait()==0,"Authentication failed")
        require(RECORD in seen and os.fstat(src.fileno()).st_ctime_ns==meta.st_ctime_ns,"Incomplete or changed backup")
        count=len(verify(root,digest(root/RECORD)))
        if target is not None:
            for name in ("aegis-hub","aegis-link"):(root/"app/Hub"/name).chmod(0o700)
            root.rename(target)
        return count


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description="AEGIS encrypted cold recovery")
    commands=parser.add_subparsers(dest="cmd",required=True)
    for name in ("snapshot","verify","stage","stage-legacy"):
        cmd=commands.add_parser(name)
        cmd.add_argument("path",type=Path)
        if name=="snapshot":cmd.add_argument("--recipient",required=True)
        else:
            cmd.add_argument("fingerprint")
            if name!="stage-legacy":cmd.add_argument("--identity",required=True,type=Path)
            if name=="verify":cmd.add_argument("--scratch",required=True,type=Path)
            else:cmd.add_argument("destination",type=Path)
    a=parser.parse_args()
    try:
        require(os.geteuid()==0,"Run with administrative access")
        if a.cmd=="snapshot":print("Record the encrypted file fingerprint separately",seal(a.path,a.recipient))
        elif a.cmd=="stage-legacy":
            restore(a.path,a.fingerprint,a.destination)
            print("Legacy snapshot staged. Encrypt a new backup before use.")
        else:print("Authenticated files",unseal(a.path,a.fingerprint,a.identity,getattr(a,"destination",None),getattr(a,"scratch",None)))
    except (OSError,KeyError,ValueError,TypeError,tarfile.TarError) as exc:raise SystemExit(f"Recovery stopped. {exc}") from None


if __name__=="__main__":main()
