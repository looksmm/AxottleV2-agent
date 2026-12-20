#!/usr/bin/python3
"""Reconcile local, root-owned Axottle SelfSteal publications referenced by Nginx."""
import errno
import os
import re
import stat
import sys
import struct
import tempfile
from pathlib import Path

BASE = Path("/var/lib/axottle/decoy-sites")
CONF = Path("/etc/nginx/conf.d")
CACHE = Path("/var/lib/axottle-site-recovery")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
PUBLIC = {".html",".css",".js",".json",".svg",".png",".jpg",".jpeg",".webp",".ico",".woff",".woff2",".mp4",".webm",".xml",".txt"}
SNAPSHOT = ("index.html","robots.txt")
LIMIT = 2 << 20
ACL = "system.posix_acl_access"


def trusted(path, directory=False):
    st = path.lstat()
    correct = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1
    if not correct or st.st_uid or st.st_mode & 0o022:
        raise ValueError("unexpected ownership or permissions")
    return st


def process_status(proc):
    return dict(line.split(":",1) for line in (proc/"status").read_text().splitlines() if ":" in line)


def site_nginx(proc):
    exe=proc/"exe"
    info=exe.stat()
    return exe.resolve().name=="nginx" and info.st_uid==0 and not info.st_mode & 0o022 and os.path.samefile(proc/"root"/str(BASE)[1:],BASE)


def workers():
    creds=set()
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if (proc/"comm").read_text().strip()!="nginx":continue
            if (proc/"cmdline").read_bytes().split(b"\0",1)[0].strip()!=b"nginx: worker process":continue
            info=process_status(proc)
            try:
                verified=site_nginx(proc)
            except PermissionError:
                # A non-dumpable www-data worker can hide /proc/PID/exe from
                # container root. Verify its actual parent, the root Nginx
                # master serving this filesystem, before using worker creds.
                ppid=info["PPid"].strip()
                parent=Path("/proc")/ppid
                verified=(ppid.isdecimal() and process_status(parent)["Uid"].split()[1]=="0"
                          and (parent/"cmdline").read_bytes().startswith(b"nginx: master process ")
                          and site_nginx(parent) and process_status(proc)["PPid"].strip()==ppid)
            if not verified:continue
            uid=int(info["Uid"].split()[3])
            if uid:creds.add((uid,int(info["Gid"].split()[3]),tuple(map(int,info["Groups"].split()))))
        except (OSError,ValueError,KeyError):continue
    return next(iter(creds)) if len(creds)==1 else None


def denied(paths, identity):
    read,write=os.pipe()
    pid=os.fork()
    if pid==0:
        os.close(read)
        try:
            uid,gid,groups=identity
            os.setgroups(groups);os.setresgid(gid,gid,gid);os.setresuid(uid,uid,uid)
            flags=bytes(not os.access(p,mode) for p,mode in paths)
            os.write(write,flags);os._exit(0)
        except BaseException:
            os._exit(1)
    os.close(write)
    with os.fdopen(read,"rb") as f: flags=f.read()
    _,status=os.waitpid(pid,0)
    if status or len(flags)!=len(paths):
        raise ValueError("worker access check failed")
    return [pair for pair,flag in zip(paths,flags) if flag]


def grant(path, mode, uid):
    st=trusted(path,mode==os.X_OK)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        if not os.path.samestat(st,os.fstat(fd)):
            raise ValueError("file changed")
        try:
            raw=os.getxattr(fd,ACL)
            if raw[:4]!=struct.pack("<I",2):raise ValueError("unknown ACL version")
            entries=list(struct.iter_unpack("<HHI",raw[4:]))
        except OSError as e:
            if e.errno!=errno.ENODATA:raise
            entries=[(1,st.st_mode>>6&7,0xffffffff),(4,st.st_mode>>3&7,0xffffffff),(32,st.st_mode&7,0xffffffff)]
        mask=next((v for t,v,_ in entries if t==16),st.st_mode>>3&7)
        # Keep every existing principal's effective access when growing the mask.
        updated=[]
        perm=mode
        for tag,bits,who in entries:
            if tag==16:continue
            if tag==2 and who==uid:
                perm|=bits&mask
                continue
            if tag in (2,4,8):bits &= ~(mode & ~mask)
            updated.append((tag,bits,who))
        updated.extend([(2,perm,uid),(16,mask|mode,0xffffffff)])
        updated.sort(key=lambda e:(e[0],e[2]))
        os.setxattr(fd,ACL,struct.pack("<I",2)+b"".join(struct.pack("<HHI",*e) for e in updated))
    finally:os.close(fd)


def atomic_file(path,data):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as out:
        tmp=Path(out.name)
        try:
            out.write(data);out.flush();os.fsync(out.fileno())
            os.replace(tmp,path)
        finally:tmp.unlink(missing_ok=True)


def snapshot(site,version,release):
    # Only the very same immutable version may supply a missing file.
    store=CACHE/site
    store.mkdir(mode=0o700,exist_ok=True)
    trusted(store,True)
    stamp=store/"version"
    old=stamp.read_text() if stamp.exists() else ""
    if old!=version:
        for name in SNAPSHOT:(store/name).unlink(missing_ok=True)
        atomic_file(stamp,version.encode())
    for name in SNAPSHOT:
        path=release/name; backup=store/name
        if not path.exists() and not path.is_symlink() and backup.is_file():
            trusted(backup)
            # Atomic publication without replacing a concurrently deployed file.
            with tempfile.NamedTemporaryFile(dir=release,delete=False) as out:
                temp=Path(out.name)
                try:
                    out.write(backup.read_bytes());out.flush();os.fchmod(out.fileno(),0o600)
                    try:os.link(temp,path)
                    except FileExistsError:pass
                finally:temp.unlink(missing_ok=True)
            print("restored",site,version,name,flush=True)
        elif path.exists() and not backup.exists():
            if trusted(path).st_size<=LIMIT:atomic_file(backup,path.read_bytes())


def reconcile(site,identity):
    root=BASE/site; versions=root/"versions"; current=root/"current"
    for parent in (*reversed(root.parents),root,versions):trusted(parent,True)
    st=current.lstat()
    if not stat.S_ISLNK(st.st_mode) or st.st_uid:raise ValueError("invalid active version")
    release=Path(os.path.normpath(root/os.readlink(current)))
    if release.parent!=versions or not NAME.fullmatch(release.name):raise ValueError("invalid release")
    trusted(release,True)
    snapshot(site,release.name,release)
    directories=[BASE.parent,BASE,root,versions,release]
    files=[]
    for parent,dirs,names in os.walk(release,followlinks=False):
        for d in dirs[:]:
            if not NAME.fullmatch(d) or (Path(parent)/d).is_symlink():dirs.remove(d);continue
            path=Path(parent)/d;trusted(path,True);directories.append(path)
        for name in names:
            p=Path(parent)/name
            if NAME.fullmatch(name) and p.suffix.lower() in PUBLIC and not p.is_symlink():
                trusted(p);files.append(p)
        if len(directories)+len(files)>1024:raise ValueError("publication too large")
    # Check each depth after repairing its ancestors so POSIX ACLs are added
    # only to paths where the worker really lacks permission.
    all_paths=[(p,os.X_OK) for p in directories]+[(p,os.R_OK) for p in files]
    if (release/"index.html").is_file() and not denied(all_paths,identity):return
    for depth in sorted({len(p.parts) for p in directories}):
        batch=[(p,os.X_OK) for p in directories if len(p.parts)==depth]
        for p,m in denied(batch,identity):
            grant(p,m,identity[0]);print("fixed traversal",p,flush=True)
    batch=[(p,os.R_OK) for p in files]
    for p,m in denied(batch,identity):
        grant(p,m,identity[0]);print("fixed readability",p,flush=True)
    if denied([(current/"index.html",os.R_OK)],identity):raise ValueError("index still unavailable")


def main():
    if not BASE.is_dir() or not CONF.is_dir():return
    trusted(CONF,True);trusted(CACHE,True)
    identity=workers()
    if not identity:return
    sites=set()
    pattern=r"^\s*root\s+"+re.escape(str(BASE))+r"/([A-Za-z0-9][A-Za-z0-9_-]{0,79})/current\s*;\s*$"
    for conf in CONF.glob("axottle-decoy-*.conf"):
        if trusted(conf).st_size<262144:
            sites.update(re.findall(pattern,conf.read_text(),re.M))
    for site in sorted(sites):
        try:reconcile(site,identity)
        except (ValueError,OSError) as exc: print("pending",site,str(exc),flush=True)


if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--site" and NAME.fullmatch(sys.argv[2]):
        CACHE.mkdir(mode=0o700,exist_ok=True)
        trusted(CACHE,True)
        identity=workers()
        if identity is None:raise SystemExit("Nginx worker identity unavailable")
        reconcile(sys.argv[2],identity)
    elif len(sys.argv)==1:main()
    else:raise SystemExit("invalid recovery arguments")
