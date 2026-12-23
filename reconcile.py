"""Run by the instance administrator, isolated from user Python packages."""
import fcntl
import grp
import json
import os
import pwd
import re
import stat
import subprocess
import sys

def check(ok, message):
    if not ok:
        sys.exit(message)

def lookup(fn, arg):
    try:
        return fn(arg)
    except KeyError:
        return None

def admin(*args):
    subprocess.run(args, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})

def main():
    check(os.geteuid() == 0, "admin required")
    os.chdir("/")
    os.umask(0o077)
    lock = os.open("/run/cannlab-v3.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX)
    people = json.load(sys.stdin)
    base = os.lstat("/home")
    check(stat.S_ISDIR(base.st_mode) and base.st_uid == 0, "unsafe home parent")
    if base.st_mode & 0o022 and not base.st_mode & stat.S_ISVTX:
        os.chmod("/home", stat.S_IMODE(base.st_mode) | stat.S_ISVTX)
    for p in people:
        name, uid, gid = p["name"], p["uid"], p["gid"]
        check(re.fullmatch(r"[a-z][a-z0-9_-]{0,30}", name) and name not in ("root", "developer")
              and 2001 <= uid <= 2999 and gid == uid, "invalid managed account")
        home = "/home/" + name
        u, g = lookup(pwd.getpwnam, name), lookup(grp.getgrnam, name)
        check(lookup(pwd.getpwuid, uid) == u and lookup(grp.getgrgid, gid) == g, "UID/GID collision")
        if u:
            check((u.pw_uid,u.pw_gid,u.pw_dir,u.pw_gecos)==(uid,gid,home,"cannlab-v3"), "unmanaged user")
            check(set(os.getgrouplist(name,gid)) == {gid}, "unexpected supplementary groups")
        if g:
            check(g.gr_gid == gid and not g.gr_mem, "group collision")
        if os.path.lexists(home):
            h = os.lstat(home)
            check(stat.S_ISDIR(h.st_mode) and (h.st_uid,h.st_gid)==(uid,gid), "home ownership mismatch")
    for p in people:
        name, uid, gid = p["name"], p["uid"], p["gid"]
        home = "/home/" + name
        u = lookup(pwd.getpwnam,name)
        if not u and not p["enabled"]:
            continue
        if not lookup(grp.getgrnam,name):
            admin("/usr/sbin/groupadd","-g",str(gid),name)
        shell = "/bin/bash" if p["enabled"] else "/usr/sbin/nologin"
        if not u:
            admin("/usr/sbin/useradd","-M","-N","-u",str(uid),"-g",str(gid),"-d",home,
                  "-s",shell,"-c","cannlab-v3","-p","!",name)
        elif u.pw_shell != shell:
            admin("/usr/sbin/usermod","-s",shell,name)
        if not os.path.lexists(home):
            os.mkdir(home,0o700)
            os.chown(home,uid,gid,follow_symlinks=False)
        fd = os.open(home,os.O_DIRECTORY|os.O_NOFOLLOW)
        h = os.fstat(fd)
        check((h.st_uid,h.st_gid)==(uid,gid),"home changed")
        os.fchmod(fd,0o700)
        os.close(fd)
        check(pwd.getpwnam(name).pw_uid == uid and grp.getgrnam(name).gr_gid == gid,"identity mismatch")
        if p["enabled"]:
            devices=[v for v in os.listdir("/dev") if re.fullmatch(r"davinci[0-9]+",v)]
            if devices:
                child=os.fork()
                if child==0:
                    try:
                        os.setgroups([])
                        os.setgid(gid)
                        os.setuid(uid)
                        ok=all(os.access("/dev/"+v,os.R_OK|os.W_OK) for v in devices)
                        os._exit(0 if ok else 1)
                    except BaseException:
                        os._exit(1)
                check(os.waitpid(child,0)[1]==0,"NPU access denied")
    print("ready")

try:
    main()
except (OSError, subprocess.CalledProcessError, KeyError, ValueError):
    sys.exit("account reconciliation failed")
