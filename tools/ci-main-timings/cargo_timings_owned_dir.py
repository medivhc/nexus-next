"""Standalone owned timing report directory collector; Linux only, no Cargo invocation."""
import os, stat, re, datetime
from pathlib import Path
from dataclasses import dataclass

RUN = re.compile(r"cargo-timing-([0-9]{8}T[0-9]{9}Z)-[0-9a-f]{16}\.html\Z")
ALIAS = "cargo-timing.html"
DIR = "cargo-timings"
MAX = 4*1024*1024
O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
O_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

class Hold(ValueError):
    pass

def need(v, code):
    if not v: raise Hold(code)

def inode(st): return st.st_dev,st.st_ino
def owned_directory(st): return stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid()
def safe_name(name):
    if name==ALIAS: return True
    m=RUN.fullmatch(name)
    if not m: return False
    try: datetime.datetime.strptime(m[1],"%Y%m%dT%H%M%S%fZ")
    except ValueError: return False
    return True

def optional_enabled(argv, *, owner_approved, cargo_version, cargo_commit, checkout, expected_checkout, env):
    # Only the actual verified Boxd version is accepted; current main remains unsupported until raw proof.
    # No self-referential SHA embedded: expected_checkout from external trusted control.
    if not owner_approved or argv!=["cargo","test","--no-run","--quiet"] or not expected_checkout or checkout!=expected_checkout:
        return False
    if not re.fullmatch(r"[0-9a-f]{40}",checkout):
        return False
    if cargo_version!="cargo 1.100.1 (3acc79c0c 2026-11-05)" or cargo_commit!="3acc79c0c841844675bc53a605922dbfc441e750":
        return False
    return not any(k in env for k in ("CARGO_TARGET_DIR","CARGO_BUILD_TARGET_DIR","CARGO_BUILD_BUILD_DIR","CARGO_BUILD_DIR"))

def no_config(root, cargo_home):
    # Existing runner must positively have default target layout. Presence only,
    # don't read credentials or config contents. No ambiguous config accepted.
    root=Path(root)
    cargo_home=Path(cargo_home)
    if not root.is_absolute() or not cargo_home.is_absolute(): return False
    for parent in (root,*root.parents):
        for name in ("config","config.toml"):
            if os.path.lexists(parent/".cargo"/name): return False
    return not any(os.path.lexists(cargo_home/name) for name in ("config","config.toml"))

@dataclass
class Session:
    root: Path
    target_fd: int
    fd: int
    target_inode: tuple
    dir_inode: tuple
    closed: bool=False

    def present(self):
        # Verify exact original parent + child aliases, never follow symlinks.
        need(not self.closed,"closed")
        target_path=self.root/"target"
        need(inode(os.stat(target_path,follow_symlinks=False))==self.target_inode,"target_changed")
        need(inode(os.stat(DIR,dir_fd=self.target_fd,follow_symlinks=False))==self.dir_inode,"dir_changed")
        st=os.fstat(self.fd)
        need(owned_directory(st) and not st.st_mode&0o077,"dir_mode")
        return True

    def read(self,name):
        self.present()
        st=os.stat(name,dir_fd=self.fd,follow_symlinks=False)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid(),"not_owned_regular")
        need(0<st.st_size<=MAX,"size")
        f=os.open(name,O_FILE,dir_fd=self.fd)
        try:
            cur=os.fstat(f)
            need(inode(cur)==inode(st) and stat.S_ISREG(cur.st_mode) and cur.st_uid==os.geteuid(),"file_changed")
            data=bytearray()
            while len(data)<=MAX:
                b=os.read(f,min(65536,MAX+1-len(data)))
                if not b: break
                data.extend(b)
            after=os.fstat(f)
            need(len(data)==cur.st_size<=MAX and inode(after)==inode(cur) and
                 after.st_size==cur.st_size and after.st_mtime_ns==cur.st_mtime_ns and after.st_ctime_ns==cur.st_ctime_ns,
                 "file_changed")
            need(inode(os.stat(name,dir_fd=self.fd,follow_symlinks=False))==inode(cur),"file_changed")
            return bytes(data),cur
        finally: os.close(f)

    def collect(self, parser, cargo_version, wall, rc):
        # Child has terminated. The directory must not be used concurrently.
        result={"diagnostic_only":True,"reuse_authorized":False,"gate_credit":False,
                "complete":False,"original_command_exit":rc,"cleanup_verified":False,"target_cache_allowed":False}
        try:
            self.present()
            names=os.listdir(self.fd)
            reports=[x for x in names if x!=ALIAS and safe_name(x)]
            need(len(reports)==1 and set(names)=={ALIAS,reports[0]},"report_selection")
            raw,st=self.read(reports[0])
            alias,ast=self.read(ALIAS)
            if inode(st)==inode(ast):
                need(st.st_nlink==ast.st_nlink==2,"link_count")
            else:
                need(st.st_nlink==ast.st_nlink==1,"link_count")
            need(raw==alias,"alias_mismatch")
            result.update(parser.project(raw,cargo_version=cargo_version,command_wall_s=wall,original_rc=rc))
        except Hold as e:
            result["incomplete_reason"]=str(e)
        except (Exception,SystemExit,KeyboardInterrupt):
            result["incomplete_reason"]="collector_error"
        finally:
            clean=self.cleanup()
            result["cleanup_verified"]=clean
            result["target_cache_allowed"]=clean
            if not clean:
                # No unsafe upload/cache even when data was valid. Clear all partial metrics.
                result={"diagnostic_only":True,"reuse_authorized":False,"gate_credit":False,
                        "complete":False,"original_command_exit":rc,"cleanup_verified":False,
                        "target_cache_allowed":False,"incomplete_reason":"cleanup_uncertain"}
        return result

    def cleanup(self):
        clean=False
        try:
            self.present()
            # No recursive removal; unlink only recognized names in exclusively created dir.
            for name in os.listdir(self.fd):
                if not safe_name(name): continue
                st=os.stat(name,dir_fd=self.fd,follow_symlinks=False)
                if not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)): continue
                os.unlink(name,dir_fd=self.fd)
            self.present()
            need(not os.listdir(self.fd),"not_empty")
            os.rmdir(DIR,dir_fd=self.target_fd)
            # independently verify original target identity and no path including symlink
            need(inode(os.stat(self.root/"target",follow_symlinks=False))==self.target_inode,"target_changed")
            clean=not os.path.lexists(self.root/"target"/DIR)
        except (Hold,OSError,ValueError): clean=False
        finally:
            if not self.closed:
                os.close(self.fd);os.close(self.target_fd);self.closed=True
        return clean

def reserve(root):
    # only root of owned checkout, exact canonical path (no aliases).
    root=Path(root)
    need(root.is_absolute() and root.resolve(strict=True)==root,"root_alias")
    target=root/"target"
    f=os.open(target,O_DIR)
    d=None
    try:
        ts=os.fstat(f)
        need(owned_directory(ts) and inode(os.stat(target,follow_symlinks=False))==inode(ts),"target_owner")
        # mkdir is exclusive even for dangling symlink; no preexisting dir touched.
        os.mkdir(DIR,mode=0o700,dir_fd=f)
        d=os.open(DIR,O_DIR,dir_fd=f)
        ds=os.fstat(d)
        need(owned_directory(ds) and not ds.st_mode&0o077 and not os.listdir(d),"dir_owner")
        need(inode(os.stat(DIR,dir_fd=f,follow_symlinks=False))==inode(ds),"dir_changed")
        return Session(root,f,d,inode(ts),inode(ds))
    except BaseException:
        # If preparation fails after mkdir, leave uncertain path alone; caller cache guard must stop save.
        if d is not None: os.close(d)
        os.close(f)
        raise

def absence_guard(root):
    # Must be independently called before any cache save on authorized timing attempt.
    try:
        root=Path(root)
        need(root.is_absolute() and root.resolve(strict=True)==root,"root_alias")
        p=root/"target"
        s=os.stat(p,follow_symlinks=False)
        return owned_directory(s) and not os.path.lexists(p/DIR)
    except (OSError,Hold): return False
