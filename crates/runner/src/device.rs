//! Linux tmpfs devices. Named groups restrict managed UIDs without changing
//! permissions for the platform owner or unregistered users.
use super::*;
use std::collections::BTreeSet;
use std::ffi::CString;
use std::os::unix::fs::FileTypeExt;
const DIR: &str = "/run/cannlab-tools";
const CURRENT: &str = "/run/cannlab-v4/lease";
const USERS: &str = "/run/cannlab-v4/managed";
const HIGH: u32 = 0x40000000;
pub fn lock() -> Result<File> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/run/cannlab-v4.lock")?;
    f.lock()?;
    Ok(f)
}
fn gate(groups: &BTreeSet<u32>, active: Option<u32>) -> Vec<u8> {
    let mut out = 2u32.to_le_bytes().to_vec();
    let mut entry = |tag: u16, perm: u16, id: u32| {
        out.extend(tag.to_le_bytes());
        out.extend(perm.to_le_bytes());
        out.extend(id.to_le_bytes());
    };
    entry(1, 6, u32::MAX);
    entry(4, 6, u32::MAX);
    for &g in groups {
        entry(8, 0, g)
    }
    if let Some(g) = active {
        entry(8, 6, g)
    }
    entry(16, 6, u32::MAX);
    entry(32, 6, u32::MAX);
    out
}
fn owned(acl: &[u8]) -> bool {
    if acl.len() < 44 || !(acl.len() - 4).is_multiple_of(8) {
        return false;
    }
    let mut groups = BTreeSet::new();
    let mut active = None;
    for e in acl[20..acl.len() - 16].chunks_exact(8) {
        let id = u32::from_le_bytes(e[4..].try_into().unwrap());
        if (2001..=2999).contains(&id) {
            groups.insert(id);
        } else if id >= HIGH && id < HIGH * 2 {
            active = Some(id)
        } else {
            return false;
        }
    }
    !groups.is_empty() && gate(&groups, active) == acl
}
fn nodes() -> Result<Vec<PathBuf>> {
    let mut v = Vec::new();
    for p in fs::read_dir("/dev")? {
        let p = p?;
        let name = p.file_name();
        let n = name.to_string_lossy();
        if n.starts_with("davinci")
            || n.starts_with("devmm")
            || n.starts_with("hisi_hdc")
            || n.starts_with("dvpp")
            || n.starts_with("ascend")
        {
            v.push(p.path())
        }
    }
    Ok(v)
}
fn configure(groups: &BTreeSet<u32>, active: Option<u32>) -> Result<()> {
    ensure!(!groups.is_empty(), "missing user policy");
    let base = fs::symlink_metadata("/dev")?;
    let list = nodes()?;
    if list.is_empty() {
        return Ok(());
    }
    ensure!(
        fs::read_to_string("/proc/self/mountinfo")?
            .lines()
            .any(|s| s.split_whitespace().nth(4) == Some("/dev") && s.contains(" - tmpfs ")),
        "private device filesystem required"
    );
    let acl = gate(groups, active);
    for path in list {
        let meta = fs::symlink_metadata(&path)?;
        ensure!(
            meta.file_type().is_char_device()
                && meta.dev() == base.dev()
                && !groups.contains(&meta.uid())
                && !groups.contains(&meta.gid()),
            "unexpected device owner or mount"
        );
        if meta.mode() & 7 == 0 {
            continue;
        }
        ensure!(
            meta.mode() & 0o777 == 0o666,
            "unsupported device permissions"
        );
        let p = CString::new(path.as_os_str().as_encoded_bytes())?;
        let attr = c"system.posix_acl_access";
        let mut old = vec![0u8; 8192];
        let n = unsafe {
            libc::lgetxattr(
                p.as_ptr(),
                attr.as_ptr(),
                old.as_mut_ptr().cast(),
                old.len(),
            )
        };
        if n < 0 {
            ensure!(
                io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA),
                "device ACL unavailable"
            )
        } else {
            old.truncate(n as usize);
            if old == acl {
                continue;
            }
            ensure!(owned(&old), "foreign device ACL")
        }
        if unsafe { libc::lsetxattr(p.as_ptr(), attr.as_ptr(), acl.as_ptr().cast(), acl.len(), 0) }
            != 0
        {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}
fn managed() -> Result<BTreeSet<u32>> {
    Ok(serde_json::from_slice(&fs::read(USERS)?)?)
}
fn lease() -> Option<(String, u32, u32)> {
    serde_json::from_slice(&fs::read(CURRENT).ok()?).ok()
}
pub fn init(users: &[User]) -> Result<()> {
    root_dir(Path::new("/run/cannlab-v4"))?;
    let mut gs = if Path::new(USERS).exists() {
        managed()?
    } else {
        BTreeSet::new()
    };
    gs.extend(users.iter().map(|u| u.gid));
    fs::write(USERS, serde_json::to_vec(&gs)?)?;
    configure(&gs, lease().map(|l| l.2))?;
    if nodes()?.is_empty() {
        return Ok(());
    }
    tools()
}
pub struct Lease {
    pub gid: u32,
    _slot: File,
}
impl Lease {
    pub fn new(t: &Task) -> Result<Self> {
        let _guard = lock()?;
        let slot = File::create("/run/cannlab-v4/slot")?;
        slot.try_lock().context("accelerator occupied")?;
        let mut bytes = [0u8; 4];
        File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        let gid = HIGH + u32::from_le_bytes(bytes) % HIGH;
        ensure!(
            lookup("group", &gid.to_string())?.is_none(),
            "reserved job group"
        );
        let groups = managed()?;
        ensure!(groups.contains(&t.user.gid), "not managed");
        configure(&groups, Some(gid))?;
        fs::write(CURRENT, serde_json::to_vec(&(&t.id, t.user.uid, gid))?)?;
        Ok(Self { gid, _slot: slot })
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(_guard) = lock() {
            let _ = fs::remove_file(CURRENT);
            let _ = managed().and_then(|gs| configure(&gs, None));
            // Include descendants which created a new session, e.g. a detached shell.
            if let Ok(entries) = fs::read_dir("/proc") {
                for p in entries.flatten() {
                    let Ok(pid) = p.file_name().to_string_lossy().parse::<i32>() else {
                        continue;
                    };
                    if let Ok(stat) = fs::read_to_string(p.path().join("status"))
                        && stat.lines().any(|line| {
                            line.starts_with("Groups:")
                                && line
                                    .split_whitespace()
                                    .any(|s| s.parse().ok() == Some(self.gid))
                        })
                    {
                        unsafe {
                            libc::kill(pid, libc::SIGKILL);
                        }
                    }
                }
            }
        }
    }
}
pub fn attach(id: &str, u: &User) -> Result<u32> {
    let _guard = lock()?;
    let (job, uid, gid) = lease().context("no active allocation")?;
    ensure!(
        uid == u.uid && id == job && folder(id)?.join("interactive").is_file(),
        "allocation ended"
    );
    Ok(gid)
}
fn publish(name: &str, bytes: &[u8], mode: u32) -> Result<()> {
    let tmp = format!("{DIR}/.new-{name}");
    fs::write(&tmp, bytes)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(tmp, format!("{DIR}/{name}"))?;
    Ok(())
}
fn tools() -> Result<()> {
    if !Path::new(DIR).exists() {
        fs::create_dir(DIR)?;
    }
    let m = fs::symlink_metadata(DIR)?;
    ensure!(
        m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
        "unsafe tool directory"
    );
    fs::set_permissions(DIR, fs::Permissions::from_mode(0o755))?;
    publish("npu-smi",br#"#!/bin/sh
if [ "$#" -gt 1 ] || [ "${1-info}" != info ];then echo 'Only npu-smi info is available' >&2;exit 2;fi
exec /bin/cat /run/cannlab-tools/status
"#,0o755)?;
    publish(
        "bashrc",
        b"[ ! -f ~/.bashrc ] || . ~/.bashrc\nexport PATH=/run/cannlab-tools:$PATH\n",
        0o644,
    )?;
    let mut proc = Command::new(env::current_exe()?);
    proc.arg("monitor")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        proc.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let _child = proc.spawn()?;
    for _ in 0..35 {
        if Path::new(DIR).join("status").is_file() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
pub fn monitor() -> Result<()> {
    let f = File::create("/run/cannlab-v4/monitor")?;
    if f.try_lock().is_err() {
        return Ok(());
    }
    loop {
        let mut cmd = fixed("/usr/bin/timeout");
        cmd.args(["5", "/usr/local/bin/npu-smi", "info"])
            .env("LD_LIBRARY_PATH", DRIVER);
        drop_ids(&mut cmd, 65534, 65534, None);
        let output = cmd.output()?;
        let text = String::from_utf8_lossy(&output.stdout);
        let head = text
            .lines()
            .take_while(|l| {
                !l.contains("Process id")
                    && !l.contains("Process name")
                    && !l.contains("Process ID")
            })
            .take(64)
            .collect::<Vec<_>>()
            .join("\n");
        let info = if output.status.success() {
            format!("{head}\n")
        } else {
            "NPU monitoring unavailable\n".into()
        };
        publish("status", info.as_bytes(), 0o644)?;
        thread::sleep(Duration::from_secs(4));
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_rewrite_owned_acl() {
        let g = BTreeSet::from([2001, 2002]);
        for a in [None, Some(HIGH + 731)] {
            let mut data = gate(&g, a);
            assert!(owned(&data));
            data[22] = 6;
            assert!(!owned(&data));
        }
        assert!(!owned(&[0; 44]));
    }
}
